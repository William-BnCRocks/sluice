//! Inbound HTTP/1.1 and HTTP/2 request dispatch for sluice-server.

const std = @import("std");
const core_io = @import("core_io");
const tls = @import("tls");
const http_middleware = @import("http_middleware");
const http_server = @import("http_server");
const telemetry = @import("telemetry");
const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const endpoints = @import("endpoints.zig");
const proxy_relay = @import("proxy_relay.zig");

fn routing(table: *const state.Routing) state.admin_policy.Routing {
    if (table.managed_routes != null) return .managed_proxy;
    if (table.proxy_config.route_count != 0) return .legacy_proxy;
    return .application;
}

pub fn streamH2AtHeaders(table: *const state.Routing, host: []const u8, path: []const u8) bool {
    if (state.admin_policy.resolve(path, routing(table)) != .upstream) return false;
    if (table.managed_routes) |*control| {
        const route = control.match(host, path) orelse return false;
        return route.upstream_h2c;
    }
    const route = table.proxy_config.matchRoute(host, path) orelse return false;
    return route.upstream_h2c;
}

// A streaming upload can be refused without losing its static conditional
// fields. Borrow first: abort changes the streaming generation and makes
// a subsequent requestBytes lookup invalid. No response slot is held here.
fn staticRequestBytes(pump: anytype, ev: http_server.stream_pump.HttpRequestEvent) ?[]const u8 {
    const bytes = pump.requestBytes(ev) orelse return null;
    if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
    return bytes;
}

fn respondWithStaticBufSlot(
    observation: *state.Observation,
    pump: *state.ServerPump,
    ev: http_server.stream_pump.HttpRequestEvent,
    slot: *state.StaticBufSlot,
    resp: *http_server.Response,
    allow_origin: ?[]const u8,
) void {
    const inline_limit = endpoints.inlineResponseLimit(ev.stream_id, allow_origin);
    const retained = blk: {
        if (observation.method == .HEAD) break :blk false;
        if (resp.body == .slice) {
            const sl = resp.body.slice;
            const s_ptr = @intFromPtr(sl.ptr);
            const b_start = @intFromPtr(&slot.data[0]);
            const b_end = b_start + slot.data.len;
            if (sl.len > inline_limit and s_ptr >= b_start and s_ptr < b_end) {
                slot.start = s_ptr - b_start;
                slot.len = sl.len;
                slot.off = 0;
                resp.body = .{ .stream = .{
                    .ctx = slot,
                    .nextFn = state.StaticBufSlot.nextFn,
                    .releaseFn = state.StaticBufSlot.releaseFn,
                } };
                break :blk true;
            }
        }
        break :blk false;
    };
    if (retained) {
        observation.respondOwned(pump, ev, resp);
    } else {
        // `respond` counts the failure. The transport copied or refused the
        // body, so the slot is still ours either way.
        observation.respond(pump, ev, resp) catch {};
        state.StaticBufSlot.releaseFn(slot);
    }
}

pub const DispatchOptions = struct {
    control: *state.Control = &state.default_control,
    traffic: *state.Traffic = &state.default_traffic,
    table: *state.Routing = &state.default_routing,
    responses: *state.Responses = &state.default_responses,
    static_dir: ?[]const u8 = null,
    static_root: ?[]const u8 = null,
    cors_origin: ?[]const u8 = null,
    admin_token: ?[]const u8 = null,
    require_client_cert: bool = false,
    handover: bool = false,
    io_timeout_ms: u32 = 30_000,
};

pub fn dispatchPumpRequest(
    io: std.Io,
    pump: *state.ServerPump,
    app: *admin_handlers.AppServer,
    ev: http_server.stream_pump.HttpRequestEvent,
    static_dir: ?[]const u8,
    cors_origin: ?[]const u8,
    admin_token: ?[]const u8,
    require_client_cert: bool,
    io_timeout_ms: u32,
) void {
    dispatchPumpRequestWithOptions(io, pump, app, ev, .{
        .static_dir = static_dir,
        .cors_origin = cors_origin,
        .admin_token = admin_token,
        .require_client_cert = require_client_cert,
        .io_timeout_ms = io_timeout_ms,
    });
}

pub fn dispatchPumpRequestWithOptions(
    io: std.Io,
    pump: *state.ServerPump,
    app: *admin_handlers.AppServer,
    ev: http_server.stream_pump.HttpRequestEvent,
    opts: DispatchOptions,
) void {
    const table = opts.table;
    const traffic = opts.traffic;
    const static_dir = opts.static_dir;
    const static_root = opts.static_root;
    const cors_origin = opts.cors_origin;
    const admin_token = opts.admin_token;
    const require_client_cert = opts.require_client_cert;
    const io_timeout_ms = opts.io_timeout_ms;
    const request = pump.requestView(ev) orelse return;
    const parsed_head = &request.head;
    var observation = state.Observation.start(io, traffic, opts.control);
    var queued = false;
    defer if (!queued) observation.finish(io);
    _ = traffic.requests_total.fetchAdd(1, .acq_rel);

    // Read the verified peer once; the same certificate is used for routing.
    // Its full serial and issuer decide revocation even when a name is too
    // long for the buffers, but such a certificate is not passed to handlers.
    var peer_cn_buf: [state.peer_cn_bytes_max]u8 = undefined;
    var peer_san_buf: [state.peer_san_bytes_max]u8 = undefined;
    const maybe_peer = pump.extractVerifiedPeer(ev.conn_id, &peer_cn_buf, &peer_san_buf);
    const peer_cert_ptr: ?*const tls.PeerCert = if (maybe_peer) |*peer| peer.forApplication() else null;
    const missing_peer = require_client_cert and maybe_peer == null;
    const revoked_peer = if (maybe_peer) |*peer| opts.control.isRevokedPeer(&peer.cert) else false;
    if (missing_peer or revoked_peer) {
        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
        // Recover tracing where possible without letting route resolution,
        // operator authorization, or any handler run for this client.
        observation.method = parsed_head.method;
        var saw_traceparent = false;
        for (parsed_head.headers[0..parsed_head.header_count]) |header| {
            if (std.ascii.eqlIgnoreCase(header.name, "traceparent")) {
                observation.admission.parent = if (saw_traceparent) null else telemetry.TraceContext.parseTraceparent(header.value);
                saw_traceparent = true;
            }
        }
        const resp = http_server.Response{
            .status = 403,
            .body = .{ .slice = if (missing_peer) "client certificate unavailable" else "client certificate revoked" },
        };
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    observation.method = parsed_head.method;
    const request_path = http_server.route_preview.pathWithoutQuery(parsed_head.path);
    const operation = state.admin_policy.resolve(parsed_head.path, routing(table));
    if (opts.control.admin_isolated.load(.acquire) and (operation == .admin or operation == .route_control or operation == .sni_control)) {
        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
        observation.respond(pump, ev, &.{ .status = 404, .body = .{ .slice = "not found" } }) catch {};
        return;
    }
    var authorization: ?[]const u8 = null;
    var proxy_operator_credential = false;
    var authorization_count: usize = 0;
    var saw_traceparent = false;
    for (parsed_head.headers[0..parsed_head.header_count]) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "traceparent")) {
            observation.admission.parent = if (saw_traceparent) null else telemetry.TraceContext.parseTraceparent(header.value);
            saw_traceparent = true;
        }
        if (std.ascii.eqlIgnoreCase(header.name, "Authorization")) {
            authorization_count += 1;
            authorization = if (authorization_count == 1) header.value else null;
            if (operation == .upstream and state.admin_policy.authorize(.admin, admin_token, header.value) == .allow) proxy_operator_credential = true;
        }
    }
    const auth_decision: state.admin_policy.Decision = if (proxy_operator_credential) .forbidden else state.admin_policy.authorize(operation, admin_token, authorization);
    const vary_static_origin = cors_origin != null and operation == .application and std.mem.startsWith(u8, request_path, "/static/");
    // CORS preflight & Origin validation when --cors-origin is configured.
    var allow_origin: ?[]const u8 = null;
    if (cors_origin) |allowed_orig| {
        const has_acrm = parsed_head.getHeader("Access-Control-Request-Method") != null;
        const decision = endpoints.requestCors(allowed_orig, parsed_head.method, parsed_head.getHeader("Origin"), has_acrm);
        if (!decision.allowed) {
            if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
            var resp = http_server.Response{ .status = 403, .body = .{ .slice = "cors blocked" } };
            endpoints.addCorsResponseHeaders(&resp, null, vary_static_origin);
            observation.respond(pump, ev, &resp) catch {};
            return;
        }
        if (decision.is_preflight) {
            if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
            var resp = http_server.Response{ .status = 204 };
            endpoints.addCorsResponseHeaders(&resp, decision.allow_origin, vary_static_origin);
            const allowed_methods = if (operation == .sni_control)
                "GET, PUT, DELETE, OPTIONS"
            else
                "GET, POST, OPTIONS";
            _ = resp.addHeader("Access-Control-Allow-Methods", allowed_methods);
            const allowed_headers = if (operation == .route_control)
                "Authorization, Content-Type, If-Match, Idempotency-Key, Sluice-Route-File-SHA256"
            else if (operation == .sni_control)
                "Authorization, Content-Type"
            else
                "Authorization";
            _ = resp.addHeader("Access-Control-Allow-Headers", allowed_headers);
            observation.respond(pump, ev, &resp) catch {};
            return;
        }
        allow_origin = decision.allow_origin;
    }

    if (auth_decision != .allow) {
        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
        const status: u16 = if (auth_decision == .challenge) 401 else 403;
        var resp = http_server.Response{ .status = status };
        if (auth_decision == .challenge) _ = resp.addHeader("WWW-Authenticate", "Bearer");
        if (allow_origin) |origin| _ = resp.addHeader("Access-Control-Allow-Origin", origin);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (!opts.control.checkRateLimit(io)) {
        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
        var resp = http_server.Response{ .status = 429, .retry_after_sec = 1, .body = .{ .slice = "rate limited" } };
        endpoints.addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (operation != .upstream and ev.body_streaming) {
        const expect_continue = if (parsed_head.getHeader("Expect")) |exp_val|
            std.ascii.eqlIgnoreCase(std.mem.trim(u8, exp_val, " \t"), "100-continue")
        else
            false;
        if (expect_continue) {
            if (pump.continueAndBufferRequest(ev.conn_id, ev.stream_id)) {
                _ = traffic.requests_total.fetchSub(1, .acq_rel);
                queued = true;
                return;
            } else |_| {}
        }
        pump.abortRequestBody(ev.conn_id, ev.stream_id);
        var resp = http_server.Response{ .status = 413, .body = .{ .slice = "payload too large" } };
        endpoints.addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (operation == .sni_control) {
        if (!pump.isLocalControlPeer(ev.conn_id) or
            !http_middleware.checkCsrf(parsed_head.method, parsed_head.getHeader("Sec-Fetch-Site")))
        {
            observation.respond(pump, ev, &.{ .status = 403 }) catch {};
            return;
        }
        if (parsed_head.early_data and !parsed_head.method.isIdempotent()) {
            observation.respond(pump, ev, &.{ .status = 425 }) catch {};
            return;
        }
        observation.admission.route = .{ .local = .sni };
        var reply_buf: [state.sni.reply_bytes_max]u8 = undefined;
        const reply = state.sni.handle(
            io,
            &pump.filter_ctx,
            parsed_head.method,
            request_path,
            parsed_head.getHeader("Content-Type"),
            request.body,
            &reply_buf,
        );
        var response = http_server.Response{
            .status = reply.status,
            .content_type = "application/json",
            .body = .{ .slice = reply.body },
        };
        if (reply.allow) |allow_hdr| _ = response.addHeader("Allow", allow_hdr);
        if (allow_origin) |origin| _ = response.addHeader("Access-Control-Allow-Origin", origin);
        _ = response.addHeader("Cache-Control", "no-store");
        observation.respond(pump, ev, &response) catch {};
        return;
    }

    if (table.managed_routes) |*control| {
        if (operation == .route_control) {
            if (!pump.isLocalControlPeer(ev.conn_id) or
                !http_middleware.checkCsrf(parsed_head.method, parsed_head.getHeader("Sec-Fetch-Site")))
            {
                observation.respond(pump, ev, &.{ .status = 403 }) catch {};
                return;
            }
            if (parsed_head.early_data and !parsed_head.method.isIdempotent()) {
                observation.respond(pump, ev, &.{ .status = 425 }) catch {};
                return;
            }
            const inline_limit = endpoints.routeControlInlineLimit(ev.stream_id, allow_origin);
            const is_readback = parsed_head.method == .GET and std.mem.eql(u8, request_path, "/admin/routes");
            var diagnostic: [192]u8 = undefined;
            const max_reply_bytes: usize = if (is_readback) control.active.raw.len else diagnostic.len;
            const slot: ?*state.StaticBufSlot = if (max_reply_bytes > inline_limit)
                opts.responses.acquire() orelse {
                    var busy = http_server.Response{
                        .status = 503,
                        .content_type = "application/json",
                        .body = .{ .slice = "{\"error\":\"response buffers busy\"}" },
                    };
                    if (allow_origin) |origin| {
                        _ = busy.addHeader("Access-Control-Allow-Origin", origin);
                        _ = busy.addHeader("Access-Control-Expose-Headers", "ETag, Idempotency-Key");
                    }
                    _ = busy.addHeader("Cache-Control", "no-store");
                    observation.respond(pump, ev, &busy) catch {};
                    return;
                }
            else
                null;
            observation.admission.route = .{ .local = .routes };
            const prior_tag = control.tag;
            const reply = control.handle(io, @tagName(parsed_head.method), request_path, request.body, .{
                .file_digest = parsed_head.getHeader("Sluice-Route-File-SHA256"),
                .base = parsed_head.getHeader("If-Match"),
                .operation_id = parsed_head.getHeader("Idempotency-Key"),
            }, &diagnostic);
            if (!std.mem.eql(u8, &prior_tag, &control.tag)) table.installRouteMeters(traffic);
            var response = http_server.Response{
                .status = reply.status,
                .content_type = "application/json",
                .body = .{ .slice = reply.body },
            };
            if (allow_origin) |origin| {
                _ = response.addHeader("Access-Control-Allow-Origin", origin);
                _ = response.addHeader("Access-Control-Expose-Headers", "ETag, Idempotency-Key");
            }
            _ = response.addHeader("ETag", &control.tag);
            _ = response.addHeader("Cache-Control", "no-store");
            if (control.operation_len != 0) _ = response.addHeader("Idempotency-Key", control.operation());
            if (slot) |buf_slot| {
                if (reply.body.len <= inline_limit) {
                    observation.respond(pump, ev, &response) catch {};
                    state.StaticBufSlot.releaseFn(buf_slot);
                } else if (reply.body.len > buf_slot.data.len) {
                    state.StaticBufSlot.releaseFn(buf_slot);
                    var overflow = http_server.Response{
                        .status = 500,
                        .content_type = "application/json",
                        .body = .{ .slice = "{\"error\":\"response buffer overflow\"}" },
                    };
                    if (allow_origin) |origin| {
                        _ = overflow.addHeader("Access-Control-Allow-Origin", origin);
                        _ = overflow.addHeader("Access-Control-Expose-Headers", "ETag, Idempotency-Key");
                    }
                    _ = overflow.addHeader("Cache-Control", "no-store");
                    observation.respond(pump, ev, &overflow) catch {};
                } else {
                    @memcpy(buf_slot.data[0..reply.body.len], reply.body);
                    buf_slot.len = reply.body.len;
                    response.body = .{ .stream = .{
                        .ctx = buf_slot,
                        .nextFn = state.StaticBufSlot.nextFn,
                        .releaseFn = state.StaticBufSlot.releaseFn,
                    } };
                    observation.respondOwned(pump, ev, &response);
                }
            } else {
                std.debug.assert(reply.body.len <= inline_limit);
                observation.respond(pump, ev, &response) catch {};
            }
            return;
        }
    }

    // Reverse proxy traffic is dispatched BEFORE Sluice's own CSRF check so upstream apps
    // manage their own CSRF policies while receiving verified client IP and original Host headers.
    if (operation == .upstream) {
        var route_index: usize = undefined;
        const selected: ?state.routes.MatchedRoute = blk: {
            const host = parsed_head.getHeader("Host");
            if (table.managed_routes) |*control| break :blk control.matchTargetWithIndex(host, parsed_head.path, &route_index);
            const route = table.proxy_config.matchRoute(host, parsed_head.path) orelse break :blk null;
            route_index = (@intFromPtr(route) - @intFromPtr(&table.proxy_config.routes[0])) / @sizeOf(http_server.proxy.ProxyRoute);
            break :blk .{ .proxy = route.* };
        };
        if (selected != null) {
            observation.admission.route = traffic.borrow(route_index, observation.admission.run_epoch);
        } else observation.admission.route = .{ .local = .unmatched };
        if (selected) |*matched| {
            const vary_proxy_origin = cors_origin != null;
            switch (matched.*) {
                .static => |*static_route| {
                    const static_bytes = staticRequestBytes(pump, ev) orelse return;
                    const sroot = static_root orelse {
                        var nf = http_server.Response{ .status = 404, .body = .{ .slice = "static root not configured" } };
                        endpoints.addCorsResponseHeaders(&nf, allow_origin, vary_proxy_origin);
                        observation.respond(pump, ev, &nf) catch {};
                        return;
                    };
                    const slot = opts.responses.acquire() orelse {
                        var busy = http_server.Response{ .status = 503, .body = .{ .slice = "static buffers busy" } };
                        endpoints.addCorsResponseHeaders(&busy, allow_origin, vary_proxy_origin);
                        observation.respond(pump, ev, &busy) catch {};
                        return;
                    };
                    var etag_buf: [64]u8 = undefined;
                    var range_buf: [64]u8 = undefined;
                    var resp = endpoints.handleStaticRoute(
                        io,
                        sroot,
                        static_route.static_dir.slice(),
                        static_route.path_prefix.slice(),
                        static_route.spa_fallback,
                        parsed_head.method,
                        parsed_head.path,
                        static_bytes,
                        &slot.data,
                        &etag_buf,
                        &range_buf,
                    );
                    endpoints.addCorsResponseHeaders(&resp, allow_origin, vary_proxy_origin);
                    respondWithStaticBufSlot(&observation, pump, ev, slot, &resp, allow_origin);
                    return;
                },
                .proxy => |*proxy_route| {
                    // A stop can race this poll batch. The handover pump owns
                    // admission, so work already emitted must still dispatch.
                    if (opts.control.isDraining() and !opts.handover) {
                        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                        proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, 503, "server draining");
                        return;
                    }
                    // Admission targets have no TCP endpoint. Only the scheduler
                    // can acquire and retain their provider grant.
                    const offered = parsed_head.getHeader("Upgrade") orelse "";
                    const websocket = proxy_route.allow_websocket and std.ascii.eqlIgnoreCase(offered, "websocket");
                    const configured = offered.len != 0 and std.mem.eql(u8, offered, proxy_route.upgrade_protocol.slice());
                    if (proxy_route.admission_target == null and ev.stream_id == 0 and (websocket or configured)) {
                        if (ev.body_streaming or proxy_route.upstream_h2c) {
                            if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                            proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, 400, "invalid upgrade");
                            return;
                        }
                        const address = http_server.proxy.parseEndpoint(proxy_route.upstream_host.slice(), proxy_route.upstream_port) catch {
                            proxy_relay.proxyFailure(&observation, pump, ev, .GET, 502, "bad gateway");
                            return;
                        };
                        const timeout_ms = if (io_timeout_ms == 0) proxy_relay.default_io_timeout_ms else io_timeout_ms;
                        const timeouts = proxy_route.ioTimeouts(
                            @as(i64, @min(timeout_ms, proxy_relay.default_connect_timeout_ms)) * std.time.ns_per_ms,
                            @as(i64, timeout_ms) * std.time.ns_per_ms,
                        );
                        const pending = &table.upgrades[ev.slot_idx];
                        pending.* = .{ .observation = observation, .io = io };
                        const now_ns: i64 = @intCast(observation.admission.started.nanoseconds);
                        pump.proxyUpgrade(ev, .{
                            .route = proxy_route,
                            .address = address,
                            .connect_timeout_ns = timeouts.connect_ns,
                            .io_timeout_ns = timeouts.idle_ns,
                            .deadline_ns = proxy_route.deadlineNs(now_ns),
                            .tunnel_idle_ns = if (timeouts.explicit_idle) timeouts.idle_ns else state.origin_queue.tunnel_idle_timeout_ns,
                            .completion = .{ .ctx = pending, .finish = state.Routing.Upgrade.finish },
                        }, now_ns) catch |err| {
                            switch (err) {
                                error.InvalidUpgrade => proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, 400, "invalid upgrade"),
                                error.OutOfMemory => proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, 503, "service unavailable"),
                                else => proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, 502, "bad gateway"),
                            }
                            return;
                        };
                        queued = true;
                        return;
                    }
                    const scheduler = table.queued_origins orelse {
                        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                        proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, 503, "origin scheduler unavailable");
                        return;
                    };
                    const gen_tag: [34]u8 = if (table.managed_routes) |*ctrl| ctrl.tag else @splat(0);
                    scheduler.preparePublication(@intCast(observation.admission.started.nanoseconds), gen_tag, proxy_relay.QueuedProxyHandoff{ .io = io, .pump = pump, .traffic = traffic, .routing = table });
                    // A successful CORS match is either the configured origin or the configured wildcard.
                    scheduler.submitView(proxy_route, gen_tag, ev, &request, if (allow_origin != null) cors_origin else null, vary_proxy_origin, observation.admission) catch |err| {
                        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
                        const status: u16 = if (err == error.QueueFull) 503 else if (err == error.RequestTooLarge) 413 else if (err == error.HeadersTooLarge) 431 else if (err == error.InvalidUpstream or err == error.H2Disabled) 502 else 400;
                        const msg: []const u8 = if (status == 503) "origin queue full" else if (status == 413) "payload too large" else if (status == 431) "headers too large" else if (status == 502) "bad gateway" else "invalid proxy request";
                        proxy_relay.proxyFailure(&observation, pump, ev, parsed_head.method, status, msg);
                        return;
                    };
                    queued = true;
                    return;
                },
            }
        }
        if (ev.body_streaming) pump.abortRequestBody(ev.conn_id, ev.stream_id);
        const nf = http_server.Response{ .status = 404, .body = .{ .slice = "no proxy route" } };
        observation.respond(pump, ev, &nf) catch {};
        return;
    }

    // CSRF Sec-Fetch-Site guard on Sluice's own mutating endpoints (/admin/*, /whip, /upload, app routes).
    if (!http_middleware.checkCsrf(parsed_head.method, parsed_head.getHeader("Sec-Fetch-Site"))) {
        var resp = http_server.Response{ .status = 403, .body = .{ .slice = "csrf blocked" } };
        if (vary_static_origin) endpoints.addCorsResponseHeaders(&resp, allow_origin, true);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    const req_slice = pump.requestBytes(ev) orelse return;
    if (parsed_head.method == .POST and std.mem.eql(u8, parsed_head.path, "/upload")) {
        observation.admission.route = .{ .local = .multipart };
        var json_buf: [endpoints.upload_json_bytes_max]u8 = undefined;
        const resp = endpoints.handleMultipartUpload(req_slice, &json_buf);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (parsed_head.method == .POST and std.mem.eql(u8, parsed_head.path, "/whip")) {
        observation.admission.route = .{ .local = .whip };
        var loc_buf: [64]u8 = undefined;
        var etag_buf: [32]u8 = undefined;
        var sdp_buf: [512]u8 = undefined;
        const resp = endpoints.handleWhipFor(opts.control, req_slice, &loc_buf, &etag_buf, &sdp_buf);
        observation.respond(pump, ev, &resp) catch {};
        return;
    }

    if (std.mem.startsWith(u8, parsed_head.path, "/static/")) {
        observation.admission.route = .{ .local = .static };
        if (static_dir) |sdir| {
            const slot = opts.responses.acquire() orelse {
                var busy = http_server.Response{ .status = 503, .body = .{ .slice = "static buffers busy" } };
                endpoints.addCorsResponseHeaders(&busy, allow_origin, vary_static_origin);
                observation.respond(pump, ev, &busy) catch {};
                return;
            };
            var etag_buf: [64]u8 = undefined;
            var range_buf: [64]u8 = undefined;
            var resp = endpoints.handleStaticFileParsed(io, sdir, parsed_head.method, request_path, req_slice, &slot.data, &etag_buf, &range_buf);
            endpoints.addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
            respondWithStaticBufSlot(&observation, pump, ev, slot, &resp, allow_origin);
        } else {
            var clean_buf: [512]u8 = undefined;
            const status: u16 = if (http_middleware.sanitizeStaticPath(parsed_head.path["/static/".len..], &clean_buf)) |_| 404 else |_| 400;
            var resp = http_server.Response{ .status = status, .body = .{ .slice = "not found" } };
            endpoints.addCorsResponseHeaders(&resp, allow_origin, vary_static_origin);
            observation.respond(pump, ev, &resp) catch {};
        }
        return;
    }

    if (parsed_head.method == .GET and std.mem.eql(u8, parsed_head.path, "/events")) {
        observation.admission.route = .{ .local = .sse };
        if (ev.stream_id > 0) {
            const sse_payload = "id: 1\nevent: tick\ndata: hello-sse\n\nid: 2\nevent: tick\ndata: world-sse\n\n";
            var resp = http_server.Response{
                .status = 200,
                .content_type = "text/event-stream",
                .body = .{ .slice = sse_payload },
            };
            _ = resp.addHeader("Cache-Control", "no-cache");
            observation.respond(pump, ev, &resp) catch {};
        } else {
            pump.beginSse(ev.conn_id) catch |err| {
                traffic.responseFailed(observation.admission.run_epoch, err);
                return pump.closeConn(ev.conn_id);
            };
            observation.status = 200;
            pump.sendSseEvent(ev.conn_id, "1", "tick", "hello-sse", null) catch return pump.closeConn(ev.conn_id);
            pump.sendSseEvent(ev.conn_id, "2", "tick", "world-sse", null) catch return pump.closeConn(ev.conn_id);
        }
        return;
    }

    if (parsed_head.method == .GET and std.mem.eql(u8, parsed_head.path, "/ws")) {
        observation.admission.route = .{ .local = .websocket };
        if (ev.stream_id > 0) {
            const bad = http_server.Response{ .status = 400, .body = .{ .slice = "websocket upgrade requires HTTP/1.1" } };
            observation.respond(pump, ev, &bad) catch {};
            return;
        }
        if (parsed_head.getHeader("Sec-WebSocket-Key")) |ws_key| {
            pump.upgradeWebSocket(ev.conn_id, ws_key) catch |err| {
                traffic.responseFailed(observation.admission.run_epoch, err);
                return pump.closeConn(ev.conn_id);
            };
            observation.status = 101;
        } else {
            const bad = http_server.Response{ .status = 400, .body = .{ .slice = "missing key" } };
            observation.respond(pump, ev, &bad) catch {};
        }
        return;
    }

    var reply_scratch: [8192]u8 = undefined;
    observation.enterApplication(parsed_head.method, request_path);
    var resp = app.dispatchRawWithContext(req_slice, peer_cert_ptr, ev.now_ns, &observation, &reply_scratch);
    if (resp.status == 425) observation.admission.route = .{ .local = .rejected };
    if (allow_origin) |ao| {
        _ = resp.addHeader("Access-Control-Allow-Origin", ao);
    }
    const app_inline_limit = endpoints.inlineResponseLimit(ev.stream_id, allow_origin);
    if (resp.body == .slice and resp.body.slice.len > app_inline_limit) {
        const sl = resp.body.slice;
        const slot = opts.responses.acquire() orelse {
            const busy = http_server.Response{ .status = 503, .body = .{ .slice = "response buffers busy" } };
            observation.respond(pump, ev, &busy) catch {};
            return;
        };
        if (sl.len > slot.data.len) {
            state.StaticBufSlot.releaseFn(slot);
            const too_large = http_server.Response{ .status = 500, .body = .{ .slice = "response too large" } };
            observation.respond(pump, ev, &too_large) catch {};
            return;
        }
        @memcpy(slot.data[0..sl.len], sl);
        slot.start = 0;
        slot.len = sl.len;
        slot.off = 0;
        resp.body = .{ .stream = .{
            .ctx = slot,
            .nextFn = state.StaticBufSlot.nextFn,
            .releaseFn = state.StaticBufSlot.releaseFn,
        } };
    }
    observation.respondOwned(pump, ev, &resp);
}

test {
    _ = @import("route_control_dispatch_test.zig");
}

test "a static response refused by the transport is counted by reason and frees its buffer" {
    const t = std.testing;
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    state.testEmptyConnectionTable(pump);
    const responses = try t.allocator.create(state.Responses);
    defer t.allocator.destroy(responses);
    responses.* = .{};

    var control: state.Control = .{};
    var observation = state.Observation.start(t.io, traffic, &control);
    observation.admission.route = .{ .local = .static };
    observation.method = .GET;
    const slot = responses.acquire().?;
    @memcpy(slot.data[0..5], "hello");
    var resp: http_server.Response = .{ .status = 200, .body = .{ .slice = slot.data[0..5] } };
    // The client disconnected between the request event and its dispatch.
    const ev: http_server.stream_pump.HttpRequestEvent = .{ .conn_id = 7, .slot_idx = 0, .stream_id = 0, .raw_len = 0, .now_ns = 0 };
    respondWithStaticBufSlot(&observation, pump, ev, slot, &resp, null);
    observation.finish(t.io);

    try t.expectEqual(null, observation.status);
    try t.expectEqual(0, responses.inUse());
    try t.expectEqual(1, traffic.response_failures.get(.client_gone));
    const scrape = try traffic.buildMetricsScrape();
    defer state.meters.Scrape.release(scrape);
    const body = scrape.bytes.written();
    try t.expect(std.mem.find(u8, body, "sluice_response_failures_total{reason=\"client_gone\"} 1\n") != null);
    try t.expect(std.mem.find(u8, body, "sluice_response_failures_total{reason=\"write_failed\"} 0\n") != null);
    try t.expect(std.mem.find(u8, body, "sluice_route_requests_canceled_total{route=\"static\",host=\"\",upstream=\"\"} 1\n") != null);
}

/// Dispatches one HTTP/1 request on a connection that refuses its response
/// start. The slot is filled in by hand because opening one needs TLS.
fn expectRefusedStartCounted(raw: []const u8, comptime route: []const u8) !void {
    const t = std.testing;
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    state.testEmptyConnectionTable(pump);
    pump.upload_notice = null;
    pump.active_conns = 1;
    pump.ev_head = 0;
    pump.ev_count = 0;
    const conn = &pump.slots[0];
    conn.* = .{
        .active = true,
        .conn_id = 7,
        // Refused with HandshakeIncomplete.
        .handshake_done = false,
        .request_dispatched = true,
        .ready_raw_len = @intCast(raw.len),
        .req_len = @intCast(raw.len),
        .req_spans = try @import("http_wire").parseHttp1HeadSpans(raw),
    };
    @memcpy(conn.req_buf[0..raw.len], raw);

    var control: state.Control = .{};
    var app: admin_handlers.AppServer = .{};
    const ev: http_server.stream_pump.HttpRequestEvent = .{ .conn_id = 7, .slot_idx = 0, .stream_id = 0, .raw_len = @intCast(raw.len), .now_ns = 0 };
    dispatchPumpRequestWithOptions(t.io, pump, &app, ev, .{ .control = &control, .traffic = traffic });

    try t.expect(!conn.active);
    var expected: @TypeOf(traffic.response_failures) = .initFill(0);
    expected.set(.not_ready, 1);
    try t.expectEqual(expected, traffic.response_failures);
    const scrape = try traffic.buildMetricsScrape();
    defer state.meters.Scrape.release(scrape);
    const body = scrape.bytes.written();
    try t.expect(std.mem.find(u8, body, "sluice_response_failures_total{reason=\"not_ready\"} 1\n") != null);
    try t.expect(std.mem.find(u8, body, "sluice_route_requests_canceled_total{route=\"" ++ route ++ "\",host=\"\",upstream=\"\"} 1\n") != null);
}

test "a refused HTTP/1 /events response start is counted by reason" {
    try expectRefusedStartCounted("GET /events HTTP/1.1\r\nHost: example.test\r\n\r\n", "sse");
}

test "a refused HTTP/1 /ws upgrade response is counted by reason" {
    try expectRefusedStartCounted("GET /ws HTTP/1.1\r\nHost: example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n", "websocket");
}

test "a refusal from before a traffic reset stays out of the next run" {
    const t = std.testing;
    const traffic = try t.allocator.create(state.Traffic);
    defer t.allocator.destroy(traffic);
    traffic.* = .{};
    const pump = try t.allocator.create(state.ServerPump);
    defer t.allocator.destroy(pump);
    state.testEmptyConnectionTable(pump);

    var control: state.Control = .{};
    const ev: http_server.stream_pump.HttpRequestEvent = .{ .conn_id = 7, .slot_idx = 0, .stream_id = 0, .raw_len = 0, .now_ns = 0 };
    const resp: http_server.Response = .{ .status = 200 };
    const wire = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    var stale = state.Observation.start(t.io, traffic, &control);
    stale.admission.route = .{ .local = .static };
    traffic.reset();
    try t.expectError(error.UnknownConn, stale.respond(pump, ev, &resp));
    try t.expectError(error.UnknownConn, stale.respondRaw(pump, ev, wire, 200));
    stale.finish(t.io);
    const scrape = try traffic.buildMetricsScrape();
    defer state.meters.Scrape.release(scrape);
    const body = scrape.bytes.written();
    try t.expect(std.mem.find(u8, body, "sluice_response_failures_total{reason=\"client_gone\"} 0\n") != null);
    try t.expect(std.mem.find(u8, body, "sluice_route_requests_canceled_total{route=\"static\"") == null);

    var fresh = state.Observation.start(t.io, traffic, &control);
    try t.expectError(error.UnknownConn, fresh.respond(pump, ev, &resp));
    try t.expectError(error.UnknownConn, fresh.respondRaw(pump, ev, wire, 200));
    try t.expectEqual(2, traffic.response_failures.get(.client_gone));
}

test "managed static streaming upload keeps its head through abort and returns method refusal" {
    const raw = "POST /docs HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    const Pump = struct {
        aborted: bool = false,

        fn requestBytes(self: *@This(), _: http_server.stream_pump.HttpRequestEvent) ?[]const u8 {
            return if (self.aborted) null else raw;
        }

        fn abortRequestBody(self: *@This(), _: u32, _: i32) void {
            self.aborted = true;
        }
    };
    var pump: Pump = .{};
    const ev: http_server.stream_pump.HttpRequestEvent = .{ .conn_id = 1, .slot_idx = 0, .stream_id = 1, .raw_len = raw.len, .now_ns = 1, .body_streaming = true };
    const bytes = staticRequestBytes(&pump, ev) orelse return error.MissingStaticHeaders;
    try std.testing.expect(pump.aborted and pump.requestBytes(ev) == null);
    try std.testing.expectEqualStrings(raw, bytes);
    var file: [64]u8 = undefined;
    var etag: [64]u8 = undefined;
    var range: [64]u8 = undefined;
    const resp = endpoints.handleStaticRoute(std.testing.io, ".", ".", "/docs", false, .POST, "/docs", bytes, &file, &etag, &range);
    try std.testing.expectEqual(405, resp.status);
}
