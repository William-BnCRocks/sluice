//! acme/tls_transport: Adapts Sluice's TLS 1.3 client (`client.requestTls13`) to the ACME
//! `Transport` interface. The client module is a comptime parameter so this package keeps
//! no build-graph dependency on it; pass `@import("client")` from the integrating binary.

const std = @import("std");
const assert = std.debug.assert;
const core_io = @import("core_io");
const rfc8555 = @import("rfc8555.zig");
const transport_mod = @import("transport.zig");

const Transport = transport_mod.Transport;
const Response = transport_mod.Response;

pub const wire_scratch_bytes_max: usize = 32 * 1024;
pub const server_name_bytes_max: usize = 255;
pub const user_agent = "sluice-acme/1";

/// Maps an ACME endpoint host and port to the address to dial. Implementations decide how
/// names are resolved; `client.requestTls13` still applies its SSRF policy to the result.
pub const Resolver = struct {
    ctx: *anyopaque,
    resolveFn: *const fn (ctx: *anyopaque, host: []const u8, port: u16) anyerror!core_io.Address,

    pub fn resolve(self: Resolver, host: []const u8, port: u16) anyerror!core_io.Address {
        return self.resolveFn(self.ctx, host, port);
    }
};

pub fn ClientTlsTransport(comptime client: type) type {
    const RequestOptions = client.RequestOptions;
    const Header = @typeInfo(@FieldType(RequestOptions, "headers")).pointer.child;
    const SsrfPolicy = @FieldType(RequestOptions, "ssrf_policy");

    return struct {
        const Self = @This();

        pub const Options = struct {
            /// Custom trust anchor PEM bundle (for example a private CA). When set, replaces
            /// the system trust store so callers must supply a complete trust bundle; peer
            /// verification is never disabled.
            cacert_pem_path: ?[]const u8 = null,
            ssrf_policy: SsrfPolicy = .{},
            read_timeout_ms: u32 = 10_000,
            write_timeout_ms: u32 = 10_000,
            total_timeout_ms: u32 = 30_000,
        };

        io: std.Io,
        resolver: Resolver,
        options: Options = .{},
        wire_scratch: [wire_scratch_bytes_max]u8 = undefined,

        pub fn transport(self: *Self) Transport {
            return .{ .ctx = self, .exchangeFn = exchange };
        }

        fn exchange(ctx: *anyopaque, req: rfc8555.OutboundRequest, resp_buf: []u8) anyerror!Response {
            const self: *Self = @ptrCast(@alignCast(ctx));
            const parts = try transport_mod.splitHttpsUrl(req.url);
            if (parts.host.len > server_name_bytes_max) return error.InvalidUrl;
            const addr = try self.resolver.resolve(parts.host, parts.port);

            var server_name_buf: [server_name_bytes_max:0]u8 = @splat(0);
            @memcpy(server_name_buf[0..parts.host.len], parts.host);
            const server_name: [:0]const u8 = server_name_buf[0..parts.host.len :0];

            var headers: [3]Header = undefined;
            const headers_len = buildHeaders(req, &headers);

            var resp = try client.requestTls13(self.io, addr, .{
                .request = .{
                    .method = switch (req.method) {
                        .GET => .GET,
                        .HEAD => .HEAD,
                        .POST => .POST,
                    },
                    .path = parts.target,
                    .host = parts.authority,
                    .headers = headers[0..headers_len],
                    .body = req.body,
                    .ssrf_policy = self.options.ssrf_policy,
                    .read_timeout_ms = self.options.read_timeout_ms,
                    .write_timeout_ms = self.options.write_timeout_ms,
                    .total_timeout_ms = self.options.total_timeout_ms,
                    .max_body_bytes = resp_buf.len,
                    .keep_alive = false,
                },
                .server_name = server_name,
                .verify_peer = true,
                .cacert_pem_path = self.options.cacert_pem_path,
            }, &self.wire_scratch, resp_buf);

            return .{
                .status = resp.status,
                .replay_nonce = resp.getHeader("Replay-Nonce"),
                .location = resp.getHeader("Location"),
                .retry_after = resp.getHeader("Retry-After"),
                .content_type = resp.getHeader("Content-Type"),
                .body = resp.body,
            };
        }

        fn buildHeaders(req: rfc8555.OutboundRequest, out: *[3]Header) usize {
            var n: usize = 0;
            out[n] = .{ .name = "User-Agent", .value = user_agent };
            n += 1;
            if (req.content_type) |ct| {
                out[n] = .{ .name = "Content-Type", .value = ct };
                n += 1;
            }
            if (req.accept) |acc| {
                out[n] = .{ .name = "Accept", .value = acc };
                n += 1;
            }
            assert(n <= out.len);
            return n;
        }
    };
}

/// Shape-compatible stand-in for the client module, recording what the adapter passes in.
const StubClient = struct {
    pub const Method = enum { GET, HEAD, POST, PUT };
    pub const Header = struct { name: []const u8, value: []const u8 };
    pub const SsrfPolicy = struct { allow_loopback: bool = false };
    pub const RequestOptions = struct {
        method: Method = .GET,
        path: []const u8 = "/",
        host: []const u8 = "localhost",
        headers: []const Header = &.{},
        body: []const u8 = "",
        ssrf_policy: SsrfPolicy = .{},
        read_timeout_ms: u32 = 5_000,
        write_timeout_ms: u32 = 5_000,
        total_timeout_ms: u32 = 30_000,
        max_body_bytes: u64 = 48 * 1024,
        keep_alive: bool = false,
    };
    pub const TlsRequestOptions = struct {
        request: RequestOptions = .{},
        server_name: [:0]const u8 = "localhost",
        verify_peer: bool = true,
        cacert_pem_path: ?[]const u8 = null,
    };
    pub const ClientResponse = struct {
        status: u16,
        headers: []const Header,
        body: []const u8,

        pub fn getHeader(self: *const ClientResponse, name: []const u8) ?[]const u8 {
            for (self.headers) |h| {
                if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
            }
            return null;
        }
    };

    var last_addr: core_io.Address = undefined;
    var last_method: Method = .PUT;
    var last_path_buf: [128]u8 = undefined;
    var last_path_len: usize = 0;
    var last_host_buf: [128]u8 = undefined;
    var last_host_len: usize = 0;
    var last_sni_buf: [128]u8 = undefined;
    var last_sni_len: usize = 0;
    var last_verify_peer = false;
    var last_header_count: usize = 0;
    var last_content_type_seen = false;
    var last_user_agent_seen = false;

    const canned_headers = [_]Header{
        .{ .name = "replay-nonce", .value = "nonce-from-stub" },
        .{ .name = "Location", .value = "https://ca.test/acct/1" },
        .{ .name = "Retry-After", .value = "5" },
    };

    pub fn requestTls13(
        io: std.Io,
        addr: core_io.Address,
        opts: TlsRequestOptions,
        wire_scratch: []u8,
        resp_buf: []u8,
    ) !ClientResponse {
        _ = io;
        _ = wire_scratch;
        last_addr = addr;
        last_method = opts.request.method;
        @memcpy(last_path_buf[0..opts.request.path.len], opts.request.path);
        last_path_len = opts.request.path.len;
        @memcpy(last_host_buf[0..opts.request.host.len], opts.request.host);
        last_host_len = opts.request.host.len;
        @memcpy(last_sni_buf[0..opts.server_name.len], opts.server_name);
        last_sni_len = opts.server_name.len;
        last_verify_peer = opts.verify_peer;
        last_header_count = opts.request.headers.len;
        last_content_type_seen = false;
        last_user_agent_seen = false;
        for (opts.request.headers) |h| {
            if (std.mem.eql(u8, h.name, "Content-Type") and std.mem.eql(u8, h.value, "application/jose+json")) last_content_type_seen = true;
            if (std.mem.eql(u8, h.name, "User-Agent")) last_user_agent_seen = true;
        }
        const body = "{\"status\":\"valid\"}";
        @memcpy(resp_buf[0..body.len], body);
        return .{ .status = 201, .headers = &canned_headers, .body = resp_buf[0..body.len] };
    }
};

const FixedResolver = struct {
    addr: core_io.Address,
    seen_host_buf: [64]u8 = undefined,
    seen_host_len: usize = 0,
    seen_port: u16 = 0,

    fn resolver(self: *FixedResolver) Resolver {
        return .{ .ctx = self, .resolveFn = resolve };
    }

    fn resolve(ctx: *anyopaque, host: []const u8, port: u16) anyerror!core_io.Address {
        const self: *FixedResolver = @ptrCast(@alignCast(ctx));
        @memcpy(self.seen_host_buf[0..host.len], host);
        self.seen_host_len = host.len;
        self.seen_port = port;
        return .{ .ip_v4 = self.addr.ip_v4, .port = port };
    }
};

test "ClientTlsTransport maps ACME requests onto requestTls13 with SNI, Host, headers, and peer verification" {
    const Adapter = ClientTlsTransport(StubClient);
    var res = FixedResolver{ .addr = .{ .ip_v4 = .{ 192, 0, 2, 10 }, .port = 0 } };
    var adapter = Adapter{ .io = std.testing.io, .resolver = res.resolver() };
    const t = adapter.transport();

    var resp_buf: [256]u8 = undefined;
    const resp = try t.exchange(.{
        .method = .POST,
        .url = "https://ca.test:14000/acme/new-acct",
        .content_type = "application/jose+json",
        .accept = "application/json",
        .body = "{}",
    }, &resp_buf);

    try std.testing.expectEqualStrings("ca.test", res.seen_host_buf[0..res.seen_host_len]);
    try std.testing.expectEqual(@as(u16, 14000), res.seen_port);
    try std.testing.expectEqual(@as(u16, 14000), StubClient.last_addr.port);
    try std.testing.expectEqual(StubClient.Method.POST, StubClient.last_method);
    try std.testing.expectEqualStrings("/acme/new-acct", StubClient.last_path_buf[0..StubClient.last_path_len]);
    try std.testing.expectEqualStrings("ca.test:14000", StubClient.last_host_buf[0..StubClient.last_host_len]);
    try std.testing.expectEqualStrings("ca.test", StubClient.last_sni_buf[0..StubClient.last_sni_len]);
    try std.testing.expect(StubClient.last_verify_peer);
    try std.testing.expectEqual(@as(usize, 3), StubClient.last_header_count);
    try std.testing.expect(StubClient.last_content_type_seen);
    try std.testing.expect(StubClient.last_user_agent_seen);

    try std.testing.expectEqual(@as(u16, 201), resp.status);
    try std.testing.expectEqualStrings("nonce-from-stub", resp.replay_nonce.?);
    try std.testing.expectEqualStrings("https://ca.test/acct/1", resp.location.?);
    try std.testing.expectEqualStrings("5", resp.retry_after.?);
    try std.testing.expectEqual(@as(?[]const u8, null), resp.content_type);
    try std.testing.expectEqualStrings("{\"status\":\"valid\"}", resp.body);

    _ = try t.exchange(.{ .method = .HEAD, .url = "https://ca.test/acme/new-nonce", .content_type = null, .accept = null, .body = "" }, &resp_buf);
    try std.testing.expectEqual(StubClient.Method.HEAD, StubClient.last_method);
    try std.testing.expectEqual(@as(u16, 443), res.seen_port);
    try std.testing.expectEqual(@as(usize, 1), StubClient.last_header_count);
}

test "ClientTlsTransport rejects non-https and userinfo URLs before resolving or dialing" {
    const Adapter = ClientTlsTransport(StubClient);
    var res = FixedResolver{ .addr = .{ .ip_v4 = .{ 192, 0, 2, 10 }, .port = 0 } };
    var adapter = Adapter{ .io = std.testing.io, .resolver = res.resolver() };
    const t = adapter.transport();
    var resp_buf: [64]u8 = undefined;
    try std.testing.expectError(error.InvalidUrl, t.exchange(.{ .method = .GET, .url = "http://ca.test/dir", .content_type = null, .accept = null, .body = "" }, &resp_buf));
    try std.testing.expectError(error.InvalidUrl, t.exchange(.{ .method = .GET, .url = "https://u@ca.test/dir", .content_type = null, .accept = null, .body = "" }, &resp_buf));
    try std.testing.expectEqual(@as(usize, 0), res.seen_host_len);
}
