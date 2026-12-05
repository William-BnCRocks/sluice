//! acme/fake_ca: Deterministic in-memory RFC 8555 CA behind the `Transport` interface for
//! driver tests. Verifies every JWS (ES256 signature, `url`, single-use `nonce`, `jwk`/`kid`
//! binding, order ownership), validates HTTP-01 through a live `Http01Responder`, and
//! exposes fault-injection knobs and counters.

const std = @import("std");
const assert = std.debug.assert;
const rfc8555 = @import("rfc8555.zig");
const transport_mod = @import("transport.zig");

const Ecdsa = std.crypto.sign.ecdsa.EcdsaP256Sha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const b64url = std.base64.url_safe_no_pad;
const Response = transport_mod.Response;

pub const base_url = "https://ca.test";
pub const directory_url = base_url ++ "/dir";
pub const accounts_max: usize = 4;
pub const orders_max: usize = 4;
pub const identifiers_max: usize = rfc8555.identifiers_max;
pub const nonces_max: usize = 1024;
pub const log_max: usize = 128;

pub const leaf_pem = "-----BEGIN CERTIFICATE-----\nMAwwAgUAMAIFAAMCAAE=\n-----END CERTIFICATE-----\n" ++
    "-----BEGIN CERTIFICATE-----\nMAwwAgUAMAIFAAMCAAI=\n-----END CERTIFICATE-----\n";

pub const Faults = struct {
    /// 1-based POST index answered with `badNonce` (nonce still consumed); 0 disables.
    bad_nonce_on_post: u32 = 0,
    /// Consecutive `badNonce` answers starting at `bad_nonce_on_post`.
    bad_nonce_repeat: u32 = 1,
    /// 1-based POST index whose response omits `Replay-Nonce`; 0 disables.
    omit_nonce_on_post: u32 = 0,
    /// Answer the first `newOrder` with 429 and this `Retry-After`.
    rate_limit_new_order: ?[]const u8 = null,
    /// Answer the first `HEAD /nonce` with 503 and this `Retry-After`.
    rate_limit_head_nonce: ?[]const u8 = null,
    /// Order polls answered `pending` after every authorization is valid.
    pending_polls_before_ready: u32 = 0,
    /// Order polls answered `processing` after finalize.
    processing_polls: u32 = 0,
    order_retry_after: ?[]const u8 = null,
    /// Add an authorization for an identifier the client never requested.
    extra_unrequested_authz: bool = false,
    /// Report this identifier in every authorization instead of the real one.
    authz_identifier_override: ?[]const u8 = null,
    /// Mark the authorization invalid when its challenge is acknowledged.
    reject_challenges: bool = false,
    /// Answer requests whose path starts with this prefix with `fail_status`.
    fail_path_prefix: ?[]const u8 = null,
    fail_status: u16 = 500,
    cert_body_override: ?[]const u8 = null,
    new_account_location_override: ?[]const u8 = null,
    /// 1-based exchange index that fails at the transport layer; 0 disables.
    transport_error_on_exchange: u32 = 0,
};

pub const Stats = struct {
    exchanges: u32 = 0,
    posts: u32 = 0,
    heads: u32 = 0,
    new_account_calls: u32 = 0,
    accounts_created: u32 = 0,
    new_order_calls: u32 = 0,
    kid_posts: u32 = 0,
    nonce_replays: u32 = 0,
    unknown_nonces: u32 = 0,
    bad_nonce_injected: u32 = 0,
    challenge_acks: u32 = 0,
    challenge_validation_failures: u32 = 0,
    finalize_calls: u32 = 0,
    cert_downloads: u32 = 0,
    signature_failures: u32 = 0,
};

const Account = struct {
    thumbprint: [43]u8 = undefined,
    public_key: Ecdsa.PublicKey = undefined,
};

const AuthzStatus = enum { pending, valid, invalid };
const OrderStatus = enum { pending, ready, processing, valid, invalid };

const Order = struct {
    account: usize = 0,
    status: OrderStatus = .pending,
    identifier_bufs: [identifiers_max + 1][rfc8555.domain_bytes_max]u8 = undefined,
    identifier_lens: [identifiers_max + 1]u16 = @splat(0),
    authz_count: u8 = 0,
    authz_status: [identifiers_max + 1]AuthzStatus = @splat(.pending),
    pending_polls_left: u32 = 0,
    processing_polls_left: u32 = 0,
    csr_len: usize = 0,

    fn identifier(self: *const Order, idx: usize) []const u8 {
        return self.identifier_bufs[idx][0..self.identifier_lens[idx]];
    }
};

pub const LogEntry = struct {
    method: rfc8555.HttpMethod = .GET,
    path_buf: [64]u8 = undefined,
    path_len: u8 = 0,

    pub fn path(self: *const LogEntry) []const u8 {
        return self.path_buf[0..self.path_len];
    }
};

pub const FakeCa = struct {
    faults: Faults = .{},
    stats: Stats = .{},
    /// When set, acknowledging an HTTP-01 challenge fetches the key authorization from
    /// this responder exactly as a validating CA would.
    responder: ?*const rfc8555.Http01Responder = null,

    accounts: [accounts_max]Account = @splat(.{}),
    account_count: usize = 0,
    orders: [orders_max]Order = @splat(.{}),
    order_count: usize = 0,

    next_nonce: u32 = 1,
    nonce_used: std.bit_set.ArrayBitSet(usize, nonces_max) = .empty,
    bad_nonce_left: u32 = 0,
    rate_limited_once: bool = false,
    head_nonce_rate_limited_once: bool = false,

    log: [log_max]LogEntry = @splat(.{}),
    log_count: usize = 0,

    nonce_out_buf: [32]u8 = undefined,
    location_buf: [128]u8 = undefined,
    payload_buf: [8192]u8 = undefined,
    json_mem: [32 * 1024]u8 = undefined,

    pub fn transport(self: *FakeCa) transport_mod.Transport {
        return .{ .ctx = self, .exchangeFn = exchange };
    }

    pub fn requestLog(self: *const FakeCa) []const LogEntry {
        return self.log[0..@min(self.log_count, log_max)];
    }

    pub fn countRequests(self: *const FakeCa, method: rfc8555.HttpMethod, path_prefix: []const u8) usize {
        var n: usize = 0;
        for (self.requestLog()) |*e| {
            if (e.method == method and std.mem.startsWith(u8, e.path(), path_prefix)) n += 1;
        }
        return n;
    }

    pub fn lastOrderCsrLen(self: *const FakeCa) usize {
        if (self.order_count == 0) return 0;
        return self.orders[self.order_count - 1].csr_len;
    }

    pub fn lastOrderIdentifierCount(self: *const FakeCa) usize {
        if (self.order_count == 0) return 0;
        return self.orders[self.order_count - 1].authz_count;
    }

    fn exchange(ctx: *anyopaque, req: rfc8555.OutboundRequest, resp_buf: []u8) anyerror!Response {
        const self: *FakeCa = @ptrCast(@alignCast(ctx));
        self.stats.exchanges += 1;
        if (self.faults.transport_error_on_exchange == self.stats.exchanges) return error.ConnectionResetByPeer;
        if (!std.mem.startsWith(u8, req.url, base_url)) return error.UnexpectedHost;
        const path = req.url[base_url.len..];
        self.record(req.method, path);

        if (req.method != .POST) {
            if (self.faults.fail_path_prefix) |prefix| {
                if (std.mem.startsWith(u8, path, prefix)) {
                    return self.problem(resp_buf, self.faults.fail_status, "serverInternal", false);
                }
            }
        }

        switch (req.method) {
            .GET => {
                if (!std.mem.eql(u8, path, "/dir")) return self.problem(resp_buf, 404, "malformed", false);
                const body = try std.fmt.bufPrint(resp_buf, "{{\"newNonce\":\"{s}/nonce\",\"newAccount\":\"{s}/acct\",\"newOrder\":\"{s}/order\",\"meta\":{{}}}}", .{ base_url, base_url, base_url });
                return .{ .status = 200, .content_type = "application/json", .body = body };
            },
            .HEAD => {
                self.stats.heads += 1;
                if (!std.mem.eql(u8, path, "/nonce")) return self.problem(resp_buf, 404, "malformed", false);
                if (self.faults.rate_limit_head_nonce) |ra| {
                    if (!self.head_nonce_rate_limited_once) {
                        self.head_nonce_rate_limited_once = true;
                        var p_resp = try self.problem(resp_buf, 503, "rateLimited", false);
                        p_resp.retry_after = ra;
                        return p_resp;
                    }
                }
                return .{ .status = 200, .replay_nonce = self.issueNonce() };
            },
            .POST => return self.handlePost(req, path, resp_buf),
        }
    }

    fn record(self: *FakeCa, method: rfc8555.HttpMethod, path: []const u8) void {
        if (self.log_count < log_max) {
            const e = &self.log[self.log_count];
            e.method = method;
            const n = @min(path.len, e.path_buf.len);
            @memcpy(e.path_buf[0..n], path[0..n]);
            e.path_len = @intCast(n);
        }
        self.log_count += 1;
    }

    fn issueNonce(self: *FakeCa) []const u8 {
        const id = self.next_nonce;
        self.next_nonce += 1;
        return std.fmt.bufPrint(&self.nonce_out_buf, "nonce-{d}", .{id}) catch unreachable;
    }

    fn problem(self: *FakeCa, resp_buf: []u8, status: u16, kind: []const u8, with_nonce: bool) !Response {
        const body = try std.fmt.bufPrint(resp_buf, "{{\"type\":\"urn:ietf:params:acme:error:{s}\",\"detail\":\"fake\"}}", .{kind});
        return .{
            .status = status,
            .replay_nonce = if (with_nonce) self.issueNonce() else null,
            .content_type = "application/problem+json",
            .body = body,
        };
    }

    const Verified = struct {
        payload: []const u8,
        /// Registered account that signed with `kid`, or null for a `jwk`-signed request.
        account: ?usize,
        jwk_public_key: ?Ecdsa.PublicKey,
        jwk_thumbprint: [43]u8,
    };

    const VerifyFailure = error{ BadNonce, Malformed, Unauthorized, BadSignature };

    fn verifyJws(self: *FakeCa, req: rfc8555.OutboundRequest, fba: *std.heap.FixedBufferAllocator) VerifyFailure!Verified {
        const Flattened = struct { protected: []const u8, payload: []const u8, signature: []const u8 };
        const Jwk = struct { crv: []const u8, kty: []const u8, x: []const u8, y: []const u8 };
        const Protected = struct {
            alg: []const u8,
            nonce: []const u8,
            url: []const u8,
            kid: ?[]const u8 = null,
            jwk: ?Jwk = null,
        };
        if (req.content_type == null or !std.mem.eql(u8, req.content_type.?, "application/jose+json")) return error.Malformed;
        const alloc = fba.allocator();
        const flat = std.json.parseFromSliceLeaky(Flattened, alloc, req.body, .{}) catch return error.Malformed;

        var prot_json_buf: [2048]u8 = undefined;
        const prot_json = decodeB64(flat.protected, &prot_json_buf) catch return error.Malformed;
        const prot = std.json.parseFromSliceLeaky(Protected, alloc, prot_json, .{}) catch return error.Malformed;
        if (!std.mem.eql(u8, prot.alg, "ES256")) return error.Malformed;
        if (!std.mem.eql(u8, prot.url, req.url)) return error.Unauthorized;
        if ((prot.kid == null) == (prot.jwk == null)) return error.Malformed;

        try self.consumeNonce(prot.nonce);

        var out = Verified{ .payload = "", .account = null, .jwk_public_key = null, .jwk_thumbprint = undefined };
        const public_key: Ecdsa.PublicKey = if (prot.jwk) |jwk| blk: {
            if (!std.mem.eql(u8, jwk.crv, "P-256") or !std.mem.eql(u8, jwk.kty, "EC")) return error.Malformed;
            var sec1: [65]u8 = undefined;
            sec1[0] = 0x04;
            const x = decodeB64(jwk.x, sec1[1..33]) catch return error.Malformed;
            const y = decodeB64(jwk.y, sec1[33..65]) catch return error.Malformed;
            if (x.len != 32 or y.len != 32) return error.Malformed;
            const pk = Ecdsa.PublicKey.fromSec1(&sec1) catch return error.Malformed;
            var canonical_buf: [256]u8 = undefined;
            const canonical = std.fmt.bufPrint(&canonical_buf, "{{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"{s}\",\"y\":\"{s}\"}}", .{ jwk.x, jwk.y }) catch return error.Malformed;
            var digest: [32]u8 = undefined;
            Sha256.hash(canonical, &digest, .{});
            _ = b64url.Encoder.encode(&out.jwk_thumbprint, &digest);
            out.jwk_public_key = pk;
            break :blk pk;
        } else blk: {
            const kid = prot.kid.?;
            const idx = parseIndexAfter(kid, base_url ++ "/acct/") orelse return error.Unauthorized;
            if (idx >= self.account_count) return error.Unauthorized;
            out.account = idx;
            self.stats.kid_posts += 1;
            break :blk self.accounts[idx].public_key;
        };

        var sig_bytes: [Ecdsa.Signature.encoded_length]u8 = undefined;
        const sig_raw = decodeB64(flat.signature, &sig_bytes) catch return error.BadSignature;
        if (sig_raw.len != sig_bytes.len) return error.BadSignature;
        var signing_input_buf: [16 * 1024]u8 = undefined;
        const signing_input = std.fmt.bufPrint(&signing_input_buf, "{s}.{s}", .{ flat.protected, flat.payload }) catch return error.Malformed;
        const sig = Ecdsa.Signature.fromBytes(sig_bytes);
        sig.verify(signing_input, public_key) catch return error.BadSignature;

        out.payload = decodeB64(flat.payload, &self.payload_buf) catch return error.Malformed;
        return out;
    }

    fn consumeNonce(self: *FakeCa, nonce: []const u8) VerifyFailure!void {
        const id = parseIndexAfter(nonce, "nonce-") orelse {
            self.stats.unknown_nonces += 1;
            return error.BadNonce;
        };
        if (id == 0 or id >= self.next_nonce or id >= nonces_max) {
            self.stats.unknown_nonces += 1;
            return error.BadNonce;
        }
        if (self.nonce_used.isSet(id)) {
            self.stats.nonce_replays += 1;
            return error.BadNonce;
        }
        self.nonce_used.set(id);
    }

    fn handlePost(self: *FakeCa, req: rfc8555.OutboundRequest, path: []const u8, resp_buf: []u8) !Response {
        self.stats.posts += 1;
        const post_index = self.stats.posts;
        var fba = std.heap.FixedBufferAllocator.init(&self.json_mem);
        const v = self.verifyJws(req, &fba) catch |err| switch (err) {
            error.BadNonce => return self.problem(resp_buf, 400, "badNonce", true),
            error.Malformed => return self.problem(resp_buf, 400, "malformed", true),
            error.Unauthorized => return self.problem(resp_buf, 403, "unauthorized", true),
            error.BadSignature => {
                self.stats.signature_failures += 1;
                return self.problem(resp_buf, 400, "badSignatureAlgorithm", true);
            },
        };

        if (self.faults.bad_nonce_on_post != 0 and post_index == self.faults.bad_nonce_on_post) {
            self.bad_nonce_left = self.faults.bad_nonce_repeat;
        }
        if (self.bad_nonce_left > 0) {
            self.bad_nonce_left -= 1;
            self.stats.bad_nonce_injected += 1;
            return self.problem(resp_buf, 400, "badNonce", true);
        }

        if (self.faults.fail_path_prefix) |prefix| {
            if (std.mem.startsWith(u8, path, prefix)) {
                return self.problem(resp_buf, self.faults.fail_status, "serverInternal", true);
            }
        }

        var resp = try self.route(path, v, resp_buf, &fba);
        if (self.faults.omit_nonce_on_post == post_index) {
            resp.replay_nonce = null;
        } else if (resp.replay_nonce == null) {
            resp.replay_nonce = self.issueNonce();
        }
        return resp;
    }

    fn route(self: *FakeCa, path: []const u8, v: Verified, resp_buf: []u8, fba: *std.heap.FixedBufferAllocator) !Response {
        if (std.mem.eql(u8, path, "/acct")) return self.newAccount(v, resp_buf);
        const account = v.account orelse return self.problem(resp_buf, 400, "malformed", false);
        if (std.mem.eql(u8, path, "/order")) return self.newOrder(account, v.payload, resp_buf, fba);
        if (std.mem.startsWith(u8, path, "/order/")) {
            const rest = path["/order/".len..];
            const slash = std.mem.indexOfScalar(u8, rest, '/');
            const idx = std.fmt.parseInt(usize, rest[0 .. slash orelse rest.len], 10) catch return self.problem(resp_buf, 404, "malformed", false);
            const order = self.ownedOrder(account, idx) orelse return self.problem(resp_buf, 403, "unauthorized", false);
            if (slash) |s| {
                if (!std.mem.eql(u8, rest[s..], "/finalize")) return self.problem(resp_buf, 404, "malformed", false);
                return self.finalize(order, idx, v.payload, resp_buf, fba);
            }
            if (v.payload.len != 0) return self.problem(resp_buf, 400, "malformed", false);
            return self.pollOrder(order, idx, resp_buf);
        }
        if (std.mem.startsWith(u8, path, "/authz/")) {
            if (v.payload.len != 0) return self.problem(resp_buf, 400, "malformed", false);
            const ids = parseExactPair(path["/authz/".len..]) orelse return self.problem(resp_buf, 404, "malformed", false);
            const order = self.ownedOrder(account, ids[0]) orelse return self.problem(resp_buf, 403, "unauthorized", false);
            if (ids[1] >= order.authz_count) return self.problem(resp_buf, 404, "malformed", false);
            return self.authz(order, ids[0], ids[1], resp_buf);
        }
        if (std.mem.startsWith(u8, path, "/chall/")) {
            if (!std.mem.eql(u8, v.payload, "{}")) return self.problem(resp_buf, 400, "malformed", false);
            const ch_route = parseChallengeRoute(path["/chall/".len..]) orelse return self.problem(resp_buf, 404, "malformed", false);
            const order = self.ownedOrder(account, ch_route.order_idx) orelse return self.problem(resp_buf, 403, "unauthorized", false);
            if (ch_route.authz_idx >= order.authz_count) return self.problem(resp_buf, 404, "malformed", false);
            return self.ackChallenge(account, order, ch_route.order_idx, ch_route.authz_idx, ch_route.is_http, resp_buf);
        }
        if (std.mem.startsWith(u8, path, "/cert/")) {
            const idx = parseIndexAfter(path, "/cert/") orelse return self.problem(resp_buf, 404, "malformed", false);
            const order = self.ownedOrder(account, idx) orelse return self.problem(resp_buf, 403, "unauthorized", false);
            if (order.status != .valid) return self.problem(resp_buf, 403, "orderNotReady", false);
            self.stats.cert_downloads += 1;
            const pem = self.faults.cert_body_override orelse leaf_pem;
            @memcpy(resp_buf[0..pem.len], pem);
            return .{ .status = 200, .content_type = "application/pem-certificate-chain", .body = resp_buf[0..pem.len] };
        }
        return self.problem(resp_buf, 404, "malformed", false);
    }

    fn ownedOrder(self: *FakeCa, account: usize, idx: usize) ?*Order {
        if (idx >= self.order_count) return null;
        const order = &self.orders[idx];
        if (order.account != account) return null;
        return order;
    }

    fn newAccount(self: *FakeCa, v: Verified, resp_buf: []u8) !Response {
        self.stats.new_account_calls += 1;
        const pk = v.jwk_public_key orelse return self.problem(resp_buf, 400, "malformed", false);
        if (std.mem.indexOf(u8, v.payload, "\"termsOfServiceAgreed\":true") == null) {
            return self.problem(resp_buf, 400, "malformed", false);
        }
        var status: u16 = 200;
        const idx = for (self.accounts[0..self.account_count], 0..) |*a, i| {
            if (std.mem.eql(u8, &a.thumbprint, &v.jwk_thumbprint)) break i;
        } else blk: {
            if (self.account_count >= accounts_max) return self.problem(resp_buf, 500, "serverInternal", false);
            const i = self.account_count;
            self.accounts[i] = .{ .thumbprint = v.jwk_thumbprint, .public_key = pk };
            self.account_count += 1;
            self.stats.accounts_created += 1;
            status = 201;
            break :blk i;
        };
        const loc = self.faults.new_account_location_override orelse
            try std.fmt.bufPrint(&self.location_buf, "{s}/acct/{d}", .{ base_url, idx });
        const body = try std.fmt.bufPrint(resp_buf, "{{\"status\":\"valid\",\"orders\":\"{s}/acct/{d}/orders\"}}", .{ base_url, idx });
        return .{ .status = status, .location = loc, .content_type = "application/json", .body = body };
    }

    fn newOrder(self: *FakeCa, account: usize, payload: []const u8, resp_buf: []u8, fba: *std.heap.FixedBufferAllocator) !Response {
        self.stats.new_order_calls += 1;
        if (self.faults.rate_limit_new_order) |ra| {
            if (!self.rate_limited_once) {
                self.rate_limited_once = true;
                var resp = try self.problem(resp_buf, 429, "rateLimited", true);
                resp.retry_after = ra;
                return resp;
            }
        }
        const Ident = struct { type: []const u8, value: []const u8 };
        const NewOrder = struct { identifiers: []const Ident };
        const parsed = std.json.parseFromSliceLeaky(NewOrder, fba.allocator(), payload, .{}) catch return self.problem(resp_buf, 400, "malformed", false);
        if (parsed.identifiers.len == 0 or parsed.identifiers.len > identifiers_max) return self.problem(resp_buf, 400, "rejectedIdentifier", false);
        if (self.order_count >= orders_max) return self.problem(resp_buf, 500, "serverInternal", false);

        const idx = self.order_count;
        const order = &self.orders[idx];
        order.* = .{
            .account = account,
            .pending_polls_left = self.faults.pending_polls_before_ready,
            .processing_polls_left = self.faults.processing_polls,
        };
        for (parsed.identifiers, 0..) |ident, i| {
            if (!std.mem.eql(u8, ident.type, "dns") or ident.value.len == 0 or ident.value.len > rfc8555.domain_bytes_max) {
                return self.problem(resp_buf, 400, "rejectedIdentifier", false);
            }
            @memcpy(order.identifier_bufs[i][0..ident.value.len], ident.value);
            order.identifier_lens[i] = @intCast(ident.value.len);
        }
        order.authz_count = @intCast(parsed.identifiers.len);
        if (self.faults.extra_unrequested_authz) {
            const extra = "evil.example.net";
            @memcpy(order.identifier_bufs[order.authz_count][0..extra.len], extra);
            order.identifier_lens[order.authz_count] = extra.len;
            order.authz_count += 1;
        }
        self.order_count += 1;

        const loc = try std.fmt.bufPrint(&self.location_buf, "{s}/order/{d}", .{ base_url, idx });
        const body = try self.orderBody(order, idx, resp_buf);
        return .{ .status = 201, .location = loc, .content_type = "application/json", .body = body };
    }

    fn orderBody(self: *const FakeCa, order: *const Order, idx: usize, resp_buf: []u8) ![]const u8 {
        _ = self;
        var w: std.Io.Writer = .fixed(resp_buf);
        try w.print("{{\"status\":\"{s}\",\"identifiers\":[", .{@tagName(order.status)});
        for (0..order.authz_count) |i| {
            if (i > 0) try w.writeByte(',');
            try w.print("{{\"type\":\"dns\",\"value\":\"{s}\"}}", .{order.identifier(i)});
        }
        try w.writeAll("],\"authorizations\":[");
        for (0..order.authz_count) |i| {
            if (i > 0) try w.writeByte(',');
            try w.print("\"{s}/authz/{d}/{d}\"", .{ base_url, idx, i });
        }
        try w.print("],\"finalize\":\"{s}/order/{d}/finalize\"", .{ base_url, idx });
        if (order.status == .valid) try w.print(",\"certificate\":\"{s}/cert/{d}\"", .{ base_url, idx });
        try w.writeByte('}');
        return w.buffered();
    }

    fn allAuthzValid(order: *const Order) bool {
        for (order.authz_status[0..order.authz_count]) |s| {
            if (s != .valid) return false;
        }
        return true;
    }

    fn pollOrder(self: *FakeCa, order: *Order, idx: usize, resp_buf: []u8) !Response {
        switch (order.status) {
            .pending => if (allAuthzValid(order)) {
                if (order.pending_polls_left > 0) {
                    order.pending_polls_left -= 1;
                } else {
                    order.status = .ready;
                }
            },
            .processing => {
                if (order.processing_polls_left > 0) {
                    order.processing_polls_left -= 1;
                } else {
                    order.status = .valid;
                }
            },
            .ready, .valid, .invalid => {},
        }
        const body = try self.orderBody(order, idx, resp_buf);
        return .{ .status = 200, .retry_after = self.faults.order_retry_after, .content_type = "application/json", .body = body };
    }

    fn authz(self: *FakeCa, order: *const Order, order_idx: usize, i: usize, resp_buf: []u8) !Response {
        const requested = self.faults.authz_identifier_override orelse order.identifier(i);
        // RFC 8555 §7.1.4: a wildcard is authorized as its base name with `"wildcard":true`.
        const wildcard = std.mem.startsWith(u8, requested, "*.");
        const ident = if (wildcard) requested[2..] else requested;
        const body = try std.fmt.bufPrint(
            resp_buf,
            "{{\"status\":\"{s}\",\"identifier\":{{\"type\":\"dns\",\"value\":\"{s}\"}},\"wildcard\":{s},\"challenges\":[" ++
                "{{\"type\":\"dns-01\",\"url\":\"{s}/chall/{d}/{d}/dns\",\"token\":\"tok-{d}-{d}-dns\",\"status\":\"pending\"}}," ++
                "{{\"type\":\"http-01\",\"url\":\"{s}/chall/{d}/{d}/http\",\"token\":\"tok-{d}-{d}\",\"status\":\"pending\"}}]}}",
            .{
                @tagName(order.authz_status[i]),   ident,
                if (wildcard) "true" else "false", base_url,
                order_idx,                         i,
                order_idx,                         i,
                base_url,                          order_idx,
                i,                                 order_idx,
                i,
            },
        );
        return .{ .status = 200, .content_type = "application/json", .body = body };
    }

    fn ackChallenge(self: *FakeCa, account: usize, order: *Order, order_idx: usize, i: usize, is_http: bool, resp_buf: []u8) !Response {
        self.stats.challenge_acks += 1;
        var ok = !self.faults.reject_challenges;
        if (ok and is_http) {
            if (self.responder) |r| {
                var token_buf: [32]u8 = undefined;
                const token = try std.fmt.bufPrint(&token_buf, "tok-{d}-{d}", .{ order_idx, i });
                var path_buf: [96]u8 = undefined;
                const path = try std.fmt.bufPrint(&path_buf, "{s}{s}", .{ rfc8555.http01_prefix, token });
                var expected_buf: [rfc8555.key_auth_bytes_max]u8 = undefined;
                const expected = try std.fmt.bufPrint(&expected_buf, "{s}.{s}", .{ token, &self.accounts[account].thumbprint });
                const host = order.identifier(i);
                const reply = r.serve(.GET, path, if (std.mem.startsWith(u8, host, "*.")) host[2..] else host, 0);
                ok = reply.status == 200 and std.mem.eql(u8, reply.body, expected);
            }
        }
        if (!ok) self.stats.challenge_validation_failures += 1;
        order.authz_status[i] = if (ok) .valid else .invalid;
        if (!ok) order.status = .invalid;
        const body = try std.fmt.bufPrint(resp_buf, "{{\"type\":\"http-01\",\"status\":\"{s}\"}}", .{if (ok) "valid" else "invalid"});
        return .{ .status = 200, .content_type = "application/json", .body = body };
    }

    fn finalize(self: *FakeCa, order: *Order, idx: usize, payload: []const u8, resp_buf: []u8, fba: *std.heap.FixedBufferAllocator) !Response {
        self.stats.finalize_calls += 1;
        if (order.status != .ready) return self.problem(resp_buf, 403, "orderNotReady", false);
        const Fin = struct { csr: []const u8 };
        const parsed = std.json.parseFromSliceLeaky(Fin, fba.allocator(), payload, .{}) catch return self.problem(resp_buf, 400, "malformed", false);
        var csr_buf: [rfc8555.csr_der_bytes_max]u8 = undefined;
        const csr = decodeB64(parsed.csr, &csr_buf) catch return self.problem(resp_buf, 400, "badCSR", false);
        if (csr.len == 0) return self.problem(resp_buf, 400, "badCSR", false);
        order.csr_len = csr.len;
        order.status = if (order.processing_polls_left > 0) .processing else .valid;
        const body = try self.orderBody(order, idx, resp_buf);
        return .{ .status = 200, .retry_after = self.faults.order_retry_after, .content_type = "application/json", .body = body };
    }
};

fn decodeB64(src: []const u8, out: []u8) ![]u8 {
    const len = try b64url.Decoder.calcSizeForSlice(src);
    if (len > out.len) return error.NoSpaceLeft;
    try b64url.Decoder.decode(out[0..len], src);
    return out[0..len];
}

fn parseIndexAfter(s: []const u8, prefix: []const u8) ?usize {
    if (!std.mem.startsWith(u8, s, prefix)) return null;
    const digits = s[prefix.len..];
    if (digits.len == 0 or digits.len > 9) return null;
    return std.fmt.parseInt(usize, digits, 10) catch null;
}

fn parseExactPair(s: []const u8) ?[2]usize {
    var it = std.mem.splitScalar(u8, s, '/');
    const a = std.fmt.parseInt(usize, it.next() orelse return null, 10) catch return null;
    const b = std.fmt.parseInt(usize, it.next() orelse return null, 10) catch return null;
    if (it.next() != null) return null;
    return .{ a, b };
}

fn parseChallengeRoute(s: []const u8) ?struct { order_idx: usize, authz_idx: usize, is_http: bool } {
    var it = std.mem.splitScalar(u8, s, '/');
    const a = std.fmt.parseInt(usize, it.next() orelse return null, 10) catch return null;
    const b = std.fmt.parseInt(usize, it.next() orelse return null, 10) catch return null;
    const kind = it.next() orelse return null;
    if (it.next() != null) return null;
    if (std.mem.eql(u8, kind, "http")) return .{ .order_idx = a, .authz_idx = b, .is_http = true };
    if (std.mem.eql(u8, kind, "dns")) return .{ .order_idx = a, .authz_idx = b, .is_http = false };
    return null;
}
