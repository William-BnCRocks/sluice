const std = @import("std");
const core_io = @import("core_io");
const pki = @import("pki");
const acme = @import("acme");
const h3 = @import("http_wire").quic_h3;

const ClientIdentity = struct {
    chain: *const pki.x509.LoopbackMtlsHarness,
    present: bool = true,

    fn configure(ctx: ?*anyopaque, ssl_ctx: *anyopaque) anyerror!void {
        const self: *const ClientIdentity = @ptrCast(@alignCast(ctx.?));
        try self.chain.configureClientSslCtx(ssl_ctx, self.present);
    }
};

fn serverContext(comptime init_tls: anytype, chain: *const pki.x509.LoopbackMtlsHarness) !*anyopaque {
    const io = std.testing.io;
    const gpa = std.testing.allocator;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    var buf: [8192]u8 = undefined;
    var extra: [8192]u8 = undefined;
    var pem: [16384]u8 = undefined;
    defer std.crypto.secureZero(u8, &buf);
    try acme.storage.writeFileAtomic(io, tmp.dir, "ca.pem", try pki.x509.exportCertPem(chain.root_ca.cert, &buf));
    const leaf = try pki.x509.exportCertPem(chain.server_leaf.cert, &buf);
    const issuer = try pki.x509.exportCertPem(chain.inter_ca.cert, &extra);
    try acme.storage.writeFileAtomic(io, tmp.dir, "server.crt", try std.fmt.bufPrint(&pem, "{s}{s}", .{ leaf, issuer }));
    try acme.storage.writeKeyFileAtomic(io, tmp.dir, "server.key", try pki.x509.exportKeyPem(chain.server_leaf.pkey, &buf));
    const ca_path = try tmp.dir.realPathFileAlloc(io, "ca.pem", gpa);
    defer gpa.free(ca_path);
    const cert_path = try tmp.dir.realPathFileAlloc(io, "server.crt", gpa);
    defer gpa.free(cert_path);
    const key_path = try tmp.dir.realPathFileAlloc(io, "server.key", gpa);
    defer gpa.free(key_path);
    const source = try init_tls(io, ca_path, cert_path, key_path, 1);
    defer h3.deinitH3ServerContext(source);
    const listener = try h3.initH3ServerContext();
    errdefer h3.deinitH3ServerContext(listener);
    try pki.x509.copyServerCredentials(source, listener);
    return listener;
}

pub fn run(comptime init_tls: anytype, dispatch: h3.H3RequestFn, auth: *anyopaque) !void {
    const io = std.testing.io;
    var chain = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost", "operator", "URI:spiffe://sluice/operator");
    defer chain.deinit();
    var slot: h3.H3ContextSlot = .{ .current = try serverContext(init_tls, &chain) };
    defer h3.deinitH3ServerContext(slot.current);
    var sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer sock.close(io);

    var identity: ClientIdentity = .{ .chain = &chain };
    for ([_]struct { path: []const u8, credential: ?[]const u8, origin: ?[]const u8 = null, status: []const u8 }{
        .{ .path = "/healthz", .credential = null, .status = "200" },
        .{ .path = "/admin/health", .credential = "Bearer fixture-token", .origin = "https://ops.example", .status = "200" },
        .{ .path = "/admin/health", .credential = "Bearer fixture-token", .origin = "https://outside.example", .status = "403" },
        .{ .path = "/metrics?view=operator", .credential = null, .status = "401" },
        .{ .path = "/metrics?view=operator", .credential = "Bearer fixture-token", .status = "200" },
    }, 0..) |case, index| {
        var server = try io.concurrent(h3.serveOneH3WithSource, .{ io, &sock, .{ .reloadable = &slot }, .{ .request = dispatch }, auth });
        defer server.cancel(io) catch {};
        if (index == 0) {
            identity.present = false;
            try std.testing.expectError(error.QuicReadFailed, h3.h3GetWithOptions(io, sock.bound_addr.port, case.path, .{ .configure_tls = ClientIdentity.configure, .ctx = &identity }));
            identity.present = true;
        }
        const reply = try h3.h3GetWithOptions(io, sock.bound_addr.port, case.path, .{ .configure_tls = ClientIdentity.configure, .ctx = &identity, .authorization = case.credential, .origin = case.origin });
        try std.testing.expectEqualStrings(case.status, reply.status[0..reply.status_len]);
        try server.await(io);
    }

    var replacement = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost", "next-operator", "URI:spiffe://sluice/next");
    defer replacement.deinit();
    var listener = try io.concurrent(h3.serveOneH3WithSource, .{ io, &sock, .{ .reloadable = &slot }, .{ .request = dispatch }, auth });
    defer listener.cancel(io) catch {};
    slot.replace(io, try serverContext(init_tls, &replacement));
    identity.chain = &replacement;
    const reply = try h3.h3GetWithOptions(io, sock.bound_addr.port, "/admin/health", .{
        .configure_tls = ClientIdentity.configure,
        .ctx = &identity,
        .authorization = "Bearer fixture-token",
    });
    try std.testing.expectEqualStrings("200", reply.status[0..reply.status_len]);
    try listener.await(io);
}

/// Serves one HTTP/3 exchange whose request carries `origin` and expects `status`.
pub fn runWithOrigin(comptime init_tls: anytype, dispatch: h3.H3RequestFn, auth: *anyopaque, origin: []const u8, status: []const u8) !void {
    const io = std.testing.io;
    var chain = try pki.x509.LoopbackMtlsHarness.init("localhost", "DNS:localhost", "operator", "URI:spiffe://sluice/operator");
    defer chain.deinit();
    var slot: h3.H3ContextSlot = .{ .current = try serverContext(init_tls, &chain) };
    defer h3.deinitH3ServerContext(slot.current);
    var sock = try core_io.os_driver.UdpSocket.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 });
    defer sock.close(io);
    var identity: ClientIdentity = .{ .chain = &chain };
    var server = try io.concurrent(h3.serveOneH3WithSource, .{ io, &sock, .{ .reloadable = &slot }, .{ .request = dispatch }, auth });
    defer server.cancel(io) catch {};
    const reply = try h3.h3GetWithOptions(io, sock.bound_addr.port, "/healthz", .{ .configure_tls = ClientIdentity.configure, .ctx = &identity, .origin = origin });
    try std.testing.expectEqualStrings(status, reply.status[0..reply.status_len]);
    try server.await(io);
}
