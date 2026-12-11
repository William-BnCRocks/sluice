//! ACME issuance, TLS/mTLS identity loading and hot-swap, and HTTP/3 + STUN workers for sluice-server.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const tls = @import("tls");
const pki = @import("pki");
const acme = @import("acme");
const webrtc = @import("webrtc");
const http_wire = @import("http_wire");
const http_server = @import("http_server");
const state = @import("server_state.zig");
const admin_handlers = @import("admin_handlers.zig");
const endpoints = @import("endpoints.zig");

const c = http_wire.c_cores.c;

pub fn acmeHttpExchange(
    io: std.Io,
    host: []const u8,
    port: u16,
    method: []const u8,
    path: []const u8,
    body: []const u8,
    out_buf: []u8,
) !struct { status: u16, head: []const u8, body: []const u8 } {
    const acme_ip = http_server.proxy.parseIpv4OrLocalhost(host) orelse return error.InvalidAcmeHost;
    const connect_deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 1_000) * @as(i96, std.time.ns_per_ms);
    var stream = try core_io.os_driver.TcpStream.connectBounded(io, .{
        .ip_v4 = acme_ip,
        .port = port,
    }, connect_deadline_ns, null);
    defer stream.close(io);
    if (!stream.setNonBlocking()) return error.AcmeIoFailed;

    var req_buf: [16384]u8 = undefined;
    const req = if (body.len > 0)
        try std.fmt.bufPrint(
            &req_buf,
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nContent-Type: application/jose+json\r\nContent-Length: {d}\r\nConnection: close\r\n\r\n{s}",
            .{ method, path, host, port, body.len, body },
        )
    else
        try std.fmt.bufPrint(
            &req_buf,
            "{s} {s} HTTP/1.1\r\nHost: {s}:{d}\r\nConnection: close\r\n\r\n",
            .{ method, path, host, port },
        );
    const io_deadline_ns = std.Io.Clock.awake.now(io).nanoseconds + @as(i96, 5_000) * @as(i96, std.time.ns_per_ms);
    var sent: usize = 0;
    while (sent < req.len) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= io_deadline_ns) return error.AcmeTimeout;
        switch (stream.sendNonBlocking(req[sent..])) {
            .bytes => |n| sent += n,
            .would_block => stream.waitReady(io, false, true, io_deadline_ns, null) catch |err| {
                return if (err == error.ReadTimeout) error.AcmeTimeout else error.AcmeIoFailed;
            },
            .err => return error.AcmeIoFailed,
        }
    }

    var total: usize = 0;
    while (total < out_buf.len) {
        if (std.Io.Clock.awake.now(io).nanoseconds >= io_deadline_ns) return error.AcmeTimeout;
        switch (stream.recvNonBlocking(out_buf[total..])) {
            .bytes => |n| total += n,
            .eof => break,
            .would_block => stream.waitReady(io, true, false, io_deadline_ns, null) catch |err| {
                return if (err == error.ReadTimeout) error.AcmeTimeout else error.AcmeIoFailed;
            },
            .err => return error.AcmeIoFailed,
        }
    }
    if (total < 12) return error.InvalidAcmeResponse;
    const status = std.fmt.parseInt(u16, out_buf[9..12], 10) catch return error.InvalidAcmeResponse;
    const sep = std.mem.indexOf(u8, out_buf[0..total], "\r\n\r\n") orelse return error.InvalidAcmeResponse;
    const head = out_buf[0..sep];
    const resp_body = if (sep + 4 <= total) out_buf[sep + 4 .. total] else "";
    return .{ .status = status, .head = head, .body = resp_body };
}

pub const AcmeJob = struct {
    io: std.Io,
    acme_host: []const u8,
    acme_port: u16,
    domain: []const u8,
    cert_dir: []const u8,
};

pub fn runLiveAcmeIssuance(job: AcmeJob) void {
    const acct = acme.jws.AccountKey.generate(job.io);
    var tp_buf: [43]u8 = undefined;
    const thumbprint = acct.jwkThumbprint(&tp_buf) catch return;

    var resp_buf: [16384]u8 = undefined;
    var jws_buf: [12288]u8 = undefined;
    var url_buf: [256]u8 = undefined;

    const r_nonce = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "HEAD", "/acme/new-nonce", "", &resp_buf) catch return;
    var nonce_buf: [128]u8 = undefined;
    const n0 = endpoints.findHeaderValue(r_nonce.head, "Replay-Nonce") orelse "nonce-0";
    const n0_len = @min(n0.len, nonce_buf.len);
    @memcpy(nonce_buf[0..n0_len], n0[0..n0_len]);
    var cur_nonce = nonce_buf[0..n0_len];

    const acct_url = std.fmt.bufPrint(&url_buf, "http://{s}:{d}/acme/new-account", .{ job.acme_host, job.acme_port }) catch return;
    const jws_acct = acct.signFlattenedJws(cur_nonce, acct_url, null, "{\"termsOfServiceAgreed\":true}", &jws_buf) catch return;
    const r_acct = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "POST", "/acme/new-account", jws_acct, &resp_buf) catch return;
    if (r_acct.status < 200 or r_acct.status >= 300) return;

    var kid_buf: [256]u8 = undefined;
    const kid_raw = endpoints.findHeaderValue(r_acct.head, "Location") orelse "http://acme/acct/1";
    const kid_len = @min(kid_raw.len, kid_buf.len);
    @memcpy(kid_buf[0..kid_len], kid_raw[0..kid_len]);
    const kid = kid_buf[0..kid_len];
    if (endpoints.findHeaderValue(r_acct.head, "Replay-Nonce")) |n1| {
        const l = @min(n1.len, nonce_buf.len);
        @memcpy(nonce_buf[0..l], n1[0..l]);
        cur_nonce = nonce_buf[0..l];
    }

    var order_pay_buf: [512]u8 = undefined;
    const order_pay = std.fmt.bufPrint(
        &order_pay_buf,
        "{{\"identifiers\":[{{\"type\":\"dns\",\"value\":\"{s}\"}}]}}",
        .{job.domain},
    ) catch return;
    const order_url = std.fmt.bufPrint(&url_buf, "http://{s}:{d}/acme/new-order", .{ job.acme_host, job.acme_port }) catch return;
    const jws_order = acct.signFlattenedJws(cur_nonce, order_url, kid, order_pay, &jws_buf) catch return;
    const r_order = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "POST", "/acme/new-order", jws_order, &resp_buf) catch return;
    if (r_order.status < 200 or r_order.status >= 300) return;
    if (endpoints.findHeaderValue(r_order.head, "Replay-Nonce")) |n2| {
        const l = @min(n2.len, nonce_buf.len);
        @memcpy(nonce_buf[0..l], n2[0..l]);
        cur_nonce = nonce_buf[0..l];
    }

    const tok = std.mem.trim(u8, r_order.body, " \r\n\t");
    if (tok.len == 0 or tok.len > state.global_acme_token_buf.len) return;
    state.lockState();
    @memcpy(state.global_acme_token_buf[0..tok.len], tok);
    state.global_acme_token_len = tok.len;
    const ka = std.fmt.bufPrint(&state.global_acme_keyauth_buf, "{s}.{s}", .{ tok, thumbprint }) catch "";
    state.global_acme_keyauth_len = ka.len;
    state.unlockState();

    var cn_z: [128:0]u8 = @splat(0);
    const cn_len = @min(job.domain.len, 127);
    @memcpy(cn_z[0..cn_len], job.domain[0..cn_len]);
    cn_z[cn_len] = 0;

    var csr_der: [2048]u8 = undefined;
    const csr = pki.x509.generateCsrDer(&cn_z, &csr_der) catch return;
    defer c.EVP_PKEY_free(@ptrCast(csr.pkey));

    var csr_b64_buf: [3072]u8 = undefined;
    const csr_b64 = std.base64.url_safe_no_pad.Encoder.encode(&csr_b64_buf, csr_der[0..csr.der_len]);
    var fin_pay_buf: [3200]u8 = undefined;
    const fin_pay = std.fmt.bufPrint(&fin_pay_buf, "{{\"csr\":\"{s}\"}}", .{csr_b64}) catch return;
    const fin_url = std.fmt.bufPrint(&url_buf, "http://{s}:{d}/acme/finalize", .{ job.acme_host, job.acme_port }) catch return;
    const jws_fin = acct.signFlattenedJws(cur_nonce, fin_url, kid, fin_pay, &jws_buf) catch return;
    const r_fin = acmeHttpExchange(job.io, job.acme_host, job.acme_port, "POST", "/acme/finalize", jws_fin, &resp_buf) catch return;
    if (r_fin.status < 200 or r_fin.status >= 300) return;

    // Persist issued PEM cert + private key atomically, then signal TlsPump to hot-swap via reloadPemFiles.
    var key_pem_buf: [8192]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_pem_buf);
    const key_pem = pki.x509.exportKeyPem(csr.pkey, &key_pem_buf) catch return;

    if (openSecureKeyDir(job.io, job.cert_dir)) |dir_val| {
        var dir = dir_val;
        defer dir.close(job.io);
        acme.storage.saveCertPairAtomic(job.io, dir, r_fin.body, key_pem) catch return;
    } else |_| return;

    state.lockState();
    state.global_acme_generation += 1;
    _ = state.global_host_policy.rotateCert(&state.global_tls_bundle_b);
    state.unlockState();
    state.global_acme_reload_pending.store(true, .release);
}

pub fn initH3Tls(io: std.Io, ca_path: ?[]const u8, cert_path: ?[]const u8, key_path: ?[]const u8, serial: c_long) !*anyopaque {
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const raw_ctx = try http_wire.quic_h3.initH3ServerContext();
    errdefer http_wire.quic_h3.deinitH3ServerContext(raw_ctx);
    const ctx: *c.SSL_CTX = @ptrCast(@alignCast(raw_ctx));
    if (cert_path != null) {
        try pki.x509.loadPemFilesIntoSslCtx(io, raw_ctx, ca_path, cert_path, key_path);
    } else {
        var leaf = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, serial, 86400);
        defer leaf.deinit();
        if (c.SSL_CTX_use_certificate(ctx, @ptrCast(leaf.cert)) != 1 or c.SSL_CTX_use_PrivateKey(ctx, @ptrCast(leaf.pkey)) != 1)
            return error.CertLoadFailed;
    }
    if (ca_path != null) c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_PEER | c.SSL_VERIFY_FAIL_IF_NO_PEER_CERT, null);
    return raw_ctx;
}

// Prepare both contexts before replacing either listener's credentials. The
// TCP pump owns the reload; established QUIC handshakes retain their old context.
pub fn reloadListenerTls(io: std.Io, pump: *state.ServerPump, h3: ?*http_wire.quic_h3.H3ContextSlot, ca: ?[]const u8, cert: ?[]const u8, key: ?[]const u8, serial: c_long) !u64 {
    if (cert != null and key == null) return error.CertLoadFailed;
    if (h3) |slot| {
        const next = try initH3Tls(io, ca, cert, key, serial);
        errdefer http_wire.quic_h3.deinitH3ServerContext(next);
        const generation = try pump.filter_ctx.reloadServerCredentials(next);
        slot.replace(io, next);
        return generation;
    }
    return if (cert) |path|
        pump.reloadPemFiles(io, ca, path, key.?)
    else
        pump.rotateEphemeralLeaf("localhost", "DNS:localhost,IP:127.0.0.1", serial);
}

// Installs one prepared identity on fresh TCP and QUIC contexts. A failure
// before either replacement leaves both listeners on their current generation.
pub fn reloadListenerIdentity(io: std.Io, pump: *state.ServerPump, h3: ?*http_wire.quic_h3.H3ContextSlot, identity: *anyopaque) !u64 {
    const slot = h3 orelse return pump.filter_ctx.reloadServerCredentials(identity);
    if (!build_options.enable_c_cores) return error.CryptoDisabled;
    const next = try http_wire.quic_h3.initH3ServerContext();
    errdefer http_wire.quic_h3.deinitH3ServerContext(next);
    try pki.x509.copyServerCredentials(identity, next);
    const generation = try pump.filter_ctx.reloadServerCredentials(identity);
    slot.replace(io, next);
    return generation;
}

/// Reads, checks and installs one provisioned snapshot on both listeners and
/// returns the state to publish. A refused snapshot changes neither listener.
pub fn rotateProvisionedIdentity(io: std.Io, pump: *state.ServerPump, h3: ?*http_wire.quic_h3.H3ContextSlot, dir_path: []const u8) !state.ProvisionedIdentity {
    var identity = loadProvisionedIdentity(io, dir_path) catch |err| {
        std.debug.print("--mtls-provisioned-dir {s}: reload refused, keeping certificate generation {d}\n", .{ dir_path, pump.filter_ctx.cert_generation });
        return err;
    };
    defer identity.deinit();
    const generation = reloadListenerIdentity(io, pump, h3, identity.ctx) catch |err| {
        std.debug.print("--mtls-provisioned-dir {s}: reload failed: {t}\n", .{ dir_path, err });
        return err;
    };
    return .{ .generation = generation, .leaf_sha256 = identity.leaf_sha256, .client_ca_sha256 = identity.client_ca_sha256 };
}

pub const H3Job = struct {
    io: std.Io,
    sock: *const core_io.os_driver.UdpSocket,
    tls_slot: *http_wire.quic_h3.H3ContextSlot,
    auth: admin_handlers.H3Auth,
    h3_max: u32,
    draining: ?*const std.atomic.Value(bool) = null,
    active_peers: ?*std.atomic.Value(u32) = null,
    done: ?*std.atomic.Value(bool) = null,
};

pub fn h3WorkerMain(job: H3Job) void {
    defer if (job.done) |d| d.store(true, .release);
    if (job.h3_max == 0) return;
    var auth = job.auth;
    http_wire.quic_h3.serveH3WithSource(
        job.io,
        job.sock,
        .{ .reloadable = job.tls_slot },
        .{ .request = admin_handlers.h3AppDispatch },
        &auth,
        .{
            .max_exchanges = job.h3_max,
            .draining = job.draining,
            .active_peers = job.active_peers,
        },
    ) catch {};
}

pub const StunJob = struct {
    io: std.Io,
    sock: *const core_io.os_driver.UdpSocket,
    stun_max: u32,
};

pub fn stunWorkerMain(job: StunJob) void {
    var rx_buf: [1500]u8 = undefined;
    var tx_buf: [256]u8 = undefined;
    var served: u32 = 0;
    while (served < job.stun_max) : (served += 1) {
        // Per-datagram receive errors are skipped inside and do not spend the budget;
        // cancelation and descriptor or resource errors end the worker.
        const pkt = job.sock.receiveListener(job.io, &rx_buf, .none) catch break;
        state.lockState();
        const maybe_resp = state.global_webrtc_session.onDatagram(pkt.peer, rx_buf[0..pkt.len], &tx_buf);
        state.unlockState();
        if (maybe_resp) |resp| {
            const dgram = core_io.Datagram{ .peer = pkt.peer, .data = resp };
            _ = job.sock.sendBatch(job.io, &.{dgram}) catch |err| switch (err) {
                // Cancelation is reported once; the next receive would block shutdown.
                error.Canceled => break,
                else => continue,
            };
        }
    }
}

/// Drives `stunWorkerMain` without a socket. Receive outcomes play in order; null delivers one
/// binding request. Every receive is counted, and one past the script is canceled.
pub const ScriptedStun = struct {
    outcomes: []const ?std.Io.net.Socket.ReceiveError,
    cancel_sends: bool = false,
    receives: usize = 0,
    sends: usize = 0,

    fn operate(userdata: ?*anyopaque, operation: std.Io.Operation) std.Io.Cancelable!std.Io.Operation.Result {
        const self: *ScriptedStun = @ptrCast(@alignCast(userdata.?));
        switch (operation) {
            .net_receive => |op| {
                self.receives += 1;
                // A worker that swallowed a cancelation would block here forever in production.
                if (self.receives > self.outcomes.len) return error.Canceled;
                if (self.outcomes[self.receives - 1]) |err| return .{ .net_receive = .{ err, 0 } };
                var request: [20]u8 = @splat(0x5a);
                request[0..8].* = .{ 0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xa4, 0x42 };
                @memcpy(op.data_buffer[0..request.len], &request);
                op.message_buffer[0].from = .{ .ip4 = .{ .bytes = .{ 127, 0, 0, 1 }, .port = 40000 } };
                op.message_buffer[0].data = op.data_buffer[0..request.len];
                op.message_buffer[0].flags = .{ .eor = false, .trunc = false, .ctrunc = false, .oob = false, .errqueue = false };
                return .{ .net_receive = .{ null, 1 } };
            },
            .net_send => {
                self.sends += 1;
                if (self.cancel_sends) return error.Canceled;
                return .{ .net_send = .{ null, 1 } };
            },
            else => unreachable,
        }
    }

    pub fn run(self: *ScriptedStun, stun_max: u32) void {
        const saved_session = state.global_webrtc_session;
        defer state.global_webrtc_session = saved_session;
        state.global_webrtc_session = webrtc.WebRtcSession.init(0);

        var vtable = std.Io.failing.vtable.*;
        vtable.operate = operate;
        const scripted_io: std.Io = .{ .userdata = self, .vtable = &vtable };
        const sock: core_io.os_driver.UdpSocket = .{
            .socket = .{ .handle = undefined, .address = .{ .ip4 = .loopback(3478) } },
            .bound_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 3478 },
        };
        stunWorkerMain(.{ .io = scripted_io, .sock = &sock, .stun_max = stun_max });
    }
};

pub fn openSecureKeyDir(io: std.Io, dir_path: []const u8) !std.Io.Dir {
    const cwd = std.Io.Dir.cwd();
    const dir_perms: std.Io.File.Permissions = if (comptime builtin.os.tag == .windows)
        .default_dir
    else
        .fromMode(0o700);
    _ = try cwd.createDirPathStatus(io, dir_path, dir_perms);
    // Creation sets a private mode. Existing operator mounts keep their permissions.
    return cwd.openDir(io, dir_path, .{});
}

pub fn ensureCertDirPemFiles(io: std.Io, cert_dir_path: []const u8) !bool {
    var dir = try openSecureKeyDir(io, cert_dir_path);
    defer dir.close(io);

    var cert_buf: [acme.storage.pem_bytes_max]u8 = @splat(0);
    var key_buf: [acme.storage.pem_bytes_max]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_buf);
    return acme.storage.loadOrCreateCertPair(io, dir, &cert_buf, &key_buf, generateLocalCertPair);
}

/// Each load reads at most this many bytes of a provisioned PEM file.
pub const provisioned_pem_bytes_max: usize = 16 * 1024;

/// Reads one coherent, bounded snapshot of an operator-provisioned mTLS
/// directory and prepares the server identity that both listeners install. A
/// set replaced while it is read is read again (see
/// `acme.storage.ProvisionedSet`). The directory is only read and is never
/// created or modified; no client key is read or written. Private key bytes
/// are wiped before return.
pub fn loadProvisionedIdentity(io: std.Io, dir_path: []const u8) !pki.x509.MtlsServerIdentity {
    var ca_buf: [provisioned_pem_bytes_max]u8 = undefined;
    var chain_buf: [provisioned_pem_bytes_max]u8 = undefined;
    var key_buf: [provisioned_pem_bytes_max]u8 = @splat(0);
    defer std.crypto.secureZero(u8, &key_buf);
    var members = [_]acme.storage.ProvisionedMember{
        .{ .name = "ca.pem", .kind = .certificate, .out = &ca_buf },
        .{ .name = "server.crt", .kind = .certificate, .out = &chain_buf },
        .{ .name = "server.key", .kind = .private_key, .out = &key_buf },
    };
    var set: acme.storage.ProvisionedSet = .{ .members = &members };
    set.read(io, std.Io.Dir.cwd(), dir_path) catch |err| {
        if (set.failed) |name| {
            std.debug.print("--mtls-provisioned-dir {s}/{s}: {t}\n", .{ dir_path, name, err });
        } else {
            std.debug.print("--mtls-provisioned-dir {s}: {t}\n", .{ dir_path, err });
        }
        return err;
    };
    const now = std.Io.Clock.real.now(io).toSeconds();
    return pki.x509.initMtlsServerIdentity(members[0].bytes, members[1].bytes, members[2].bytes, now) catch |err| {
        std.debug.print("--mtls-provisioned-dir {s}: {t}\n", .{ dir_path, err });
        return err;
    };
}

pub fn generateLocalCertPair(cert: *[acme.storage.pem_bytes_max]u8, key: *[acme.storage.pem_bytes_max]u8) !acme.storage.LoadedCertPair {
    var pair = try pki.x509.issueLeaf(null, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 1, 86400);
    defer pair.deinit();
    return .{
        .cert_len = (try pki.x509.exportCertPem(pair.cert, cert)).len,
        .key_len = (try pki.x509.exportKeyPem(pair.pkey, key)).len,
    };
}
