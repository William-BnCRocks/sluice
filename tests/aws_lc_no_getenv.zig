//! End-to-end verification for `-Daws-lc-no-getenv=true`:
//! 1. Audits the compiled ELF64 binary's symbol tables (`.symtab` / `.dynsym`)
//!    for zero `getenv` / `secure_getenv` references (and verifies static linking
//!    when targeting musl).
//! 2. Spawns a child process with `SSL_CERT_FILE` and `SSL_CERT_DIR` pointing at
//!    an untrusted test CA (`ca_a`) and `OPENSSL_ia32cap=0`, proving:
//!    - An explicit-bundle-only TLS client (`ca_b`) rejects a server signed by `ca_a`.
//!    - A default-verify-paths TLS client rejects a server signed by `ca_a`.
//!    - An explicit-bundle-only mTLS server (`ca_b`) rejects a client signed by `ca_a`.
//!    - Positive controls with explicit `ca_a` succeed for both client and mTLS server.
//!
//! Usage: aws-lc-no-getenv-test <binary-path>
const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const pki = @import("pki");
const client = @import("client");
const http_server = @import("http_server");

fn pingHandler(_: *const http_server.RequestContext) http_server.Response {
    return .{ .status = 200, .body = .{ .slice = "ok" } };
}

const App = http_server.Server(.{
    .routes = &.{
        .{ .method = .GET, .path = "/ping", .handler = pingHandler },
    },
});

const PemBuf = struct {
    buf: [8192]u8 = undefined,
    len: usize = 0,

    fn slice(self: *const PemBuf) []const u8 {
        return self.buf[0..self.len];
    }
};

const ServerThreadArgs = struct {
    io: std.Io,
    listener: *core_io.os_driver.TcpListener,
    cert_path: []const u8,
    key_path: []const u8,
    client_ca_path: ?[]const u8,
    max_requests: u32,
};

fn runTlsServerThread(args: ServerThreadArgs) void {
    var app: App = .{};
    _ = http_server.serve.serveTlsListener(args.io, App, &app, null, args.listener, .{
        .serve = .{
            .max_requests = args.max_requests,
            .read_timeout_ms = 2000,
            .write_timeout_ms = 2000,
        },
        .cacert_pem_path = args.client_ca_path,
        .cert_pem_path = args.cert_path,
        .key_pem_path = args.key_path,
    }) catch {};
}

fn writeFile(io: std.Io, dir: std.Io.Dir, name: []const u8, contents: []const u8) !void {
    var f = try dir.createFile(io, name, .{});
    defer f.close(io);
    try f.writeStreamingAll(io, contents);
}

fn exportCert(cert: anytype) !PemBuf {
    var out: PemBuf = .{};
    out.len = (try pki.x509.exportCertPem(cert, &out.buf)).len;
    return out;
}

fn exportKey(pkey: anytype) !PemBuf {
    var out: PemBuf = .{};
    out.len = (try pki.x509.exportKeyPem(pkey, &out.buf)).len;
    return out;
}

fn auditElfNoGetenv(io: std.Io, gpa: std.mem.Allocator, bin_path: []const u8) !void {
    const file = try std.Io.Dir.cwd().openFile(io, bin_path, .{});
    defer file.close(io);
    const stat = try file.stat(io);
    if (stat.size < @sizeOf(std.elf.Elf64_Ehdr) or stat.size > 128 * 1024 * 1024) {
        return error.UnexpectedBinarySize;
    }
    const bytes = try gpa.alloc(u8, @intCast(stat.size));
    defer gpa.free(bytes);
    const n = try file.readPositionalAll(io, bytes, 0);
    if (n != bytes.len) return error.ShortRead;

    if (bytes.len < @sizeOf(std.elf.Elf64_Ehdr) or !std.mem.eql(u8, bytes[0..4], "\x7fELF")) {
        return error.NotElfBinary;
    }
    const ehdr = std.mem.bytesToValue(std.elf.Elf64_Ehdr, bytes[0..@sizeOf(std.elf.Elf64_Ehdr)]);

    // On musl static builds, verify there is no dynamic interpreter (PT_INTERP).
    if (builtin.abi.isMusl()) {
        const ph_off: usize = @intCast(ehdr.e_phoff);
        const ph_ent: usize = @intCast(ehdr.e_phentsize);
        const ph_num: usize = @intCast(ehdr.e_phnum);
        for (0..ph_num) |i| {
            const off = ph_off + i * ph_ent;
            if (off + @sizeOf(std.elf.Elf64.Phdr) > bytes.len) return error.TruncatedElf;
            const phdr = std.mem.bytesToValue(std.elf.Elf64.Phdr, bytes[off .. off + @sizeOf(std.elf.Elf64.Phdr)]);
            if (phdr.type == .INTERP) return error.ExpectedStaticBinary;
        }
    }

    const sh_off: usize = @intCast(ehdr.e_shoff);
    const sh_ent: usize = @intCast(ehdr.e_shentsize);
    const sh_num: usize = @intCast(ehdr.e_shnum);
    if (sh_off == 0 or sh_num == 0) return error.MissingSectionHeaders;

    var saw_symtab = false;
    for (0..sh_num) |i| {
        const off = sh_off + i * sh_ent;
        if (off + @sizeOf(std.elf.Elf64_Shdr) > bytes.len) return error.TruncatedElf;
        const shdr = std.mem.bytesToValue(std.elf.Elf64_Shdr, bytes[off .. off + @sizeOf(std.elf.Elf64_Shdr)]);
        if (shdr.sh_type != std.elf.SHT_SYMTAB and shdr.sh_type != std.elf.SHT_DYNSYM) continue;
        saw_symtab = true;

        const str_idx: usize = @intCast(shdr.sh_link);
        if (str_idx >= sh_num) return error.InvalidStringTableLink;
        const str_sh_off = sh_off + str_idx * sh_ent;
        const str_shdr = std.mem.bytesToValue(std.elf.Elf64_Shdr, bytes[str_sh_off .. str_sh_off + @sizeOf(std.elf.Elf64_Shdr)]);
        const str_off: usize = @intCast(str_shdr.sh_offset);
        const str_size: usize = @intCast(str_shdr.sh_size);
        if (str_off + str_size > bytes.len) return error.TruncatedElf;
        const strtab = bytes[str_off .. str_off + str_size];

        const sym_off: usize = @intCast(shdr.sh_offset);
        const sym_size: usize = @intCast(shdr.sh_size);
        const sym_ent: usize = @intCast(shdr.sh_entsize);
        if (sym_ent < @sizeOf(std.elf.Elf64_Sym) or sym_off + sym_size > bytes.len) return error.TruncatedElf;

        var pos: usize = 0;
        while (pos + sym_ent <= sym_size) : (pos += sym_ent) {
            const sym = std.mem.bytesToValue(std.elf.Elf64_Sym, bytes[sym_off + pos .. sym_off + pos + @sizeOf(std.elf.Elf64_Sym)]);
            const name_off: usize = @intCast(sym.st_name);
            if (name_off == 0 or name_off >= strtab.len) continue;
            const name = std.mem.sliceTo(strtab[name_off..], 0);
            if (std.mem.eql(u8, name, "getenv") or
                std.mem.eql(u8, name, "secure_getenv") or
                std.mem.eql(u8, name, "__secure_getenv"))
            {
                std.debug.print("FORBIDDEN SYMBOL FOUND IN {s}: {s}\n", .{ bin_path, name });
                return error.ForbiddenGetenvSymbolFound;
            }
        }
    }
    if (!saw_symtab) return error.NoSymbolTableFound;
}

fn doClientGet(
    io: std.Io,
    port: u16,
    cacert_path: ?[]const u8,
    cert_path: ?[]const u8,
    key_path: ?[]const u8,
) !u16 {
    var wire: [1024]u8 = undefined;
    var resp: [2048]u8 = undefined;
    const reply = try client.requestTls13(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port }, .{
        .request = .{
            .path = "/healthz",
            .enforce_ssrf = false,
            .read_timeout_ms = 2000,
            .write_timeout_ms = 2000,
            .total_timeout_ms = 3000,
        },
        .server_name = "localhost",
        .verify_peer = true,
        .cacert_pem_path = cacert_path,
        .cert_pem_path = cert_path,
        .key_pem_path = key_path,
    }, &wire, &resp);
    return reply.status;
}

fn runChildVerification(io: std.Io, scratch_path: []const u8) !void {
    var ca_a_buf: [512]u8 = undefined;
    var ca_b_buf: [512]u8 = undefined;
    var srv_cert_buf: [512]u8 = undefined;
    var srv_key_buf: [512]u8 = undefined;
    var cli_cert_buf: [512]u8 = undefined;
    var cli_key_buf: [512]u8 = undefined;

    const ca_a_path = try std.fmt.bufPrint(&ca_a_buf, "{s}/ca_a.pem", .{scratch_path});
    const ca_b_path = try std.fmt.bufPrint(&ca_b_buf, "{s}/ca_b.pem", .{scratch_path});
    const srv_cert_path = try std.fmt.bufPrint(&srv_cert_buf, "{s}/server_a.crt", .{scratch_path});
    const srv_key_path = try std.fmt.bufPrint(&srv_key_buf, "{s}/server_a.key", .{scratch_path});
    const cli_cert_path = try std.fmt.bufPrint(&cli_cert_buf, "{s}/client_a.crt", .{scratch_path});
    const cli_key_path = try std.fmt.bufPrint(&cli_key_buf, "{s}/client_a.key", .{scratch_path});

    // Phase 1: Server presenting server_a (signed by ca_a).
    // Child environment has SSL_CERT_FILE=ca_a.pem and SSL_CERT_DIR=<dir containing ca_a>.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        const port = listener.boundIp().getPort();

        const server_thread = try std.Thread.spawn(.{}, runTlsServerThread, .{ServerThreadArgs{
            .io = io,
            .listener = &listener,
            .cert_path = srv_cert_path,
            .key_path = srv_key_path,
            .client_ca_path = null,
            .max_requests = 3,
        }});
        defer server_thread.join();

        // 1a. Explicit-bundle-only client trusting ca_b MUST reject server_a.
        if (doClientGet(io, port, ca_b_path, null, null)) |_| {
            return error.ExplicitBundleClientTrustedEnvCa;
        } else |_| {}

        // 1b. Default-verify-paths client (cacert=null) MUST also reject server_a
        // because SSL_CERT_FILE / SSL_CERT_DIR are compiled out.
        if (doClientGet(io, port, null, null, null)) |_| {
            return error.DefaultVerifyPathsClientTrustedEnvCa;
        } else |_| {}

        // 1c. Positive control: explicit ca_a succeeds.
        const status = try doClientGet(io, port, ca_a_path, null, null);
        if (status != 200) return error.PositiveControlClientFailed;
    }

    // Phase 2: Explicit-bundle-only mTLS server trusting ca_b for client certs.
    // Must reject client_a (signed by ca_a) even though SSL_CERT_FILE/DIR point to ca_a.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        const port = listener.boundIp().getPort();

        const server_thread = try std.Thread.spawn(.{}, runTlsServerThread, .{ServerThreadArgs{
            .io = io,
            .listener = &listener,
            .cert_path = srv_cert_path,
            .key_path = srv_key_path,
            .client_ca_path = ca_b_path,
            .max_requests = 1,
        }});
        defer server_thread.join();

        if (doClientGet(io, port, ca_a_path, cli_cert_path, cli_key_path)) |_| {
            return error.ExplicitBundleMtlsServerTrustedEnvCa;
        } else |_| {}
    }

    // Phase 3: Positive control mTLS server trusting ca_a accepts client_a.
    {
        var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 16);
        defer listener.close(io);
        const port = listener.boundIp().getPort();

        const server_thread = try std.Thread.spawn(.{}, runTlsServerThread, .{ServerThreadArgs{
            .io = io,
            .listener = &listener,
            .cert_path = srv_cert_path,
            .key_path = srv_key_path,
            .client_ca_path = ca_a_path,
            .max_requests = 1,
        }});
        defer server_thread.join();

        const status = try doClientGet(io, port, ca_a_path, cli_cert_path, cli_key_path);
        if (status != 200) return error.PositiveControlMtlsServerFailed;
    }
}

pub fn main(init: std.process.Init) !void {
    if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
    if (comptime !build_options.aws_lc_no_getenv) return error.AwsLcNoGetenvNotEnabled;

    const io = init.io;
    const gpa = init.gpa;

    var args_it = try init.minimal.args.iterateAllocator(gpa);
    defer args_it.deinit();
    const self_exe = args_it.next() orelse return error.MissingArgv0;
    const arg1 = args_it.next() orelse return error.MissingTargetBinaryArg;

    if (std.mem.eql(u8, arg1, "--child")) {
        const scratch_path = args_it.next() orelse return error.MissingScratchPath;
        try runChildVerification(io, scratch_path);
        return;
    }

    // Step 1: Audit the ELF64 binary for zero getenv references.
    try auditElfNoGetenv(io, gpa, arg1);

    // Step 2: Generate two independent CAs (ca_a and ca_b) and write PEM material.
    var ca_a = try pki.x509.generateCa("Sluice NoGetenv Test CA A", null, 1, 86400);
    defer ca_a.deinit();
    var server_a = try pki.x509.issueLeaf(&ca_a, "localhost", "DNS:localhost,IP:127.0.0.1", .server_auth, 10, 3600);
    defer server_a.deinit();
    var client_a = try pki.x509.issueLeaf(&ca_a, "test-client-a", "URI:spiffe://test/client-a", .client_auth, 11, 3600);
    defer client_a.deinit();

    var ca_b = try pki.x509.generateCa("Sluice NoGetenv Test CA B", null, 2, 86400);
    defer ca_b.deinit();

    const ca_a_pem = try exportCert(ca_a.cert);
    const ca_b_pem = try exportCert(ca_b.cert);
    const srv_cert_pem = try exportCert(server_a.cert);
    var srv_key_pem = try exportKey(server_a.pkey);
    defer std.crypto.secureZero(u8, &srv_key_pem.buf);
    const cli_cert_pem = try exportCert(client_a.cert);
    var cli_key_pem = try exportKey(client_a.pkey);
    defer std.crypto.secureZero(u8, &cli_key_pem.buf);

    var scratch_buf: [256]u8 = undefined;
    const pid = std.os.linux.getpid();
    const scratch_path = try std.fmt.bufPrint(&scratch_buf, ".zig-cache/tmp/aws-lc-no-getenv-{d}", .{pid});
    try std.Io.Dir.cwd().createDirPath(io, scratch_path);
    defer std.Io.Dir.cwd().deleteTree(io, scratch_path) catch {};

    var scratch_dir = try std.Io.Dir.cwd().openDir(io, scratch_path, .{});
    defer scratch_dir.close(io);

    try writeFile(io, scratch_dir, "ca_a.pem", ca_a_pem.slice());
    try writeFile(io, scratch_dir, "ca_b.pem", ca_b_pem.slice());
    try writeFile(io, scratch_dir, "server_a.crt", srv_cert_pem.slice());
    try writeFile(io, scratch_dir, "server_a.key", srv_key_pem.slice());
    try writeFile(io, scratch_dir, "client_a.crt", cli_cert_pem.slice());
    try writeFile(io, scratch_dir, "client_a.key", cli_key_pem.slice());

    try scratch_dir.createDirPath(io, "cert_dir");
    var cert_dir = try scratch_dir.openDir(io, "cert_dir", .{});
    defer cert_dir.close(io);
    try writeFile(io, cert_dir, "ca_a.pem", ca_a_pem.slice());

    // Step 3: Spawn child with SSL_CERT_FILE, SSL_CERT_DIR, and OPENSSL_ia32cap set.
    var ca_a_file_buf: [512]u8 = undefined;
    var ca_a_dir_buf: [512]u8 = undefined;
    const ca_a_file_abs = try std.fmt.bufPrint(&ca_a_file_buf, "{s}/ca_a.pem", .{scratch_path});
    const ca_a_dir_abs = try std.fmt.bufPrint(&ca_a_dir_buf, "{s}/cert_dir", .{scratch_path});

    var env_map = std.process.Environ.Map.init(gpa);
    defer env_map.deinit();
    try env_map.put("SSL_CERT_FILE", ca_a_file_abs);
    try env_map.put("SSL_CERT_DIR", ca_a_dir_abs);
    try env_map.put("OPENSSL_ia32cap", "0");

    var child = try std.process.spawn(io, .{
        .argv = &.{ self_exe, "--child", scratch_path },
        .environ_map = &env_map,
        .stdin = .ignore,
        .stdout = .inherit,
        .stderr = .inherit,
    });
    const term = try child.wait(io);
    switch (term) {
        .exited => |code| if (code != 0) return error.ChildVerificationFailed,
        else => return error.ChildTerminatedAbnormally,
    }
}
