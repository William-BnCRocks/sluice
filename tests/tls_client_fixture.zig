//! Test-only driver for `tests/tls_client.py`, built by `zig build tls-client-test`.
//!
//! `tls-client-fixture fetch|open|echo|duplex [--ca PEM] [--pin HEX]... [--tls13] [--alpn A,B] [--upload LEN] URL`
//!
//! `fetch` runs one `client.fetch`; `--upload` posts LEN bytes from stdin. `open` drives a `client.Connection` the way
//! another protocol would: it offers the `--alpn` list and, unless the server
//! chose `h2`, sends one HTTP/1.1 request on the raw stream. `echo` returns each
//! line the server sends. `duplex` numbers the lines it sends in one task while
//! another task reads. Both stop at the line `end`. Without `--ca` the
//! system trust store applies. Loopback is allowed. Prints `ok ...` and the
//! response body, or `error NAME` with exit status 1.

const std = @import("std");
const client = @import("client");

pub fn main(init: std.process.Init) !void {
    const args = try init.minimal.args.toSlice(init.arena.allocator());
    var out_buf: [4096]u8 = undefined;
    var stdout = std.Io.File.stdout().writerStreaming(init.io, &out_buf);
    run(init, args, &stdout.interface) catch |err| {
        try stdout.interface.print("error {t}\n", .{err});
        try stdout.interface.flush();
        std.process.exit(1);
    };
    try stdout.interface.flush();
}

fn run(init: std.process.Init, args: []const [:0]const u8, out: *std.Io.Writer) !void {
    const io = init.io;
    const gpa = init.gpa;
    if (args.len < 3) return error.Usage;
    var pins: [17][32]u8 = undefined;
    var pin_count: usize = 0;
    var ca: ?[]const u8 = null;
    var min_tls_version: client.MinTlsVersion = .tls_1_2;
    var protocols: [8][]const u8 = undefined;
    var protocol_count: usize = 0;
    var upload_len: ?u64 = null;
    var i: usize = 2;
    while (i < args.len - 1) : (i += 1) {
        if (std.mem.eql(u8, args[i], "--tls13")) {
            min_tls_version = .tls_1_3;
            continue;
        }
        const value = args[i + 1];
        if (std.mem.eql(u8, args[i], "--ca")) {
            ca = value;
        } else if (std.mem.eql(u8, args[i], "--pin")) {
            if (value.len != 64) return error.Usage;
            _ = try std.fmt.hexToBytes(&pins[pin_count], value);
            pin_count += 1;
        } else if (std.mem.eql(u8, args[i], "--alpn")) {
            var names = std.mem.splitScalar(u8, value, ',');
            while (names.next()) |name| : (protocol_count += 1) protocols[protocol_count] = name;
        } else if (std.mem.eql(u8, args[i], "--upload")) {
            upload_len = try std.fmt.parseInt(u64, value, 10);
        } else return error.Usage;
        i += 1;
    }
    const url = args[args.len - 1];

    var roots: client.FetchRoots = if (ca) |path| blk: {
        var bundle: std.crypto.Certificate.Bundle = .empty;
        errdefer bundle.deinit(gpa);
        try bundle.addCertsFromFilePath(gpa, io, std.Io.Clock.real.now(io), std.Io.Dir.cwd(), path);
        break :blk try .only(gpa, bundle);
    } else try .system(gpa, io);
    defer roots.deinit();

    if (std.mem.eql(u8, args[1], "fetch")) {
        const response = try gpa.alloc(u8, 4 * 1024 * 1024);
        defer gpa.free(response);
        var stdin_buf: [4096]u8 = undefined;
        var stdin = std.Io.File.stdin().readerStreaming(io, &stdin_buf);
        const reply = try client.fetch(io, gpa, url, .{
            .method = if (upload_len == null) .GET else .POST,
            .upload = if (upload_len) |length| .{ .reader = &stdin.interface, .length = length } else null,
            .trust = .{ .roots = &roots },
            .min_tls_version = min_tls_version,
            .spki_pins = if (pin_count == 0) null else pins[0..pin_count],
            .ssrf_policy = .{ .allow_loopback = true },
        }, response);
        try out.print("ok status={d}\n", .{reply.status});
        try out.writeAll(reply.body);
        return;
    }

    var path_buf: [256]u8 = undefined;
    const target: client.Url = try .parse(url, &path_buf);
    const conn = try gpa.create(client.Connection);
    defer gpa.destroy(conn);
    try conn.open(io, gpa, target, .{
        .trust = .{ .roots = &roots },
        .min_tls_version = min_tls_version,
        .spki_pins = if (pin_count == 0) null else pins[0..pin_count],
        .alpn_protocols = protocols[0..protocol_count],
        .ssrf_policy = .{ .allow_loopback = true },
    });
    defer conn.close();
    if (std.mem.eql(u8, args[1], "echo")) {
        var lines: usize = 0;
        while (try readLine(conn)) |line| : (lines += 1) {
            try conn.writer().print("<{s}>\n", .{line});
            try conn.flush();
        }
        try conn.end();
        return out.print("ok lines={d}\n", .{lines});
    }
    if (std.mem.eql(u8, args[1], "duplex")) {
        var stop: std.atomic.Value(bool) = .init(false);
        var sender = try io.concurrent(sendLines, .{ io, conn, &stop });
        defer _ = sender.cancel(io) catch {};
        var lines: usize = 0;
        while (try readLine(conn)) |line| : (lines += 1) {
            if (try std.fmt.parseInt(usize, line, 10) != lines) return error.LineOutOfOrder;
        }
        stop.store(true, .release);
        const sent = try sender.await(io);
        try conn.end();
        return out.print("ok lines={d} sent={d}\n", .{ lines, sent });
    }
    const protocol = conn.negotiatedProtocol();
    try out.print("ok version={t} protocol={s}\n", .{ conn.tls.tls_version, protocol orelse "none" });
    if (protocol != null and std.mem.eql(u8, protocol.?, "h2")) {
        // The connection preface and an empty SETTINGS frame. The server's
        // first frame must be SETTINGS too (RFC 9113 3.4).
        try conn.writer().writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" ++ "\x00\x00\x00\x04\x00\x00\x00\x00\x00");
        try conn.flush();
        const frame = conn.reader().takeArray(9) catch |err| return conn.cause(err);
        try out.print("frame={d}\n", .{frame[3]});
    } else {
        try conn.writer().print("GET {s} HTTP/1.1\r\nHost: {s}\r\nConnection: close\r\n\r\n", .{ target.target, target.host });
        try conn.flush();
        _ = conn.reader().streamRemaining(out) catch |err| return conn.cause(err);
    }
    try conn.end();
}

/// The server's next line, or null for `end`.
fn readLine(conn: *client.Connection) !?[]const u8 {
    const line = conn.reader().takeDelimiterExclusive('\n') catch |err| return conn.cause(err);
    conn.reader().toss(1);
    return if (std.mem.eql(u8, line, "end")) null else line;
}

fn sendLines(io: std.Io, conn: *client.Connection, stop: *std.atomic.Value(bool)) !usize {
    var n: usize = 0;
    while (!stop.load(.acquire)) : (n += 1) {
        try conn.writer().print("<{d}>\n", .{n});
        try conn.flush();
        try io.sleep(.fromMicroseconds(200), .awake);
    }
    return n;
}
