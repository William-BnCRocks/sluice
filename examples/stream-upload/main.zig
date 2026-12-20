//! Loopback upload server: stream route bodies are counted and CRC-32 checked
//! in fixed slots, then discarded. Nothing is stored.

const std = @import("std");
const sluice = @import("sluice");
const upload = sluice.upload;

const max_uploads = 4;
const max_upload_bytes = 1024 * 1024;
const name_max = 64;

const Slot = struct {
    owner: ?*Uploads = null,
    name_buf: [name_max]u8 = undefined,
    name_len: usize = 0,
    expected_crc: ?u32 = null,
    bytes: u64 = 0,
    crc: std.hash.Crc32 = .init(),
    chunk: [16 * 1024]u8 = undefined,
    reply: [128]u8 = undefined,

    fn name(self: *const Slot) []const u8 {
        return self.name_buf[0..self.name_len];
    }

    fn sink(self: *Slot) upload.Sink {
        return .{
            .context = self,
            .reserve = reserve,
            .return_grant = returnGrant,
            .finish = finish,
            .abort = abort,
        };
    }

    fn reserve(context: *anyopaque, n: usize) upload.Reservation {
        const self: *Slot = @ptrCast(@alignCast(context));
        return .{ .granted = self.chunk[0..@min(n, self.chunk.len)] };
    }

    fn returnGrant(context: *anyopaque, n: usize) void {
        const self: *Slot = @ptrCast(@alignCast(context));
        self.crc.update(self.chunk[0..n]);
        self.bytes += n;
    }

    fn finish(context: *anyopaque) upload.Completion {
        const self: *Slot = @ptrCast(@alignCast(context));
        const crc = self.crc.final();
        if (self.expected_crc) |want| {
            // The driver answers and then calls `abort`, which frees the slot.
            if (want != crc) return .{ .failed = text(422, "checksum mismatch\n") };
        }
        const owner = self.owner.?;
        const body = std.fmt.bufPrint(&self.reply, "{s} bytes={d} crc32={x:0>8}\n", .{ self.name(), self.bytes, crc }) catch unreachable;
        self.owner = null;
        owner.completed += 1;
        // `body` still points into this freed slot. That is sound because the
        // driver encodes `done` before any other upload can claim it.
        return .{ .done = text(201, body) };
    }

    fn abort(context: *anyopaque, reason: upload.AbortReason) void {
        const self: *Slot = @ptrCast(@alignCast(context));
        const owner = self.owner.?;
        self.owner = null;
        owner.aborted += 1;
        owner.last_abort = reason;
    }
};

/// Application state handed to the listener as `app_ctx`; one per server.
const Uploads = struct {
    slots: [max_uploads]Slot = @splat(.{}),
    completed: u64 = 0,
    aborted: u64 = 0,
    last_abort: ?upload.AbortReason = null,
};

fn text(status: u16, body: []const u8) sluice.Response {
    return .{ .status = status, .body = .{ .slice = body }, .content_type = "text/plain" };
}

fn openUpload(ctx: *const sluice.RequestContext) upload.OpenResult {
    const uploads = ctx.appState(Uploads).?;
    const name = ctx.param("name").?;
    if (name.len > name_max) return .{ .reject = text(414, "name too long\n") };
    const expected_crc = if (ctx.header("x-crc32")) |hex|
        std.fmt.parseUnsigned(u32, hex, 16) catch return .{ .reject = text(400, "bad x-crc32\n") }
    else
        null;
    const slot = for (&uploads.slots) |*slot| {
        if (slot.owner == null) break slot;
    } else return .{ .reject = text(503, "no free slot\n") };

    // The request head, including `name`, is gone after this call returns.
    @memcpy(slot.name_buf[0..name.len], name);
    slot.name_len = name.len;
    slot.owner = uploads;
    slot.expected_crc = expected_crc;
    slot.bytes = 0;
    slot.crc = .init();
    return .{ .accept = slot.sink() };
}

fn checksum(ctx: *const sluice.RequestContext) sluice.Response {
    const body = std.fmt.bufPrint(ctx.scratch, "bytes={d} crc32={x:0>8}\n", .{
        ctx.body.len,
        std.hash.Crc32.hash(ctx.body),
    }) catch return .{ .status = 500 };
    return text(200, body);
}

fn progress(ctx: *const sluice.RequestContext) sluice.Response {
    const uploads = ctx.appState(Uploads).?;
    var out: std.Io.Writer = .fixed(ctx.scratch);
    for (&uploads.slots) |*slot| {
        if (slot.owner == null) continue;
        out.print("active {s} bytes={d}\n", .{ slot.name(), slot.bytes }) catch return .{ .status = 500 };
    }
    const last = if (uploads.last_abort) |reason| @tagName(reason) else "none";
    out.print("completed={d} aborted={d} last_abort={s}\n", .{ uploads.completed, uploads.aborted, last }) catch
        return .{ .status = 500 };
    return text(200, out.buffered());
}

const App = sluice.Server(.{
    .max_active_uploads = max_uploads,
    .routes = &.{
        sluice.streamRoute(.{ .method = .PUT, .path = "/uploads/:name", .max_body_bytes = max_upload_bytes, .open = openUpload }),
        .{ .method = .GET, .path = "/uploads", .handler = progress },
        .{ .method = .POST, .path = "/checksum", .handler = checksum },
    },
});

pub fn main(init: std.process.Init) !void {
    const io = init.io;
    var port: u16 = 8080;
    var use_tls = false;
    var args = init.minimal.args.iterate();
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--tls")) {
            use_tls = true;
        } else if (std.mem.eql(u8, arg, "--port")) {
            const value = args.next() orelse return error.MissingPort;
            port = std.fmt.parseUnsigned(u16, value, 10) catch return error.InvalidPort;
        } else {
            std.debug.print("stream-upload [--port PORT] [--tls]\n", .{});
            return error.UnknownOption;
        }
    }

    var app: App = .{};
    var uploads: Uploads = .{};
    var listener = try sluice.core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = port }, 128);
    defer listener.close(io);
    std.debug.print("stream-upload listening on {s}://127.0.0.1:{d}\n", .{
        if (use_tls) "https" else "http",
        listener.boundIp().getPort(),
    });

    const Listener = sluice.PumpServer(32);
    const serve: sluice.ServeConfig = .{ .handle_signals = true };
    if (use_tls) {
        try Listener.serveTlsListener(io, App, &app, &uploads, &listener, .{ .serve = serve });
    } else {
        try Listener.serveHttpListener(io, App, &app, &uploads, &listener, serve);
    }
}
