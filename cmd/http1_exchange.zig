//! HTTP/1 GET over a blocking TLS session already established by a CLI.
const std = @import("std");
const client = @import("client");
const http_wire = @import("http_wire");
const c = http_wire.c_cores.c;

fn writeAll(ctx: *anyopaque, bytes: []const u8) !void {
    const ssl: *c.SSL = @ptrCast(@alignCast(ctx));
    var offset: usize = 0;
    while (offset < bytes.len) {
        const n = c.SSL_write(ssl, bytes[offset..].ptr, @intCast(bytes.len - offset));
        if (n <= 0) return error.TlsWriteFailed;
        offset += @intCast(n);
    }
}

fn read(ctx: *anyopaque, buf: []u8) !usize {
    const ssl: *c.SSL = @ptrCast(@alignCast(ctx));
    const n = c.SSL_read(ssl, buf.ptr, @intCast(buf.len));
    if (n > 0) return @intCast(n);
    // Only close_notify terminates a close-delimited response successfully.
    if (c.SSL_get_error(ssl, n) == c.SSL_ERROR_ZERO_RETURN) return 0;
    return error.TlsReadFailed;
}

fn discardWriter(ctx: *anyopaque, _: *const client.ResponseHead) !*std.Io.Writer {
    return @ptrCast(@alignCast(ctx));
}

pub const Result = struct {
    status: u16,
    status_line: []const u8,
    body: []const u8,
    reusable: bool,
};

/// Result slices borrow response_buf. Close the session on any error.
pub fn get(
    ssl: *c.SSL,
    host: []const u8,
    path: []const u8,
    keep_alive: bool,
    traceparent: ?[]const u8,
    response_buf: []u8,
    comptime output: enum { capture, discard },
) !Result {
    var scratch: [4096]u8 = undefined;
    var discard_buf: [1024]u8 = undefined;
    var discard = std.Io.Writer.Discarding.init(&discard_buf);
    const opts = client.RequestOptions{
        .host = host,
        .path = path,
        .keep_alive = keep_alive,
        .headers = if (traceparent) |tp| &.{.{ .name = "traceparent", .value = tp }} else &.{},
        .response_sink = if (output == .discard) .{ .ctx = &discard.writer, .selectWriter = discardWriter } else null,
        .max_body_bytes = if (output == .discard) 64 * 1024 * 1024 else response_buf.len,
        .max_read_calls = 64 * 1024,
    };
    const response = try client.executeOnTransport(.{
        .ctx = ssl,
        .writeAllFn = writeAll,
        .readFn = read,
    }, opts, &scratch, response_buf);
    const head = response_buf[0..response.parsed.body_offset];
    const end = std.mem.indexOf(u8, head, "\r\n") orelse return error.InvalidStatusLine;
    return .{
        .status = response.status,
        .status_line = head[0..end],
        .body = response.body,
        .reusable = client.responseAllowsKeepAlive(opts, response),
    };
}
