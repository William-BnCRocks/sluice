//! Removes content codings from HTTP/1.1 response bodies.

const std = @import("std");
const content_coding = @import("content_coding");
const http_wire = @import("http_wire");
const root = @import("root.zig");
const Codings = content_coding.Codings;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;

/// Turns on decoding of `Content-Encoding`.
///
/// The request offers every supported coding unless `headers` has an
/// `Accept-Encoding`, or a `Range`, for which it asks for `identity`: a part of
/// an encoded body cannot be decoded.
///
/// A body is passed on as received when it has a coding that is not supported,
/// when it answers a range request (206), or when it has no coding. Responses
/// without a body (HEAD, 204 and 304) are not touched either.
pub const ContentDecoding = struct {
    /// Holds the decoder and its window for the length of the exchange.
    gpa: std.mem.Allocator,
    /// These limits apply to every coding of a body. The body limit of the
    /// request bounds the received body and the completely decoded one.
    options: content_coding.Options = .{},
};

/// How a decoded body was received. The response headers stay as they were:
/// `Content-Encoding` names the codings that were removed, and `Content-Length`
/// is the size of the body before decoding.
pub const DecodedBody = struct {
    codings: Codings,
    /// Size of the body before decoding.
    wire_bytes: u64,
};

pub const DecodeError = error{
    /// The decoded body is larger than the body limit or the response buffer, or
    /// the output of one coding is larger than `max_output_bytes`.
    PayloadTooLarge,
    /// The decoded body is larger than `max_expansion` permits.
    ContentExpansionTooLarge,
    /// The body needs a larger window than permitted.
    ContentWindowTooLarge,
    /// The message is complete, but the encoded data in it is not.
    ContentTruncated,
    ContentCorrupt,
    ContentChecksumMismatch,
    /// The message continues after the encoded data.
    ContentTrailingData,
    OutOfMemory,
};

/// Returns `headers` with an added `Accept-Encoding`, or null when the caller
/// has chosen one. The result belongs to the caller.
pub fn offerCodings(gpa: std.mem.Allocator, headers: []const http_wire.Header) std.mem.Allocator.Error!?[]http_wire.Header {
    var value: []const u8 = content_coding.accept_encoding;
    for (headers) |header| {
        if (std.ascii.eqlIgnoreCase(header.name, "Accept-Encoding")) return null;
        if (std.ascii.eqlIgnoreCase(header.name, "Range")) value = "identity";
    }
    const all = try gpa.alloc(http_wire.Header, headers.len + 1);
    @memcpy(all[0..headers.len], headers);
    all[headers.len] = .{ .name = "Accept-Encoding", .value = value };
    return all;
}

/// The codings to remove from the body of `head`, or null to pass it on.
pub fn codingsToRemove(head: *const root.ResponseHead) error{TooManyContentEncodings}!?Codings {
    if (head.isBodyless() or head.status == 206) return null;
    var codings: Codings = .{};
    var too_many = false;
    for (head.parsed.headers[0..head.parsed.header_count]) |header| {
        if (!std.ascii.eqlIgnoreCase(header.name, "Content-Encoding")) continue;
        codings.add(header.value) catch |err| switch (err) {
            error.UnsupportedContentEncoding => return null,
            // A later field can name an unsupported coding.
            error.TooManyContentEncodings => too_many = true,
        };
    }
    if (too_many) return error.TooManyContentEncodings;
    return if (codings.len == 0) null else codings;
}

/// Reader of the encoded body. Keeps the cause of a failed read.
const Wire = struct {
    reader: Reader,
    blocks: root.BodyBlocks,
    pending: []const u8 = "",
    err: ?anyerror = null,

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Wire = @alignCast(@fieldParentPtr("reader", r));
        while (self.pending.len == 0) {
            self.pending = (self.blocks.next() catch |err| {
                self.err = err;
                return error.ReadFailed;
            }) orelse return error.EndOfStream;
        }
        const n = try w.write(self.pending[0..limit.minInt(self.pending.len)]);
        self.pending = self.pending[n..];
        return n;
    }

    /// Notices cancellation and time limits while buffered data is decoded.
    fn check(r: *Reader) error{ReadFailed}!void {
        const self: *Wire = @alignCast(@fieldParentPtr("reader", r));
        self.blocks.transport.checkActive() catch |err| {
            self.err = err;
            return error.ReadFailed;
        };
    }
};

/// Decodes the rest of the message body into `writer` and returns the number of
/// bytes written, at most `limit`. The writer has received up to that many when
/// this fails.
pub fn writeDecoded(
    blocks: root.BodyBlocks,
    writer: *Writer,
    limit: u64,
    codings: *const Codings,
    decoding: ContentDecoding,
    result: *DecodedBody,
) !u64 {
    var wire: Wire = .{
        .reader = .{ .vtable = &.{ .stream = Wire.stream }, .buffer = &.{}, .seek = 0, .end = 0 },
        .blocks = blocks,
    };
    const decoder = try content_coding.Decoder.create(decoding.gpa, &wire.reader, codings.slice(), decoding.options);
    defer decoder.destroy();
    decoder.check = Wire.check;
    var written: u64 = 0;
    while (true) {
        const left = limit - written;
        // At the limit only the end of the body may follow, checksums included.
        var extra: [1]u8 = undefined;
        var probe: Writer = .fixed(&extra);
        const n = decoder.reader.stream(if (left == 0) &probe else writer, .limited64(@max(left, 1))) catch |err| switch (err) {
            error.EndOfStream => break,
            error.WriteFailed => |e| return e,
            // `wire.err` comes first, so that a cancellation is never lost.
            error.ReadFailed => return wire.err orelse switch (decoder.err.?) {
                error.OutputLimitExceeded => error.PayloadTooLarge,
                error.ExpansionLimitExceeded => error.ContentExpansionTooLarge,
                error.WindowLimitExceeded => error.ContentWindowTooLarge,
                error.Truncated => error.ContentTruncated,
                error.Corrupt => error.ContentCorrupt,
                error.ChecksumMismatch => error.ContentChecksumMismatch,
                error.TrailingData => error.ContentTrailingData,
                error.OutOfMemory => |e| e,
                error.ReadFailed => unreachable, // sets `wire.err`
            },
        };
        if (n > left) return error.PayloadTooLarge;
        written += n;
        if (n != 0) try wire.blocks.transport.checkActive();
    }
    try wire.blocks.transport.checkActive();
    result.* = .{ .codings = codings.*, .wire_bytes = wire.blocks.written };
    return written;
}
