//! content_coding: bounded decoding of HTTP content codings (RFC 9110 8.4).
//!
//! `Decoder` turns the bytes of an encoded message body into the original
//! ones. It reads any `std.Io.Reader` and knows nothing of sockets or of the
//! HTTP version. `gzip` and `deflate` use `std.compress.flate`, `zstd` uses
//! `std.compress.zstd` and `br` uses the `brotli` module.
//!
//! All input is untrusted. Each kind of failure has its own error, and limits
//! cover the output size, the expansion ratio, the window and the number of
//! codings. What std leaves out is done here: gzip and zlib header checks,
//! gzip, zlib and zstd checksums, several gzip members, and a refusal of zstd
//! blocks that would make the std decoder panic.

const std = @import("std");
const assert = std.debug.assert;
const brotli = @import("brotli");
const Allocator = std.mem.Allocator;
const Reader = std.Io.Reader;
const Writer = std.Io.Writer;
const flate = std.compress.flate;
const zstd = std.compress.zstd;

/// An `Accept-Encoding` value that offers every supported coding.
pub const accept_encoding = "gzip, deflate, br, zstd";

/// Most codings that one body may have on top of each other.
pub const codings_max = 3;

pub const Coding = enum {
    gzip,
    deflate,
    br,
    zstd,

    /// Recognizes a content coding name, including the alias `x-gzip`.
    pub fn parse(name: []const u8) ?Coding {
        if (std.ascii.eqlIgnoreCase(name, "x-gzip")) return .gzip;
        inline for (@typeInfo(Coding).@"enum".field_names) |field| {
            if (std.ascii.eqlIgnoreCase(name, field)) return @field(Coding, field);
        }
        return null;
    }
};

/// Codings of one body, in the order in which the sender applied them.
pub const Codings = struct {
    buffer: [codings_max]Coding = undefined,
    len: u8 = 0,

    pub const AddError = error{ UnsupportedContentEncoding, TooManyContentEncodings };

    /// Adds the codings of one `Content-Encoding` field value. Call it for each
    /// such field in order. `identity` and empty list members add nothing. An
    /// unsupported coding is reported even when there are too many, and also by
    /// calls after `TooManyContentEncodings`.
    pub fn add(self: *Codings, value: []const u8) AddError!void {
        var too_many = false;
        var names = std.mem.splitScalar(u8, value, ',');
        while (names.next()) |raw| {
            const name = std.mem.trim(u8, raw, " \t");
            if (name.len == 0 or std.ascii.eqlIgnoreCase(name, "identity")) continue;
            const coding = Coding.parse(name) orelse return error.UnsupportedContentEncoding;
            if (self.len == codings_max) {
                too_many = true;
                continue;
            }
            self.buffer[self.len] = coding;
            self.len += 1;
        }
        if (too_many) return error.TooManyContentEncodings;
    }

    pub fn slice(self: *const Codings) []const Coding {
        return self.buffer[0..self.len];
    }
};

pub const Options = struct {
    /// Largest output of the decoder, and of each coding when there are several.
    max_output_bytes: u64 = 64 * 1024 * 1024,
    /// Largest ratio of output to input bytes, or 0 for no limit. With several
    /// codings the output of each one is compared with the original input.
    max_expansion: u32 = 1000,
    /// Output up to this size may have any ratio.
    expansion_floor_bytes: u64 = 1024 * 1024,
    /// Largest history window. A `zstd` window is never accepted above
    /// `zstd_window_bytes_max`; `br` windows end at 16 MiB.
    max_window_bytes: u32 = 16 * 1024 * 1024,
    /// What to do with bytes after a complete body. Zero bytes after a gzip
    /// member are padding and always accepted.
    trailing_data: enum {
        reject,
        /// Skip them, as browsers do.
        ignore,
    } = .reject,
};

/// RFC 9659: receivers need not support more, and senders must not use more.
pub const zstd_window_bytes_max = 8 * 1024 * 1024;

pub const Error = error{
    /// The output would exceed `Options.max_output_bytes`.
    OutputLimitExceeded,
    /// The output exceeds `Options.max_expansion`.
    ExpansionLimitExceeded,
    /// The body needs a larger window than permitted.
    WindowLimitExceeded,
    /// The input ended inside an encoded body.
    Truncated,
    /// The input is not a valid encoded body.
    Corrupt,
    /// The decoded data does not match its checksum or size field.
    ChecksumMismatch,
    /// Input follows the end of the encoded body.
    TrailingData,
    OutOfMemory,
    /// The source failed; see its own diagnostics.
    ReadFailed,
};

/// Input buffer of every coding. The std zstd decoder looks 2048 bytes ahead.
const input_buffer_bytes = 16 * 1024;

/// Decodes one body. The decoder holds one allocation per coding plus its
/// window, which grows with the output.
pub const Decoder = struct {
    /// Decoded output, without a buffer. Reports every failure as `ReadFailed`
    /// with the cause in `err`. Reads block on the source only when no decoded
    /// bytes are ready, so a stream that its sender flushes is not held back.
    reader: Reader,
    /// Cause of the last `ReadFailed`. Decoding cannot continue after it.
    err: ?Error = null,
    gpa: Allocator,
    options: Options,
    source: Source,
    /// Called with the source that was passed to `create`, to stop decoding for
    /// a reason outside the body, such as a deadline. Set it before the first
    /// read. It runs before every read from the source and every decoding step,
    /// also while they give no output, as empty blocks, padding and skippable
    /// frames do. Between two calls each coding uses at most about 128 KiB of
    /// input and gives as much output. Its error ends decoding with `ReadFailed`.
    check: ?*const fn (source: *Reader) error{ReadFailed}!void = null,
    /// `layers[0]` reads the source.
    layers: [codings_max]*Layer = undefined,
    layers_len: u8 = 0,

    /// Creates a decoder that undoes `codings`, the last one first. `source`
    /// has to end with the encoded body, and it outlives the decoder. The
    /// result must not be moved, hence the allocation. Release it with
    /// `destroy`.
    pub fn create(gpa: Allocator, source: *Reader, codings: []const Coding, options: Options) Allocator.Error!*Decoder {
        assert(codings.len <= codings_max);
        const self = try gpa.create(Decoder);
        self.* = .{
            .reader = .{ .vtable = &.{ .stream = stream }, .buffer = &.{}, .seek = 0, .end = 0 },
            .gpa = gpa,
            .options = options,
            .source = undefined,
        };
        self.source.init(self, source);
        errdefer self.destroy();
        var input = &self.source.reader;
        var left = codings.len;
        while (left != 0) {
            left -= 1;
            const layer = try gpa.create(Layer);
            layer.init(self, input, codings[left]);
            self.layers[self.layers_len] = layer;
            self.layers_len += 1;
            input = &layer.reader;
        }
        return self;
    }

    pub fn destroy(self: *Decoder) void {
        const gpa = self.gpa;
        for (self.layers[0..self.layers_len]) |layer| {
            layer.deinit(gpa);
            gpa.destroy(layer);
        }
        gpa.destroy(self);
    }

    /// Encoded bytes used so far. After the end of the body this is its size.
    pub fn consumedBytes(self: *const Decoder) u64 {
        return self.source.received - self.source.reader.bufferedLen();
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Decoder = @alignCast(@fieldParentPtr("reader", r));
        if (self.err != null) return error.ReadFailed;
        return self.decode(w, limit) catch |err| {
            if (err == error.ReadFailed and self.err == null) self.err = error.ReadFailed;
            return err;
        };
    }

    fn decode(self: *Decoder, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        if (self.layers_len != 0) return self.layers[self.layers_len - 1].reader.stream(w, limit);
        // Without a coding only the output limit applies.
        const input = &self.source.reader;
        const left = self.options.max_output_bytes - self.consumedBytes();
        const ready = more(input) catch |err| return self.fail(err);
        if (!ready) return error.EndOfStream;
        if (left == 0) return self.fail(error.OutputLimitExceeded);
        return input.stream(w, limit.min(.limited64(left)));
    }

    fn fail(self: *Decoder, err: Error) error{ReadFailed} {
        self.err = err;
        return error.ReadFailed;
    }
};

/// Buffers and counts the encoded input.
const Source = struct {
    reader: Reader,
    decoder: *const Decoder,
    inner: *Reader,
    received: u64,
    buffer: [input_buffer_bytes]u8,

    fn init(self: *Source, decoder: *const Decoder, inner: *Reader) void {
        self.decoder = decoder;
        self.inner = inner;
        self.received = 0;
        self.reader = .{ .vtable = &.{ .stream = stream }, .buffer = &self.buffer, .seek = 0, .end = 0 };
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Source = @alignCast(@fieldParentPtr("reader", r));
        try self.runCheck();
        const n = try self.inner.stream(w, limit);
        self.received += n;
        return n;
    }

    fn runCheck(self: *Source) error{ReadFailed}!void {
        if (self.decoder.check) |check| try check(self.inner);
    }
};

/// Undoes one coding. Output collects in `window`, which also is the history
/// that the format refers back to.
const Layer = struct {
    reader: Reader,
    decoder: *Decoder,
    input: *Reader,
    window: []u8,
    /// `window[delivered..end]` waits for delivery.
    delivered: usize,
    end: usize,
    produced: u64,
    failed: bool,
    state: union(enum) {
        gzip: Deflate,
        deflate: Deflate,
        zstd: Zstd,
        br: brotli.Decompress,
        end,
    },
    /// The next coding reads this one through it.
    buffer: [input_buffer_bytes]u8,

    fn init(self: *Layer, decoder: *Decoder, input: *Reader, coding: Coding) void {
        self.decoder = decoder;
        self.input = input;
        self.window = &.{};
        self.delivered = 0;
        self.end = 0;
        self.produced = 0;
        self.failed = false;
        self.reader = .{ .vtable = &.{ .stream = stream }, .buffer = &self.buffer, .seek = 0, .end = 0 };
        self.state = switch (coding) {
            .gzip => .{ .gzip = .{} },
            .deflate => .{ .deflate = .{} },
            .zstd => .{ .zstd = .{} },
            // The limits that all codings share are checked in `advance`.
            .br => .{ .br = .init(input, decoder.gpa, &.{}, .{
                .max_output_bytes = decoder.options.max_output_bytes,
                .max_expansion = 0,
                .max_window_bits = std.math.log2_int(u32, @min(@max(decoder.options.max_window_bytes, 1), 1 << brotli.window_bits_max)),
                .trailing_data = .leave,
            }) },
        };
    }

    fn deinit(self: *Layer, gpa: Allocator) void {
        if (self.state == .br) self.state.br.deinit();
        gpa.free(self.window);
    }

    fn stream(r: *Reader, w: *Writer, limit: std.Io.Limit) Reader.StreamError!usize {
        const self: *Layer = @alignCast(@fieldParentPtr("reader", r));
        if (self.failed) return error.ReadFailed;
        while (self.delivered == self.end) {
            if (self.state == .end) return error.EndOfStream;
            self.advance() catch |err| {
                self.failed = true;
                // A coding below this one has set the cause already.
                if (self.decoder.err == null) self.decoder.err = err;
                return error.ReadFailed;
            };
        }
        const n = try w.write(limit.slice(self.window[self.delivered..self.end]));
        self.delivered += n;
        return n;
    }

    /// Decodes some input. All earlier output has been delivered.
    fn advance(self: *Layer) Error!void {
        try self.decoder.source.runCheck();
        const options = &self.decoder.options;
        if (self.produced == 0 and self.state != .end) {
            // A body without any bytes is an empty body in every coding.
            if (!try more(self.input)) if (self.untouched()) {
                self.finish();
                return;
            };
        }
        const done = switch (self.state) {
            inline .gzip, .deflate => |*format, tag| try format.advance(self, tag == .gzip),
            .zstd => |*format| try format.advance(self),
            .br => |*format| try self.advanceBrotli(format),
            .end => unreachable, // handled by `stream`
        };
        self.produced += self.end - self.delivered;
        if (self.produced > options.max_output_bytes) return error.OutputLimitExceeded;
        if (options.max_expansion != 0 and self.produced > options.expansion_floor_bytes and
            self.produced > self.decoder.consumedBytes() *| options.max_expansion) return error.ExpansionLimitExceeded;
        if (done) {
            if (try more(self.input)) switch (options.trailing_data) {
                .reject => return error.TrailingData,
                .ignore => _ = self.input.discardRemaining() catch return error.ReadFailed,
            };
            self.finish();
        }
    }

    fn untouched(self: *const Layer) bool {
        return switch (self.state) {
            .gzip, .deflate => |*format| format.phase == .header and !format.started,
            .zstd => |*format| !format.started,
            .br => |*format| format.consumed == 0,
            .end => true,
        };
    }

    fn finish(self: *Layer) void {
        if (self.state == .br) self.state.br.deinit();
        self.state = .end;
    }

    fn advanceBrotli(self: *Layer, format: *brotli.Decompress) Error!bool {
        // `brotli` keeps its own window; this one only holds the last piece.
        try self.reserve(0, input_buffer_bytes, input_buffer_bytes);
        var w: Writer = .fixed(self.window[self.end..]);
        const n = format.reader.stream(&w, .limited(input_buffer_bytes)) catch |err| switch (err) {
            error.EndOfStream => return true,
            error.WriteFailed => unreachable, // limited to the free space
            error.ReadFailed => return switch (format.err.?) {
                error.LargeWindowUnsupported => error.WindowLimitExceeded,
                error.ExpansionLimitExceeded, error.TrailingData => unreachable, // disabled
                else => |e| e,
            },
        };
        self.end += n;
        return false;
    }

    /// Makes room for `free` bytes after the last `history` bytes of output.
    /// The window grows with the output up to `bytes_max`, which leaves enough
    /// room that moving the history stays cheap.
    fn reserve(self: *Layer, history: usize, free: usize, bytes_max: usize) Error!void {
        assert(self.delivered == self.end);
        assert(history + free <= bytes_max);
        if (self.window.len - self.end >= free) return;
        const keep = @min(self.end, history);
        const from = self.end - keep;
        if (self.window.len < bytes_max and self.end + free > self.window.len) {
            const size = @min(bytes_max, @max(self.end + free, self.window.len * 2));
            const window = self.decoder.gpa.alloc(u8, size) catch return error.OutOfMemory;
            @memcpy(window[0..keep], self.window[from..self.end]);
            self.decoder.gpa.free(self.window);
            self.window = window;
        } else {
            @memmove(self.window[0..keep], self.window[from..self.end]);
        }
        self.end = keep;
        self.delivered = keep;
    }

    /// Runs a std decoder on the free space of the window. std expects the
    /// history in the writer's buffer.
    fn run(self: *Layer, decompress: *Reader, limit: std.Io.Limit) (Error || error{EndOfStream})!void {
        var w: Writer = .{ .buffer = self.window, .end = self.end, .vtable = &.{ .drain = refuseDrain, .rebase = refuseRebase } };
        // Not `Reader.stream`, which asserts that the result is within `limit`:
        // std.compress.flate exceeds it when a stored block follows other data
        // in one call. The window has room for that.
        const result = decompress.vtable.stream(decompress, &w, limit);
        self.end = w.end;
        _ = result catch |err| switch (err) {
            // More output than any valid block has.
            error.WriteFailed => return error.Corrupt,
            error.ReadFailed, error.EndOfStream => |e| return e,
        };
    }

    fn refuseDrain(_: *Writer, _: []const []const u8, _: usize) Writer.Error!usize {
        return error.WriteFailed;
    }

    fn refuseRebase(_: *Writer, _: usize, _: usize) Writer.Error!void {
        return error.WriteFailed;
    }
};

/// Whether `input` has another byte.
fn more(input: *Reader) Error!bool {
    input.fill(1) catch |err| switch (err) {
        error.EndOfStream => return false,
        error.ReadFailed => |e| return e,
    };
    return true;
}

fn inputError(err: Reader.Error) Error {
    return switch (err) {
        error.EndOfStream => error.Truncated,
        error.ReadFailed => |e| e,
    };
}

/// The `gzip` and `deflate` codings.
const Deflate = struct {
    phase: enum { header, data, footer, padding } = .header,
    /// A header was read, so the body is not empty.
    started: bool = false,
    /// `deflate` data without the zlib wrapper.
    bare: bool = false,
    inflate: flate.Decompress = undefined,
    crc: std.hash.Crc32 = .init(),
    adler: std.hash.Adler32 = .{},
    member_bytes: u64 = 0,

    const window_bytes_max = flate.history_len + 128 * 1024;
    const step_bytes = 32 * 1024;
    // Input that surely covers a block header, and one byte of output even
    // when the sender flushes after every byte.
    const block_header_bytes_max = 512;
    const input_per_byte_max = 16;

    fn advance(self: *Deflate, layer: *Layer, gzip: bool) Error!bool {
        const input = layer.input;
        phase: switch (self.phase) {
            .header => {
                if (gzip) try readGzipHeader(input) else self.bare = !try readZlibHeader(input);
                self.started = true;
                self.inflate = .init(input, .raw, &.{});
                self.crc = .init();
                self.adler = .{};
                self.member_bytes = 0;
                // A member does not refer to the one before it.
                layer.end = 0;
                layer.delivered = 0;
                self.phase = .data;
                continue :phase .data;
            },
            .data => {
                try layer.reserve(flate.history_len, 2 * step_bytes, window_bytes_max);
                // std returns only at the limit or the end of the data, and
                // waits for input before that. Ask for no more than the
                // buffered input gives.
                const ready = (input.bufferedLen() -| block_header_bytes_max) / input_per_byte_max;
                const start = layer.end;
                layer.run(&self.inflate.reader, .limited(@min(step_bytes, @max(ready, 1)))) catch |err| switch (err) {
                    error.EndOfStream => {
                        self.phase = .footer;
                        continue :phase .footer;
                    },
                    error.ReadFailed => return switch (self.inflate.err.?) {
                        error.EndOfStream => error.Truncated,
                        error.ReadFailed => |e| e,
                        else => error.Corrupt,
                    },
                    else => |e| return e,
                };
                const output = layer.window[start..layer.end];
                if (gzip) self.crc.update(output) else if (!self.bare) self.adler.update(output);
                self.member_bytes += output.len;
                return false;
            },
            .footer => {
                if (gzip) {
                    const crc = input.takeInt(u32, .little) catch |err| return inputError(err);
                    const size = input.takeInt(u32, .little) catch |err| return inputError(err);
                    if (crc != self.crc.final()) return error.ChecksumMismatch;
                    if (size != @as(u32, @truncate(self.member_bytes))) return error.ChecksumMismatch;
                    self.phase = .padding;
                    continue :phase .padding;
                }
                if (!self.bare) {
                    const adler = input.takeInt(u32, .big) catch |err| return inputError(err);
                    if (adler != self.adler.adler) return error.ChecksumMismatch;
                }
                return true;
            },
            .padding => {
                // Another member or zeros can follow.
                while (try more(input)) {
                    if (input.buffered()[0] != 0) {
                        const magic = input.peekArray(2) catch |err| switch (err) {
                            error.EndOfStream => return true,
                            error.ReadFailed => |e| return e,
                        };
                        if (!std.mem.eql(u8, magic, &gzip_magic)) return true;
                        self.phase = .header;
                        return false;
                    }
                    input.toss(1);
                }
                return true;
            },
        }
    }

    const gzip_magic = [2]u8{ 0x1f, 0x8b };

    /// RFC 1952 section 2.3.
    fn readGzipHeader(input: *Reader) Error!void {
        var crc: std.hash.Crc32 = .init();
        const head = (try takeHashed(input, 10, &crc))[0..10].*;
        if (!std.mem.eql(u8, head[0..2], &gzip_magic) or head[2] != 8) return error.Corrupt;
        const flags: packed struct(u8) { text: bool, header_crc: bool, extra: bool, name: bool, comment: bool, reserved: u3 } = @bitCast(head[3]);
        if (flags.reserved != 0) return error.Corrupt;
        if (flags.extra) {
            var left: usize = std.mem.readInt(u16, (try takeHashed(input, 2, &crc))[0..2], .little);
            while (left != 0) {
                const n = @min(left, 1024);
                _ = try takeHashed(input, n, &crc);
                left -= n;
            }
        }
        for ([_]bool{ flags.name, flags.comment }) |present| {
            if (!present) continue;
            while ((try takeHashed(input, 1, &crc))[0] != 0) {}
        }
        if (flags.header_crc) {
            const expected: u16 = @truncate(crc.final());
            const actual = input.takeInt(u16, .little) catch |err| return inputError(err);
            if (actual != expected) return error.ChecksumMismatch;
        }
    }

    fn takeHashed(input: *Reader, n: usize, crc: *std.hash.Crc32) Error![]const u8 {
        const bytes = input.take(n) catch |err| return inputError(err);
        crc.update(bytes);
        return bytes;
    }

    /// Reads a zlib header (RFC 1950 section 2.2). Returns false, with nothing
    /// read, when the body starts with bare deflate data. RFC 9110 calls for
    /// the zlib format, but some servers send bare data and browsers take it.
    fn readZlibHeader(input: *Reader) Error!bool {
        const head = input.peekArray(2) catch |err| switch (err) {
            error.EndOfStream => return false,
            error.ReadFailed => |e| return e,
        };
        const value = std.mem.readInt(u16, head, .big);
        const method: u4 = @truncate(head[0]);
        const window_log: u4 = @truncate(head[0] >> 4);
        if (method != 8 or window_log > 7 or value % 31 != 0) return false;
        if (head[1] & 0x20 != 0) return error.Corrupt; // preset dictionary
        input.toss(2);
        return true;
    }
};

/// The `zstd` coding: any number of frames and skippable frames.
const Zstd = struct {
    started: bool = false,
    in_frame: bool = false,
    has_checksum: bool = false,
    window_bytes: usize = 0,
    decompress: zstd.Decompress = undefined,
    hash: std.hash.XxHash64 = undefined,

    fn advance(self: *Zstd, layer: *Layer) Error!bool {
        const input = layer.input;
        if (!self.in_frame) {
            if (!try more(input)) return true;
            return !try self.startFrame(layer);
        }
        const block_max = zstd.block_size_max;
        // One call decodes one block. The std decoder checks a block's size
        // only after writing it; a longer one ends at the end of the window.
        try layer.reserve(self.window_bytes, block_max, self.window_bytes + @max(self.window_bytes / 4, 2 * block_max));
        const start = layer.end;
        layer.run(&self.decompress.reader, .unlimited) catch |err| switch (err) {
            error.EndOfStream => return error.Truncated,
            error.ReadFailed => return switch (self.decompress.err orelse return error.ReadFailed) {
                error.EndOfStream => error.Truncated,
                error.ReadFailed => |e| e,
                else => error.Corrupt,
            },
            else => |e| return e,
        };
        if (self.has_checksum) self.hash.update(layer.window[start..layer.end]);
        if (self.decompress.state == .new_frame) {
            self.in_frame = false;
            // std has read the checksum without comparing it. The bytes are
            // still in the buffer, just before the current position.
            if (self.has_checksum) {
                const expected = std.mem.readInt(u32, input.buffer[input.seek - 4 ..][0..4], .little);
                if (expected != @as(u32, @truncate(self.hash.final()))) return error.ChecksumMismatch;
            }
        }
        return false;
    }

    /// Reads up to the first block of a frame. Returns false, with nothing read,
    /// when the input after a complete frame is not another one.
    fn startFrame(self: *Zstd, layer: *Layer) Error!bool {
        const input = layer.input;
        const Frame = zstd.Decompress.Frame;
        const magic: Frame.Magic = @fromBackingInt(input.peekInt(u32, .little) catch |err| {
            if (err == error.EndOfStream and self.started) return false;
            return inputError(err);
        });
        switch (magic.kind() orelse return if (self.started) false else error.Corrupt) {
            .skippable => {
                input.toss(4);
                const size = input.takeInt(u32, .little) catch |err| return inputError(err);
                input.discardAll(size) catch |err| return inputError(err);
                self.started = true;
                return true;
            },
            .zstandard => {},
        }
        const descriptor: Frame.Zstandard.Header.Descriptor = @bitCast((input.peekArray(5) catch |err| return inputError(err))[4]);
        const dictionary_bytes: usize = ([4]u8{ 0, 1, 2, 4 })[descriptor.dictionary_id_flag];
        const size_bytes: usize = if (descriptor.content_size_flag == 0)
            @intFromBool(descriptor.single_segment_flag)
        else
            @as(usize, 1) << descriptor.content_size_flag;
        const len = 5 + @as(usize, @intFromBool(!descriptor.single_segment_flag)) + dictionary_bytes + size_bytes;
        var fixed: Reader = .fixed((input.peek(len) catch |err| return inputError(err))[4..]);
        const header = Frame.Zstandard.Header.decode(&fixed) catch return error.Corrupt;
        const window = header.windowSize() orelse return error.Corrupt;
        const window_max = @min(zstd_window_bytes_max, layer.decoder.options.max_window_bytes);
        if (window > window_max) return error.WindowLimitExceeded;
        if (header.content_size) |size| {
            if (size > layer.decoder.options.max_output_bytes -| layer.produced) return error.OutputLimitExceeded;
        }
        self.started = true;
        self.in_frame = true;
        self.has_checksum = descriptor.content_checksum_flag;
        self.window_bytes = @intCast(window);
        self.hash = .init(0);
        self.decompress = .init(input, &.{}, .{ .window_len = window_max });
        // Frames do not refer to earlier ones.
        layer.end = 0;
        layer.delivered = 0;
        return true;
    }
};

/// Decodes a complete body held in memory. The caller owns the result.
pub fn decodeAlloc(gpa: Allocator, encoded: []const u8, codings: []const Coding, options: Options) Error![]u8 {
    var source: Reader = .fixed(encoded);
    const decoder = try Decoder.create(gpa, &source, codings, options);
    defer decoder.destroy();
    return decoder.reader.allocRemaining(gpa, .unlimited) catch |err| switch (err) {
        error.OutOfMemory => |e| return e,
        error.ReadFailed => return decoder.err.?,
        error.StreamTooLong => unreachable, // no limit
    };
}

test {
    _ = @import("decode_test.zig");
}
