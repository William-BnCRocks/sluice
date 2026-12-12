//! realtime: Zero-allocation WebSocket (RFC 6455) handshake & frame parser,
//! Server-Sent Events (SSE) event & keepalive formatter, and WHIP/WHEP (RFC 9725) helpers.

const std = @import("std");
const assert = std.debug.assert;

pub const ws_guid = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const ws_frame_payload_bytes_max: u64 = 16 * 1024 * 1024;

pub const SseHeader = struct {
    name: []const u8,
    value: []const u8,
};

/// Standard HTTP response headers for Server-Sent Events (`text/event-stream`)
/// disabling proxy buffering and intermediate caches.
pub const sse_response_headers = [_]SseHeader{
    .{ .name = "Content-Type", .value = "text/event-stream; charset=utf-8" },
    .{ .name = "Cache-Control", .value = "no-cache" },
    .{ .name = "X-Accel-Buffering", .value = "no" },
};

pub const WsOpcode = enum(u4) {
    continuation = 0x0,
    text = 0x1,
    binary = 0x2,
    close = 0x8,
    ping = 0x9,
    pong = 0xA,
    _,

    pub fn isControl(self: WsOpcode) bool {
        return (@backingInt(self) & 0x8) != 0;
    }
};

pub const WsFrameHeader = struct {
    fin: bool,
    opcode: WsOpcode,
    masked: bool,
    mask_key: [4]u8,
    payload_len: u64,
    header_len: u8,
};

pub const WsError = error{
    Incomplete,
    UnmaskedClientFrame,
    ControlFrameTooLarge,
    FragmentedControlFrame,
    PayloadTooLarge,
    ReservedBitsSet,
    BufferTooSmall,
};

/// Computes the RFC 6455 `Sec-WebSocket-Accept` value (28 base64 bytes).
pub fn computeAcceptKey(client_key: []const u8, out: *[28]u8) void {
    var hasher = std.crypto.hash.Sha1.init(.{});
    hasher.update(client_key);
    hasher.update(ws_guid);
    var digest: [20]u8 = undefined;
    hasher.final(&digest);
    const encoded = std.base64.standard.Encoder.encode(out, &digest);
    assert(encoded.len == 28);
}

/// Parses a WebSocket frame header with strict RFC 6455 bounds checks.
pub fn parseFrameHeader(raw: []const u8, require_mask: bool) WsError!WsFrameHeader {
    if (raw.len < 2) return error.Incomplete;

    const b0 = raw[0];
    const b1 = raw[1];
    if ((b0 & 0x70) != 0) return error.ReservedBitsSet;

    const fin = (b0 & 0x80) != 0;
    const opcode: WsOpcode = @fromBackingInt(@intCast(@as(u4, @truncate(b0 & 0x0F))));
    const masked = (b1 & 0x80) != 0;
    if (require_mask and !masked) return error.UnmaskedClientFrame;

    const len7: u8 = b1 & 0x7F;
    var offset: usize = 2;
    var payload_len: u64 = len7;

    if (len7 == 126) {
        if (raw.len < 4) return error.Incomplete;
        payload_len = std.mem.readInt(u16, raw[2..4], .big);
        offset = 4;
    } else if (len7 == 127) {
        if (raw.len < 10) return error.Incomplete;
        payload_len = std.mem.readInt(u64, raw[2..10], .big);
        offset = 10;
    }

    if (opcode.isControl()) {
        if (!fin) return error.FragmentedControlFrame;
        if (payload_len > 125) return error.ControlFrameTooLarge;
    }
    if (payload_len > ws_frame_payload_bytes_max) return error.PayloadTooLarge;

    var mask_key: [4]u8 = .{ 0, 0, 0, 0 };
    if (masked) {
        if (raw.len < offset + 4) return error.Incomplete;
        @memcpy(&mask_key, raw[offset .. offset + 4]);
        offset += 4;
    }

    return .{
        .fin = fin,
        .opcode = opcode,
        .masked = masked,
        .mask_key = mask_key,
        .payload_len = payload_len,
        .header_len = @intCast(offset),
    };
}

/// Applies RFC 6455 XOR masking/unmasking in place.
pub fn applyMask(payload: []u8, mask_key: [4]u8) void {
    for (payload, 0..) |*b, i| {
        b.* ^= mask_key[i & 3];
    }
}

/// Encodes an unmasked server-to-client WebSocket frame into `out`.
pub fn encodeServerFrame(opcode: WsOpcode, fin: bool, payload: []const u8, out: []u8) WsError![]const u8 {
    return encodeFrame(opcode, fin, payload, null, out);
}

/// The caller supplies a fresh, unpredictable mask key per frame. Payload and
/// output must be disjoint. Errors leave the entire output buffer unchanged.
pub fn encodeClientFrame(opcode: WsOpcode, fin: bool, payload: []const u8, mask_key: [4]u8, out: []u8) (WsError || error{InvalidOpcode})![]const u8 {
    switch (opcode) {
        .binary, .text, .continuation => {},
        .ping, .pong, .close => {
            if (!fin) return error.FragmentedControlFrame;
            if (payload.len > 125) return error.ControlFrameTooLarge;
        },
        _ => return error.InvalidOpcode,
    }
    if (payload.len > ws_frame_payload_bytes_max) return error.PayloadTooLarge;
    return encodeFrame(opcode, fin, payload, mask_key, out);
}

fn encodeFrame(opcode: WsOpcode, fin: bool, payload: []const u8, mask: ?[4]u8, out: []u8) WsError![]const u8 {
    const prefix_len: usize = if (payload.len < 126) 2 else if (payload.len <= 65_535) 4 else 10;
    const hdr_len = if (mask == null) prefix_len else prefix_len + 4;
    if (out.len < hdr_len or out.len - hdr_len < payload.len) return error.BufferTooSmall;

    out[0] = (if (fin) @as(u8, 0x80) else 0) | @as(u8, @backingInt(opcode));
    if (payload.len < 126) {
        out[1] = @intCast(payload.len);
    } else if (payload.len <= 65_535) {
        out[1] = 126;
        std.mem.writeInt(u16, out[2..4], @intCast(payload.len), .big);
    } else {
        out[1] = 127;
        std.mem.writeInt(u64, out[2..10], @intCast(payload.len), .big);
    }

    const body = out[hdr_len..][0..payload.len];
    @memcpy(body, payload);
    if (mask) |key| {
        out[1] |= 0x80;
        @memcpy(out[prefix_len..hdr_len], &key);
        applyMask(body, key);
    }
    return out[0 .. hdr_len + payload.len];
}

/// Formats a Server-Sent Event (SSE) record safely handling multi-line payloads.
pub fn formatSseEvent(
    out: []u8,
    id: ?[]const u8,
    event_name: ?[]const u8,
    data: []const u8,
    retry_ms: ?u32,
) error{ NoSpaceLeft, InvalidHeader }![]const u8 {
    var pos: usize = 0;

    if (id) |v| {
        // EventSource ignores an id containing NUL, so reject it like CR and LF.
        if (std.mem.indexOfAny(u8, v, "\r\n\x00") != null) return error.InvalidHeader;
        const s = try std.fmt.bufPrint(out[pos..], "id: {s}\n", .{v});
        pos += s.len;
    }
    if (event_name) |v| {
        if (std.mem.indexOfAny(u8, v, "\r\n") != null) return error.InvalidHeader;
        const s = try std.fmt.bufPrint(out[pos..], "event: {s}\n", .{v});
        pos += s.len;
    }
    if (retry_ms) |ms| {
        const s = try std.fmt.bufPrint(out[pos..], "retry: {d}\n", .{ms});
        pos += s.len;
    }

    // EventSource ends a line at CRLF, a lone LF, or a lone CR, so each of them starts a
    // new `data:` line. A trailing separator yields a final empty `data:` line, which keeps
    // the line break in the payload the client reassembles.
    var line_start: usize = 0;
    var i: usize = 0;
    while (i < data.len) {
        const c = data[i];
        if (c != '\r' and c != '\n') {
            i += 1;
            continue;
        }
        const s = try std.fmt.bufPrint(out[pos..], "data: {s}\n", .{data[line_start..i]});
        pos += s.len;
        i += if (c == '\r' and i + 1 < data.len and data[i + 1] == '\n') 2 else 1;
        line_start = i;
    }
    assert(line_start <= data.len);
    const last = try std.fmt.bufPrint(out[pos..], "data: {s}\n", .{data[line_start..]});
    pos += last.len;

    if (pos >= out.len) return error.NoSpaceLeft;
    out[pos] = '\n';
    pos += 1;
    return out[0..pos];
}

/// Formats a Server-Sent Events (SSE) comment / keepalive frame (`: <comment>\n\n`),
/// rejecting CR/LF/NUL bytes to prevent event injection.
pub fn formatSseComment(
    out: []u8,
    comment: []const u8,
) error{ NoSpaceLeft, InvalidHeader }![]const u8 {
    for (comment) |c| {
        if (c == '\r' or c == '\n' or c == 0) return error.InvalidHeader;
    }
    const text = if (comment.len > 0) comment else "keepalive";
    return std.fmt.bufPrint(out, ": {s}\n\n", .{text});
}

/// Validates a WHIP/WHEP SDP offer content-type header.
pub fn isSdpContentType(content_type: ?[]const u8) bool {
    const raw = content_type orelse return false;
    const semi = std.mem.indexOfScalar(u8, raw, ';');
    const media = std.mem.trim(u8, if (semi) |s| raw[0..s] else raw, " \t");
    return std.ascii.eqlIgnoreCase(media, "application/sdp");
}

fn isValidWhipLocation(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |b| {
        if (b < 0x21 or b > 0x7e) return false;
    }
    return true;
}

/// Validates an RFC 9110 §8.8.3 opaque ETag value (`*etagc`: `%x21 / %x23-7E / %x80-FF`).
/// Empty values and obs-text bytes are permitted; quotes, spaces, CTLs, and DEL are rejected.
fn isValidWhipEtag(value: []const u8) bool {
    for (value) |b| {
        if (b < 0x21 or b == '"' or b == 0x7f) return false;
    }
    return true;
}

fn isValidWhipLinkUri(value: []const u8) bool {
    if (value.len == 0) return false;
    for (value) |b| {
        if (b < 0x21 or b > 0x7e or b == '<' or b == '>') return false;
    }
    return true;
}

fn decimalDigits(n: usize) usize {
    var v = n;
    var digits: usize = 1;
    while (v >= 10) : (v /= 10) digits += 1;
    return digits;
}

fn whipCreatedResponseLen(
    resource_location_len: usize,
    etag_len: usize,
    ice_server_url_len: usize,
    answer_sdp_len: usize,
) error{NoSpaceLeft}!usize {
    const fixed_len =
        ("HTTP/1.1 201 Created\r\n" ++
            "Content-Type: application/sdp\r\n" ++
            "Location: " ++ "\r\n" ++
            "ETag: \"" ++ "\"\r\n" ++
            "Link: <" ++ ">; rel=\"ice-server\"\r\n" ++
            "Content-Length: " ++ "\r\n\r\n").len;
    var total: usize = fixed_len;
    total = std.math.add(usize, total, resource_location_len) catch return error.NoSpaceLeft;
    total = std.math.add(usize, total, etag_len) catch return error.NoSpaceLeft;
    total = std.math.add(usize, total, ice_server_url_len) catch return error.NoSpaceLeft;
    total = std.math.add(usize, total, decimalDigits(answer_sdp_len)) catch return error.NoSpaceLeft;
    total = std.math.add(usize, total, answer_sdp_len) catch return error.NoSpaceLeft;
    return total;
}

/// Formats a WHIP/WHEP 201 Created HTTP/1.1 response with Location, ETag, and ICE Link header.
/// Validates all header-bound values and output capacity (with overflow-checked length arithmetic)
/// before writing any bytes to `out`.
/// Intentionally returns `error{ InvalidHeader, NoSpaceLeft }` (matching `formatSseEvent` and
/// `formatSseComment`) so callers must handle rejected header values fail-closed.
pub fn formatWhipCreatedResponse(
    out: []u8,
    resource_location: []const u8,
    etag: []const u8,
    ice_server_url: []const u8,
    answer_sdp: []const u8,
) error{ InvalidHeader, NoSpaceLeft }![]const u8 {
    if (!isValidWhipLocation(resource_location)) return error.InvalidHeader;
    if (!isValidWhipEtag(etag)) return error.InvalidHeader;
    if (!isValidWhipLinkUri(ice_server_url)) return error.InvalidHeader;

    const needed = try whipCreatedResponseLen(
        resource_location.len,
        etag.len,
        ice_server_url.len,
        answer_sdp.len,
    );
    if (needed > out.len) return error.NoSpaceLeft;
    return std.fmt.bufPrint(
        out,
        "HTTP/1.1 201 Created\r\n" ++
            "Content-Type: application/sdp\r\n" ++
            "Location: {s}\r\n" ++
            "ETag: \"{s}\"\r\n" ++
            "Link: <{s}>; rel=\"ice-server\"\r\n" ++
            "Content-Length: {d}\r\n\r\n{s}",
        .{ resource_location, etag, ice_server_url, answer_sdp.len, answer_sdp },
    );
}

test "RFC 6455 Sec-WebSocket-Accept vector and masked frame round-trip" {
    var accept: [28]u8 = undefined;
    computeAcceptKey("dGhlIHNhbXBsZSBub25jZQ==", &accept);
    try std.testing.expectEqualStrings("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", &accept);

    // Masked client text frame containing "Hi".
    var raw = [_]u8{ 0x81, 0x82, 0x37, 0xFA, 0x21, 0x3D, 'H' ^ 0x37, 'i' ^ 0xFA };
    const hdr = try parseFrameHeader(&raw, true);
    try std.testing.expect(hdr.fin);
    try std.testing.expectEqual(WsOpcode.text, hdr.opcode);
    try std.testing.expectEqual(@as(u64, 2), hdr.payload_len);
    applyMask(raw[hdr.header_len .. hdr.header_len + @as(usize, @intCast(hdr.payload_len))], hdr.mask_key);
    try std.testing.expectEqualStrings("Hi", raw[hdr.header_len..]);

    // Unmasked client frame must be rejected when require_mask=true.
    const unmasked = [_]u8{ 0x81, 0x02, 'H', 'i' };
    try std.testing.expectError(error.UnmaskedClientFrame, parseFrameHeader(&unmasked, true));

    var enc_buf: [64]u8 = undefined;
    const enc = try encodeServerFrame(.text, true, "pong", &enc_buf);
    const dec = try parseFrameHeader(enc, false);
    try std.testing.expectEqualStrings("pong", enc[dec.header_len..]);
}

test "client frame matches RFC 6455 section 5.7 and does not modify its source" {
    const key = [4]u8{ 0x37, 0xfa, 0x21, 0x3d };
    const expected = [_]u8{ 0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58 };
    var out: [12]u8 = @splat(0xad);
    var input = "Hello".*;
    const frame = try encodeClientFrame(.text, true, &input, key, &out);
    try std.testing.expectEqualSlices(u8, &expected, frame);
    try std.testing.expectEqualStrings("Hello", &input);
    try std.testing.expectEqual(@as(u8, 0xad), out[frame.len]);
}

test "client and server agree on each length transition, including an empty frame" {
    const key = [4]u8{ 0, 2, 128, 255 };
    var out: [65536 + 14]u8 = undefined;
    var input: [65536]u8 = undefined;
    for (&input, 0..) |*b, i| b.* = @truncate(i * 5);
    for ([_]usize{ 0, 1, 125, 126, 127, 65535, 65536 }) |n| {
        const prefix: usize = if (n < 126) 2 else if (n < 65536) 4 else 10;
        const end = prefix + 4 + n;
        @memset(&out, 0xa7);
        try std.testing.expectError(error.BufferTooSmall, encodeClientFrame(.binary, false, input[0..n], key, out[0 .. end - 1]));
        try std.testing.expect(std.mem.allEqual(u8, &out, 0xa7));

        const frame = try encodeClientFrame(.binary, false, input[0..n], key, out[0..end]);
        const h = try parseFrameHeader(frame, true);
        try std.testing.expect(!h.fin and h.masked and h.opcode == .binary);
        try std.testing.expectEqual(key, h.mask_key);
        try std.testing.expectEqual(n, h.payload_len);
        try std.testing.expectEqual(prefix + 4, h.header_len);
        try std.testing.expectEqual(end, frame.len);
        for (frame[h.header_len..], 0..) |byte, i| {
            try std.testing.expectEqual(input[i] ^ key[i % 4], byte);
        }
        const server = try encodeServerFrame(.binary, false, input[0..n], &out);
        const plain = try parseFrameHeader(server, false);
        try std.testing.expect(!plain.fin and !plain.masked);
        try std.testing.expectEqual(prefix, plain.header_len);
        try std.testing.expectEqualSlices(u8, input[0..n], server[plain.header_len..]);
    }
}

test "client controls and continuation use their own mask and reject invalid shapes atomically" {
    const key = [4]u8{ 9, 2, 23, 128 };
    var out: [142]u8 = undefined;
    const input: [126]u8 = @splat('x');
    for ([_]WsOpcode{ .ping, .pong, .close, .continuation }) |op| {
        const frame = try encodeClientFrame(op, true, "", key, &out);
        const h = try parseFrameHeader(frame, true);
        try std.testing.expect(h.fin and h.masked and h.opcode == op and h.header_len == 6);
        try std.testing.expectEqual(key, h.mask_key);
        if (op == .continuation) continue;
        _ = try encodeClientFrame(op, true, input[0..125], key, &out);
        @memset(&out, 0xab);
        try std.testing.expectError(error.FragmentedControlFrame, encodeClientFrame(op, false, "", key, &out));
        try std.testing.expectError(error.ControlFrameTooLarge, encodeClientFrame(op, true, &input, key, &out));
        try std.testing.expect(std.mem.allEqual(u8, &out, 0xab));
    }
    @memset(&out, 0xb3);
    for ([_]u4{ 3, 4, 5, 6, 7, 11, 12, 13, 14, 15 }) |value| {
        try std.testing.expectError(error.InvalidOpcode, encodeClientFrame(@fromBackingInt(value), true, "", key, &out));
    }
    const oversized = try std.testing.allocator.alloc(u8, ws_frame_payload_bytes_max + 1);
    defer std.testing.allocator.free(oversized);
    try std.testing.expectError(error.PayloadTooLarge, encodeClientFrame(.binary, true, oversized, key, &out));
    try std.testing.expect(std.mem.allEqual(u8, &out, 0xb3));
}

test "SSE data splits on CR, LF and CRLF without dropping lines" {
    const cases = [_]struct { data: []const u8, expected: []const u8 }{
        .{ .data = "", .expected = "data: \n\n" },
        .{ .data = "a\nb", .expected = "data: a\ndata: b\n\n" },
        .{ .data = "a\r\nb", .expected = "data: a\ndata: b\n\n" },
        .{ .data = "a\rb", .expected = "data: a\ndata: b\n\n" },
        .{ .data = "a\r", .expected = "data: a\ndata: \n\n" },
        .{ .data = "a\n", .expected = "data: a\ndata: \n\n" },
        .{ .data = "a\r\n", .expected = "data: a\ndata: \n\n" },
        .{ .data = "\r", .expected = "data: \ndata: \n\n" },
        .{ .data = "a\n\rb", .expected = "data: a\ndata: \ndata: b\n\n" },
        .{ .data = "a\r\r\nb", .expected = "data: a\ndata: \ndata: b\n\n" },
        .{ .data = "a\r\n\nb\r", .expected = "data: a\ndata: \ndata: b\ndata: \n\n" },
    };
    var buf: [128]u8 = undefined;
    for (cases) |case| {
        const sse = try formatSseEvent(&buf, null, null, case.data, null);
        try std.testing.expectEqualStrings(case.expected, sse);
        // The record carries no CR, so a client cannot see a split the server did not write.
        try std.testing.expect(std.mem.indexOfScalar(u8, sse, '\r') == null);
    }

    // CR, LF and NUL in an id are rejected rather than emitted.
    for ([_][]const u8{ "1\x002", "\x00", "a\rb", "a\nb" }) |bad_id| {
        try std.testing.expectError(
            error.InvalidHeader,
            formatSseEvent(&buf, bad_id, null, "x", null),
        );
    }

    // A buffer one byte short of the record fails instead of truncating it.
    const full = try formatSseEvent(&buf, "7", null, "a\rb\r", null);
    try std.testing.expectEqualStrings("id: 7\ndata: a\ndata: b\ndata: \n\n", full);
    for (0..full.len) |len| {
        try std.testing.expectError(
            error.NoSpaceLeft,
            formatSseEvent(buf[0..len], "7", null, "a\rb\r", null),
        );
    }
}

test "SSE multi-line formatting, keepalive comments, and WHIP 201 response" {
    var sse_buf: [256]u8 = undefined;
    const sse = try formatSseEvent(&sse_buf, "42", "metrics", "line1\nline2", 3000);
    try std.testing.expectEqualStrings("id: 42\nevent: metrics\nretry: 3000\ndata: line1\ndata: line2\n\n", sse);

    var comment_buf: [64]u8 = undefined;
    const ka = try formatSseComment(&comment_buf, "keepalive");
    try std.testing.expectEqualStrings(": keepalive\n\n", ka);
    try std.testing.expectError(error.InvalidHeader, formatSseComment(&comment_buf, "bad\ndata: pwn"));
    try std.testing.expectEqual(@as(usize, 3), sse_response_headers.len);

    try std.testing.expect(isSdpContentType("application/sdp; charset=utf-8"));
    try std.testing.expect(!isSdpContentType("application/json"));

    var whip_buf: [512]u8 = undefined;
    const whip = try formatWhipCreatedResponse(&whip_buf, "/whip/sess-1", "v1", "stun:stun.sluice.dev:3478", "v=0\r\n");
    try std.testing.expect(std.mem.indexOf(u8, whip, "HTTP/1.1 201 Created") != null);
    try std.testing.expect(std.mem.indexOf(u8, whip, "Location: /whip/sess-1") != null);
}

test "WHIP 201 response validates header-bound values without partial output" {
    var buf: [512]u8 = undefined;
    const expected =
        "HTTP/1.1 201 Created\r\n" ++
        "Content-Type: application/sdp\r\n" ++
        "Location: /whip/sess-1\r\n" ++
        "ETag: \"v1\"\r\n" ++
        "Link: <stun:stun.sluice.dev:3478>; rel=\"ice-server\"\r\n" ++
        "Content-Length: 5\r\n\r\n" ++
        "v=0\r\n";
    const ok = try formatWhipCreatedResponse(&buf, "/whip/sess-1", "v1", "stun:stun.sluice.dev:3478", "v=0\r\n");
    try std.testing.expectEqualStrings(expected, ok);

    const bad_locations = [_][]const u8{
        "",
        "/whip/a\r\nX-Injected: 1",
        "/whip/a\nb",
        "/whip/a\rb",
        "/whip/a\x00b",
        "/whip/a b",
        "/whip/a\x7fb",
    };
    for (bad_locations) |bad| {
        @memset(&buf, 0xAA);
        try std.testing.expectError(
            error.InvalidHeader,
            formatWhipCreatedResponse(&buf, bad, "v1", "stun:stun.sluice.dev:3478", "v=0\r\n"),
        );
        try std.testing.expect(std.mem.allEqual(u8, &buf, 0xAA));
    }

    // RFC 9110 §8.8.3 allows empty ETags and obs-text bytes (0x80..0xFF).
    const empty_etag = try formatWhipCreatedResponse(&buf, "/whip/sess-1", "", "stun:stun.sluice.dev:3478", "v=0\r\n");
    try std.testing.expect(std.mem.indexOf(u8, empty_etag, "ETag: \"\"\r\n") != null);
    const obs_etag = try formatWhipCreatedResponse(&buf, "/whip/sess-1", "v\x80\xff", "stun:stun.sluice.dev:3478", "v=0\r\n");
    try std.testing.expect(std.mem.indexOf(u8, obs_etag, "ETag: \"v\x80\xff\"\r\n") != null);

    // Checked length helper fails closed with NoSpaceLeft on usize overflow.
    try std.testing.expectError(error.NoSpaceLeft, whipCreatedResponseLen(std.math.maxInt(usize), 1, 1, 0));

    const bad_etags = [_][]const u8{
        "v1\"\r\nX-Injected: 1",
        "v\"1",
        "v1\nb",
        "v1\x00",
        "v1\x7f",
        "v 1",
    };
    for (bad_etags) |bad| {
        @memset(&buf, 0xBB);
        try std.testing.expectError(
            error.InvalidHeader,
            formatWhipCreatedResponse(&buf, "/whip/sess-1", bad, "stun:stun.sluice.dev:3478", "v=0\r\n"),
        );
        try std.testing.expect(std.mem.allEqual(u8, &buf, 0xBB));
    }

    const bad_links = [_][]const u8{
        "",
        "stun:a:3478>; rel=\"evil\"; <stun:b",
        "stun:a:3478>\r\nX-Injected: 1",
        "<stun:a:3478",
        "stun:a:3478\nb",
        "stun:a:3478\x00",
        "stun:a 3478",
    };
    for (bad_links) |bad| {
        @memset(&buf, 0xCC);
        try std.testing.expectError(
            error.InvalidHeader,
            formatWhipCreatedResponse(&buf, "/whip/sess-1", "v1", bad, "v=0\r\n"),
        );
        try std.testing.expect(std.mem.allEqual(u8, &buf, 0xCC));
    }

    // Undersized buffer fails cleanly with NoSpaceLeft and zero partial writes.
    var small: [32]u8 = @splat(0xDD);
    try std.testing.expectError(
        error.NoSpaceLeft,
        formatWhipCreatedResponse(&small, "/whip/sess-1", "v1", "stun:stun.sluice.dev:3478", "v=0\r\n"),
    );
    try std.testing.expect(std.mem.allEqual(u8, &small, 0xDD));
}
