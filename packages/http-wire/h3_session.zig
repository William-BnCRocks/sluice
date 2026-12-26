//! h3_session: one HTTP/3 connection (RFC 9114) for a server or a client,
//! without I/O. The transport owns the QUIC streams.
//!
//! Received stream octets go in through `receive`, whose `Incoming` returns one
//! `Event` at a time. Octets to send come out of `nextWrite`, and `wrote`,
//! `acknowledged` and `blocked` report what the transport did with them. Nothing
//! calls back into the application.
//!
//! Slices handed out by `nextWrite` stay valid until the transport reports them
//! acknowledged or closes the stream, because QUIC may have to send them again.
//! Bodies are borrowed from the caller under the same rule. The connection must
//! therefore not move, which is why `create` puts it on the heap.
//!
//! Memory is allocated in `create`, apart from one encoded field section per
//! message sent. A peer that breaks the protocol costs either its stream
//! (`Event.stream_error`) or the connection (`error.ConnectionError`, after
//! which `failure` holds the code). `Options` names every limit against abuse.

const std = @import("std");
const field_rules = @import("field_rules.zig");
const frame = @import("h3_frame.zig");
const qpack = @import("qpack.zig");
const assert = std.debug.assert;

pub const Field = qpack.Field;
pub const ErrorCode = frame.ErrorCode;
pub const StreamId = u62;

pub const Role = enum { server, client };

/// Allows `burst` events at once and `per_second` in the long run.
pub const RateLimit = struct { burst: u32, per_second: u32 };

pub const Options = struct {
    /// Request streams open at once. A server rejects more.
    request_streams_max: u32 = 1,
    /// Unidirectional streams that the peer may have open at once. HTTP/3
    /// needs three.
    peer_uni_streams_max: u32 = 10,
    /// Received field section, both as encoded in its frame and as
    /// SETTINGS_MAX_FIELD_SECTION_SIZE counts it. We announce this value.
    section_bytes_max: u32 = 64 * 1024,
    fields_max: u32 = 256,
    /// Name and value octets of one received field.
    field_bytes_max: u32 = 16 * 1024,
    name_bytes_max: u32 = 256,
    /// Payload of a known frame on the control stream.
    control_frame_bytes_max: u32 = 1024,
    /// Input that costs work but makes no progress: unknown frames and streams,
    /// empty DATA, 1xx heads, repeated GOAWAY or MAX_PUSH_ID, priorities, QPACK
    /// instructions, and every `idle_octets_per_charge` octets thrown away.
    idle_input: RateLimit = .{ .burst = 1000, .per_second = 33 },
};

pub const idle_octets_per_charge = 4096;

pub const Section = enum { head, trailers };

pub const Event = union(enum) {
    /// A field of a section whose end has not been checked yet. The text is
    /// valid until the next event.
    field: struct { stream: StreamId, section: Section, name: []const u8, value: []const u8 },
    /// The section is complete and well-formed. After an informational (1xx)
    /// head, the same stream brings another head.
    section_end: struct { stream: StreamId, section: Section, informational: bool },
    /// Body octets, borrowed from the input. The application returns flow
    /// control credit for them; the transport does so for everything else.
    data: struct { stream: StreamId, bytes: []const u8 },
    /// The message is complete and matches its content-length.
    end: struct { stream: StreamId },
    /// A request field section exceeds a limit. The rest of the request is
    /// ignored; a response such as 431 may still be sent.
    section_too_large: struct { stream: StreamId },
    /// The transport must reset the stream in both directions with this code.
    /// Later input on it is ignored.
    stream_error: struct { stream: StreamId, code: ErrorCode },
    /// The transport should ask the peer to stop sending on this stream.
    stop_sending: struct { stream: StreamId, code: ErrorCode },
    settings,
    /// The peer processes no requests with this ID or a higher one. (From a
    /// client this is a push ID, which has no effect.)
    goaway: struct { id: u62 },
};

pub const ConnectionError = error{ConnectionError};

/// What the peer announced. Absent settings are null.
pub const PeerSettings = struct {
    max_field_section_size: ?u62 = null,
    qpack_max_table_capacity: ?u62 = null,
    qpack_blocked_streams: ?u62 = null,
    enable_connect_protocol: ?u62 = null,
    h3_datagram: ?u62 = null,
};

pub const SendError = error{
    /// The stream is unknown, reset or has already ended.
    StreamClosed,
    /// Too much of the stream is unacknowledged. Try again later.
    WouldBlock,
    /// A field that HTTP/3 forbids.
    InvalidField,
    /// The section is larger than the peer accepts.
    FieldSectionTooLarge,
    OutOfMemory,
};

pub const OpenError = SendError || error{
    /// The peer sent GOAWAY.
    ConnectionClosing,
    TooManyStreams,
};

pub const Write = struct { stream: StreamId, count: usize, fin: bool };

pub const Connection = struct {
    gpa: std.mem.Allocator,
    role: Role,
    options: Options,
    requests: []Request,
    peer_uni: []PeerUni,
    /// One decoded field.
    scratch: []u8,
    carries: []u8,
    /// Our control, encoder and decoder streams, once `bind` has named them.
    critical: ?[3]Critical = null,
    control: ControlReader = .{},
    encoder_stream: qpack.EncoderStream = .{},
    decoder_stream: qpack.DecoderStream = .{},
    peer_settings: PeerSettings = .{},
    /// Critical streams that the peer has opened.
    peer_critical: std.EnumSet(UniKind) = .empty,
    /// Why the connection must close. All input is ignored from then on.
    failure: ?ErrorCode = null,
    /// Lowest ID that the peer said it will not process.
    peer_goaway: ?u62 = null,
    peer_max_push_id: ?u62 = null,
    /// Lowest ID that we said we will not process.
    own_goaway: ?u62 = null,
    /// One above the highest request seen, as a stream ID.
    next_request: u62 = 0,
    write_cursor: usize = 0,
    idle_tokens: u32,
    idle_refilled_ns: u64 = 0,
    idle_octets: usize = 0,

    pub fn create(gpa: std.mem.Allocator, role: Role, options: Options) error{OutOfMemory}!*Connection {
        assert(options.request_streams_max > 0 and options.peer_uni_streams_max >= 3);
        assert(options.name_bytes_max <= options.field_bytes_max);
        const conn = try gpa.create(Connection);
        errdefer gpa.destroy(conn);
        const requests = try gpa.alloc(Request, options.request_streams_max);
        errdefer gpa.free(requests);
        const peer_uni = try gpa.alloc(PeerUni, options.peer_uni_streams_max);
        errdefer gpa.free(peer_uni);
        const scratch = try gpa.alloc(u8, options.field_bytes_max);
        errdefer gpa.free(scratch);
        const line_max = qpack.lineLenMax(options.name_bytes_max, options.field_bytes_max);
        const carries = try gpa.alloc(u8, line_max * requests.len);
        for (requests, 0..) |*request, index| request.* = .{ .carry = carries[index * line_max ..][0..line_max] };
        @memset(peer_uni, .{});
        conn.* = .{
            .gpa = gpa,
            .role = role,
            .options = options,
            .requests = requests,
            .peer_uni = peer_uni,
            .scratch = scratch,
            .carries = carries,
            .idle_tokens = options.idle_input.burst,
        };
        return conn;
    }

    pub fn destroy(conn: *Connection) void {
        const gpa = conn.gpa;
        for (conn.requests) |*request| request.out.release(gpa);
        gpa.free(conn.requests);
        gpa.free(conn.peer_uni);
        gpa.free(conn.scratch);
        gpa.free(conn.carries);
        gpa.destroy(conn);
    }

    /// Names the three unidirectional streams that the transport opened for us,
    /// and queues their types and our SETTINGS. The QPACK streams stay silent.
    pub fn bind(conn: *Connection, control: StreamId, encoder: StreamId, decoder: StreamId) void {
        assert(conn.critical == null);
        const own_uni: u62 = if (conn.role == .server) 3 else 2;
        for ([_]StreamId{ control, encoder, decoder }) |id| assert(id % 4 == own_uni);
        conn.critical = .{ .{ .id = control }, .{ .id = decoder }, .{ .id = encoder } };
        const streams = &conn.critical.?;

        var head: [segment_head_max]u8 = undefined;
        var entry: [2 * frame.varint_len_max]u8 = undefined;
        var entry_len = frame.encodeVarint(@backingInt(frame.Setting.max_field_section_size), &entry);
        entry_len += frame.encodeVarint(conn.options.section_bytes_max, entry[entry_len..]);
        var len = frame.encodeVarint(@backingInt(frame.StreamType.control), &head);
        len += frame.encodeFrameHeader(.{ .type = .settings, .len = @intCast(entry_len) }, head[len..]);
        @memcpy(head[len..][0..entry_len], entry[0..entry_len]);
        streams[0].out.push(head[0 .. len + entry_len], &.{}, null) catch unreachable;
        streams[1].out.push(&.{@backingInt(frame.StreamType.qpack_decoder)}, &.{}, null) catch unreachable;
        streams[2].out.push(&.{@backingInt(frame.StreamType.qpack_encoder)}, &.{}, null) catch unreachable;
    }

    // Receiving.

    /// Starts to process stream octets that arrived in order. Every octet that
    /// `Incoming` consumes is final; call `next` until it returns null before
    /// passing more input.
    pub fn receive(conn: *Connection, now_ns: u64, stream: StreamId, in: []const u8, fin: bool) Incoming {
        conn.refillIdleTokens(now_ns);
        return .{ .conn = conn, .stream = stream, .in = in, .fin = fin };
    }

    /// The peer reset its sending side. Returns whether that cut a message that
    /// was still arriving.
    pub fn peerReset(conn: *Connection, stream: StreamId) ConnectionError!bool {
        if (conn.isCritical(stream)) return conn.fail(.closed_critical_stream);
        const request = conn.findRequest(stream) orelse return false;
        if (request.read == .ended or request.read == .discard) return false;
        request.read = .discard;
        return true;
    }

    /// The transport has forgotten the stream, so its buffers are released.
    pub fn streamClosed(conn: *Connection, stream: StreamId) ConnectionError!void {
        if (conn.isCritical(stream)) return conn.fail(.closed_critical_stream);
        if (conn.findRequest(stream)) |request| {
            request.out.release(conn.gpa);
            request.* = .{ .carry = request.carry };
        }
        if (conn.findPeerUni(stream)) |uni| uni.* = .{};
    }

    /// Whether closing the stream breaks the connection (RFC 9114 Section 6.2.1
    /// and RFC 9204 Section 4.2).
    fn isCritical(conn: *Connection, stream: StreamId) bool {
        if (conn.critical) |streams| for (streams) |own| if (own.id == stream) return true;
        const uni = conn.findPeerUni(stream) orelse return false;
        return uni.kind != .unidentified and uni.kind != .ignored;
    }

    fn fail(conn: *Connection, code: ErrorCode) ConnectionError {
        if (conn.failure == null) conn.failure = code;
        return error.ConnectionError;
    }

    fn findRequest(conn: *Connection, stream: StreamId) ?*Request {
        for (conn.requests) |*request| if (request.id == stream) return request;
        return null;
    }

    fn findPeerUni(conn: *Connection, stream: StreamId) ?*PeerUni {
        for (conn.peer_uni) |*uni| if (uni.id == stream) return uni;
        return null;
    }

    fn refillIdleTokens(conn: *Connection, now_ns: u64) void {
        const limit = conn.options.idle_input;
        if (limit.per_second == 0) return;
        const interval = std.time.ns_per_s / limit.per_second;
        const gained = (now_ns -| conn.idle_refilled_ns) / interval;
        conn.idle_tokens = @intCast(@min(limit.burst, conn.idle_tokens +| gained));
        // A full bucket saves nothing up.
        conn.idle_refilled_ns = if (conn.idle_tokens == limit.burst)
            @max(now_ns, conn.idle_refilled_ns)
        else
            conn.idle_refilled_ns + gained * interval;
    }

    fn chargeIdle(conn: *Connection, count: usize) ConnectionError!void {
        if (count > conn.idle_tokens) return conn.fail(.excessive_load);
        conn.idle_tokens -= @intCast(count);
    }

    /// Accounts for payload that is thrown away, however it is cut up.
    fn discardOctets(conn: *Connection, count: usize) ConnectionError!void {
        conn.idle_octets += count;
        try conn.chargeIdle(conn.idle_octets / idle_octets_per_charge);
        conn.idle_octets %= idle_octets_per_charge;
    }

    // Sending.

    /// Opens a request on a new client-initiated bidirectional stream. With
    /// `end` the request has no body.
    pub fn sendRequest(conn: *Connection, stream: StreamId, fields: []const Field, end: bool) OpenError!void {
        assert(conn.role == .client and stream % 4 == 0);
        assert(conn.findRequest(stream) == null);
        if (conn.failure != null) return error.StreamClosed;
        if (conn.peer_goaway != null) return error.ConnectionClosing;
        const request = for (conn.requests) |*request| {
            if (request.id == null) break request;
        } else return error.TooManyStreams;
        const method = for (fields) |field| {
            if (std.mem.eql(u8, field.name, ":method")) break field_rules.Message.methodOf(field.value);
        } else .other;
        request.* = .{ .carry = request.carry, .id = stream, .message = .init(.{ .response = method }) };
        errdefer request.* = .{ .carry = request.carry };
        try conn.pushSection(&request.out, fields);
        request.out.ended = end;
        conn.next_request = @max(conn.next_request, stream +| 4);
    }

    /// Sends a response head or a 1xx head. With `end` the response has no body.
    pub fn sendResponse(conn: *Connection, stream: StreamId, fields: []const Field, end: bool) SendError!void {
        assert(conn.role == .server);
        const out = try conn.writable(stream);
        try conn.pushSection(out, fields);
        out.ended = end;
    }

    /// Queues a DATA frame. `bytes` is borrowed until it is acknowledged or the
    /// stream closes. Empty input only applies `end`.
    pub fn sendBody(conn: *Connection, stream: StreamId, bytes: []const u8, end: bool) SendError!void {
        const out = try conn.writable(stream);
        if (bytes.len > 0) {
            var head: [segment_head_max]u8 = undefined;
            const len = frame.encodeFrameHeader(.{ .type = .data, .len = @intCast(bytes.len) }, &head);
            try out.push(head[0..len], bytes, null);
        }
        out.ended = end;
    }

    /// Sends trailers, which end the message.
    pub fn sendTrailers(conn: *Connection, stream: StreamId, fields: []const Field) SendError!void {
        const out = try conn.writable(stream);
        for (fields) |field| if (field.name.len > 0 and field.name[0] == ':') return error.InvalidField;
        try conn.pushSection(out, fields);
        out.ended = true;
    }

    /// Announces that requests from `first_refused` on will not be processed. A
    /// client passes a push ID. The value may only fall. Use `next_request` to
    /// let every request seen so far finish.
    pub fn sendGoaway(conn: *Connection, first_refused: u62) error{WouldBlock}!void {
        assert(conn.role == .client or first_refused % 4 == 0);
        if (conn.own_goaway) |previous| assert(first_refused <= previous);
        const control = &(conn.critical orelse return error.WouldBlock)[0].out;
        var head: [segment_head_max]u8 = undefined;
        const id_len: u62 = @intCast(frame.varintLen(first_refused));
        var len = frame.encodeFrameHeader(.{ .type = .goaway, .len = id_len }, &head);
        len += frame.encodeVarint(first_refused, head[len..]);
        try control.push(head[0..len], &.{}, null);
        conn.own_goaway = first_refused;
    }

    /// Whether a GOAWAY went out and no request is left.
    pub fn drained(conn: *const Connection) bool {
        if (conn.own_goaway == null or conn.critical.?[0].out.pending()) return false;
        for (conn.requests) |request| if (request.id != null) return false;
        return true;
    }

    fn writable(conn: *Connection, stream: StreamId) error{StreamClosed}!*Outgoing {
        if (conn.failure != null) return error.StreamClosed;
        const request = conn.findRequest(stream) orelse return error.StreamClosed;
        if (request.out.ended or request.out.shut) return error.StreamClosed;
        return &request.out;
    }

    fn pushSection(conn: *Connection, out: *Outgoing, fields: []const Field) SendError!void {
        var len_max: usize = qpack.section_prefix.len;
        var size: usize = 0;
        for (fields) |field| {
            const is_pseudo = field_rules.Pseudo.parse(field.name) != null;
            if (!field_rules.isFieldValue(field.value)) return error.InvalidField;
            if (!is_pseudo and (!field_rules.isFieldName(field.name) or field_rules.isConnectionSpecific(field.name)))
                return error.InvalidField;
            len_max += qpack.encodedLenMax(field);
            size += field.size();
        }
        if (conn.peer_settings.max_field_section_size) |limit| if (size > limit) return error.FieldSectionTooLarge;
        if (out.count == segments_max) return error.WouldBlock;

        const buffer = try conn.gpa.alloc(u8, len_max);
        buffer[0..qpack.section_prefix.len].* = qpack.section_prefix;
        var len: usize = qpack.section_prefix.len;
        for (fields) |field| len += qpack.encodeField(field, buffer[len..]);
        var head: [segment_head_max]u8 = undefined;
        const head_len = frame.encodeFrameHeader(.{ .type = .headers, .len = @intCast(len) }, &head);
        out.push(head[0..head_len], buffer[0..len], buffer) catch unreachable;
    }

    /// Fills `vectors` with the next octets to send, or returns null. Our own
    /// critical streams go first and requests take turns. The transport may
    /// take any part and must then call `wrote`.
    pub fn nextWrite(conn: *Connection, vectors: [][]const u8) ?Write {
        assert(vectors.len > 0);
        if (conn.failure != null) return null;
        const critical = &(conn.critical orelse return null);
        for (critical) |*own| if (own.out.pending()) return own.out.fill(own.id, vectors);
        for (0..conn.requests.len) |offset| {
            const index = (conn.write_cursor + offset) % conn.requests.len;
            const request = &conn.requests[index];
            const id = request.id orelse continue;
            if (!request.out.pending()) continue;
            conn.write_cursor = index + 1;
            return request.out.fill(id, vectors);
        }
        return null;
    }

    fn findOutgoing(conn: *Connection, stream: StreamId) ?*Outgoing {
        if (conn.critical) |*streams| for (streams) |*own| if (own.id == stream) return &own.out;
        return if (conn.findRequest(stream)) |request| &request.out else null;
    }

    /// The transport took `count` octets of the last `nextWrite` for this
    /// stream, together with its FIN if they were all that was left.
    pub fn wrote(conn: *Connection, stream: StreamId, count: usize) void {
        const out = conn.findOutgoing(stream) orelse return;
        assert(count <= out.queued - out.sent);
        out.sent += count;
        if (out.fin_offered and out.sent == out.queued) out.fin_sent = true;
    }

    /// The peer has `count` more octets of the stream. Returns how many octets
    /// of borrowed bodies the caller may now release, oldest first.
    pub fn acknowledged(conn: *Connection, stream: StreamId, count: u64) usize {
        const out = conn.findOutgoing(stream) orelse return 0;
        return out.acknowledge(conn.gpa, count);
    }

    /// Flow control does not let the stream send, until `unblocked`.
    pub fn blocked(conn: *Connection, stream: StreamId) void {
        if (conn.findOutgoing(stream)) |out| out.blocked = true;
    }

    pub fn unblocked(conn: *Connection, stream: StreamId) void {
        if (conn.findOutgoing(stream)) |out| out.blocked = false;
    }

    /// The stream can no longer be written. Its buffers stay until it closes.
    pub fn writeShut(conn: *Connection, stream: StreamId) ConnectionError!void {
        if (conn.isCritical(stream)) return conn.fail(.closed_critical_stream);
        if (conn.findOutgoing(stream)) |out| out.shut = true;
    }
};

/// Input of one stream on its way through the connection.
pub const Incoming = struct {
    conn: *Connection,
    stream: StreamId,
    in: []const u8,
    fin: bool,
    done: bool = false,
    /// Body octets returned as events so far. The transport owes the peer flow
    /// control credit for everything but these.
    data_octets: usize = 0,

    /// Returns the next event, or null once all the input is consumed.
    pub fn next(incoming: *Incoming) ConnectionError!?Event {
        if (incoming.conn.failure != null) return error.ConnectionError;
        if (incoming.done) return null;
        const event = switch (@as(u2, @truncate(incoming.stream))) {
            0 => try incoming.nextRequest(),
            // Server-initiated bidirectional streams have no use in HTTP/3.
            1 => return incoming.conn.fail(.stream_creation_error),
            2 => if (incoming.conn.role == .server) try incoming.nextUni() else return incoming.conn.fail(.stream_creation_error),
            3 => if (incoming.conn.role == .client) try incoming.nextUni() else return incoming.conn.fail(.stream_creation_error),
        };
        if (event == null) incoming.done = true;
        return event;
    }

    /// Drops what is left of the input and returns the last event for it.
    fn finishWith(incoming: *Incoming, event: Event) Event {
        incoming.in = "";
        incoming.done = true;
        return event;
    }

    // Unidirectional streams.

    fn nextUni(incoming: *Incoming) ConnectionError!?Event {
        const conn = incoming.conn;
        const uni = conn.findPeerUni(incoming.stream) orelse uni: {
            if (incoming.in.len == 0) {
                // A stream may end before its type arrives.
                if (incoming.fin) try conn.chargeIdle(1);
                return null;
            }
            const free = for (conn.peer_uni) |*uni| {
                if (uni.id == null) break uni;
            } else return conn.fail(.excessive_load);
            free.id = incoming.stream;
            break :uni free;
        };
        if (uni.kind == .unidentified) {
            const type_value = uni.type_reader.feed(&incoming.in) orelse {
                if (incoming.fin) {
                    uni.* = .{};
                    try conn.chargeIdle(1);
                }
                return null;
            };
            uni.kind = switch (@as(frame.StreamType, @fromBackingInt(type_value))) {
                .control => .control,
                .qpack_encoder => .encoder,
                .qpack_decoder => .decoder,
                // We never allow a push ID, and only servers push.
                .push => return conn.fail(if (conn.role == .client) .id_error else .stream_creation_error),
                _ => .ignored,
            };
            if (uni.kind == .ignored) {
                try conn.chargeIdle(1);
                if (!incoming.fin) return .{ .stop_sending = .{ .stream = incoming.stream, .code = .stream_creation_error } };
            } else {
                if (conn.peer_critical.contains(uni.kind)) return conn.fail(.stream_creation_error);
                conn.peer_critical.insert(uni.kind);
            }
        }
        switch (uni.kind) {
            .unidentified => unreachable,
            .control => while (incoming.in.len > 0) {
                if (try conn.control.next(conn, &incoming.in)) |event| return event;
            },
            .encoder => {
                const count = conn.encoder_stream.check(incoming.in) catch return conn.fail(.qpack_encoder_stream_error);
                try conn.chargeIdle(count);
            },
            .decoder => {
                const count = conn.decoder_stream.check(incoming.in) catch return conn.fail(.qpack_decoder_stream_error);
                try conn.chargeIdle(count);
            },
            .ignored => {
                try conn.discardOctets(incoming.in.len);
                if (incoming.fin) uni.* = .{};
                return null;
            },
        }
        if (incoming.fin) return conn.fail(.closed_critical_stream);
        return null;
    }

    // Request streams.

    fn nextRequest(incoming: *Incoming) ConnectionError!?Event {
        const conn = incoming.conn;
        const request = conn.findRequest(incoming.stream) orelse request: {
            // A client hears only from streams that it opened. This one is gone.
            if (conn.role == .client) return null;
            const slot = for (conn.requests) |*request| {
                if (request.id == null) break request;
            } else null;
            const refused = if (conn.own_goaway) |limit| incoming.stream >= limit else false;
            if (refused or slot == null) return incoming.finishWith(.{
                .stream_error = .{ .stream = incoming.stream, .code = .request_rejected },
            });
            slot.?.* = .{ .carry = slot.?.carry, .id = incoming.stream, .message = .init(.{ .request = .{} }) };
            conn.next_request = @max(conn.next_request, incoming.stream +| 4);
            break :request slot.?;
        };
        while (true) switch (request.read) {
            .discard, .ended => return null,
            .header => {
                if (incoming.in.len == 0) {
                    if (!incoming.fin) return null;
                    if (!request.header_reader.idle()) return conn.fail(.frame_error);
                    return incoming.endMessage(request);
                }
                const header = request.header_reader.feed(&incoming.in) orelse continue;
                if (try incoming.beginFrame(request, header)) |event| return event;
            },
            .data => |left| {
                const bytes = try incoming.takePayload(left) orelse return null;
                request.read = if (bytes.len == left) .header else .{ .data = left - @as(u62, @intCast(bytes.len)) };
                request.message.data(bytes.len) catch return incoming.failStream(request, .message_error);
                incoming.data_octets += bytes.len;
                return .{ .data = .{ .stream = incoming.stream, .bytes = bytes } };
            },
            .skip => |left| {
                const bytes = try incoming.takePayload(left) orelse return null;
                request.read = if (bytes.len == left) .header else .{ .skip = left - @as(u62, @intCast(bytes.len)) };
                try conn.discardOctets(bytes.len);
            },
            .section => |*section| {
                if (section.left == 0 and request.carry_len == 0) return try incoming.endSection(request);
                if (try incoming.nextField(request, section)) |event| return event;
                if (incoming.in.len > 0 or request.read != .section or section.left == 0) continue;
                if (incoming.fin) return conn.fail(.frame_error);
                return null;
            },
        };
    }

    /// Takes payload up to the end of the frame, or null when there is none. A
    /// stream must not end inside a frame (RFC 9114 Section 7.1).
    fn takePayload(incoming: *Incoming, left: u62) ConnectionError!?[]const u8 {
        assert(left > 0);
        if (incoming.in.len == 0) {
            if (incoming.fin) return incoming.conn.fail(.frame_error);
            return null;
        }
        const len: usize = @intCast(@min(left, incoming.in.len));
        const bytes = incoming.in[0..len];
        incoming.in = incoming.in[len..];
        return bytes;
    }

    fn failStream(incoming: *Incoming, request: *Request, code: ErrorCode) Event {
        request.read = .discard;
        request.out.shut = true;
        return incoming.finishWith(.{ .stream_error = .{ .stream = incoming.stream, .code = code } });
    }

    /// A server can still answer a request that it does not want to read.
    fn refuseSection(incoming: *Incoming, request: *Request) Event {
        if (incoming.conn.role == .client) return incoming.failStream(request, .excessive_load);
        request.read = .discard;
        return incoming.finishWith(.{ .section_too_large = .{ .stream = incoming.stream } });
    }

    fn beginFrame(incoming: *Incoming, request: *Request, header: frame.FrameHeader) ConnectionError!?Event {
        const conn = incoming.conn;
        switch (header.type) {
            .data => {
                if (request.progress != .body) return conn.fail(.frame_unexpected);
                if (header.len == 0) try conn.chargeIdle(1) else request.read = .{ .data = header.len };
            },
            .headers => {
                if (request.progress == .trailers or request.isTunnel()) return conn.fail(.frame_unexpected);
                if (header.len > conn.options.section_bytes_max) return incoming.refuseSection(request);
                // Even an empty section has a prefix.
                if (header.len == 0) return conn.fail(.qpack_decompression_failed);
                if (request.progress == .body) {
                    request.message.beginTrailers() catch unreachable;
                    request.progress = .trailers;
                }
                request.read = .{ .section = .{ .left = @intCast(header.len) } };
            },
            // Any push ID is above the limit that we never set.
            .push_promise => return conn.fail(if (conn.role == .client) .id_error else .frame_unexpected),
            .cancel_push,
            .settings,
            .goaway,
            .max_push_id,
            .priority_update_request,
            .priority_update_push,
            .h2_priority,
            .h2_ping,
            .h2_window_update,
            .h2_continuation,
            => return conn.fail(.frame_unexpected),
            _ => {
                try conn.chargeIdle(1);
                if (header.len > 0) request.read = .{ .skip = header.len };
            },
        }
        return null;
    }

    /// Decodes at most one item of the field section. A line that the input
    /// cuts is completed in the carry buffer.
    fn nextField(incoming: *Incoming, request: *Request, section: *SectionReader) ConnectionError!?Event {
        const conn = incoming.conn;
        const available = incoming.in[0..@min(incoming.in.len, section.left)];
        const carried = request.carry_len;
        const line = if (carried == 0) available else line: {
            const len = @min(available.len, request.carry.len - carried);
            @memcpy(request.carry[carried..][0..len], available[0..len]);
            break :line request.carry[0 .. carried + len];
        };
        const added = line.len - carried;

        var field: ?Field = null;
        const line_len = decoded: {
            if (section.has_prefix) {
                if (qpack.decodeField(line, conn.scratch, conn.options.name_bytes_max)) |decoded| {
                    field = decoded.field;
                    break :decoded decoded.len;
                } else |err| break :decoded err;
            }
            break :decoded qpack.decodeSectionPrefix(line);
        } catch |err| switch (err) {
            error.Truncated => {
                if (added == section.left) return conn.fail(.qpack_decompression_failed);
                // `lineLenMax` covers every line that is within the limits.
                if (line.len >= request.carry.len) return incoming.refuseSection(request);
                if (carried == 0) @memcpy(request.carry[0..line.len], line);
                request.carry_len = line.len;
                section.left -= @intCast(added);
                incoming.in = incoming.in[added..];
                return null;
            },
            error.FieldTooLarge => return incoming.refuseSection(request),
            error.DynamicReference,
            error.InvalidIndex,
            error.InvalidInteger,
            error.InvalidHuffman,
            => return conn.fail(.qpack_decompression_failed),
        };
        const consumed = line_len - carried;
        request.carry_len = 0;
        section.left -= @intCast(consumed);
        incoming.in = incoming.in[consumed..];
        section.has_prefix = true;

        const received = field orelse return null;
        section.fields += 1;
        section.size += received.size();
        if (section.fields > conn.options.fields_max or section.size > conn.options.section_bytes_max)
            return incoming.refuseSection(request);
        const action = request.message.field(received.name, received.value) catch
            return incoming.failStream(request, .message_error);
        if (action == .drop) return null;
        return .{ .field = .{
            .stream = incoming.stream,
            .section = if (request.progress == .trailers) .trailers else .head,
            .name = received.name,
            .value = received.value,
        } };
    }

    fn endSection(incoming: *Incoming, request: *Request) ConnectionError!Event {
        request.read = .header;
        var informational = false;
        const section: Section = if (request.progress == .trailers) .trailers else section: {
            const head = request.message.finishHead() catch return incoming.failStream(request, .message_error);
            informational = head == .informational;
            if (informational) try incoming.conn.chargeIdle(1) else request.progress = .body;
            break :section .head;
        };
        return .{ .section_end = .{ .stream = incoming.stream, .section = section, .informational = informational } };
    }

    fn endMessage(incoming: *Incoming, request: *Request) Event {
        if (request.progress == .head) {
            return incoming.failStream(request, if (incoming.conn.role == .server) .request_incomplete else .message_error);
        }
        request.message.finish() catch return incoming.failStream(request, .message_error);
        request.read = .ended;
        return incoming.finishWith(.{ .end = .{ .stream = incoming.stream } });
    }
};

const SectionReader = struct {
    /// Payload octets still to come.
    left: u32,
    has_prefix: bool = false,
    fields: u32 = 0,
    size: usize = 0,
};

const Request = struct {
    /// Null while the slot is free.
    id: ?StreamId = null,
    message: field_rules.Message = .init(.{ .request = .{} }),
    /// The part of the message that is complete or, for trailers, has begun.
    progress: enum { head, body, trailers } = .head,
    header_reader: frame.FrameHeaderReader = .{},
    read: union(enum) {
        header,
        section: SectionReader,
        data: u62,
        skip: u62,
        /// The stream failed or was refused.
        discard,
        ended,
    } = .header,
    /// Start of a field line that the input cut.
    carry: []u8,
    carry_len: usize = 0,
    out: Outgoing = .{},

    /// After a successful CONNECT only DATA frames may follow (RFC 9114
    /// Section 4.4).
    fn isTunnel(request: *const Request) bool {
        if (request.progress != .body) return false;
        return switch (request.message.kind) {
            .request => request.message.method == .connect,
            .response => |method| method == .connect and request.message.status < 300,
        };
    }
};

const UniKind = enum { unidentified, control, encoder, decoder, ignored };

const PeerUni = struct {
    /// Null while the slot is free.
    id: ?StreamId = null,
    kind: UniKind = .unidentified,
    type_reader: frame.VarintReader = .{},
};

const Critical = struct { id: StreamId, out: Outgoing = .{} };

/// Settings in one SETTINGS frame, known or not. Peers send about ten.
pub const settings_max = 64;

const ControlReader = struct {
    header_reader: frame.FrameHeaderReader = .{},
    varint: frame.VarintReader = .{},
    settings_received: bool = false,
    /// Identifiers received, since none may repeat (RFC 9114 Section 7.2.4).
    seen: [settings_max]u62 = undefined,
    seen_count: u8 = 0,
    /// Setting whose value comes next.
    setting: ?frame.Setting = null,
    left: u62 = 0,
    state: enum { header, settings, goaway, max_push_id, cancel_push, priority_update, skip } = .header,

    /// Takes part of `in`, which is not empty.
    fn next(control: *ControlReader, conn: *Connection, in: *[]const u8) ConnectionError!?Event {
        switch (control.state) {
            .header => {
                const header = control.header_reader.feed(in) orelse return null;
                return control.beginFrame(conn, header);
            },
            .skip => {
                const len: usize = @intCast(@min(control.left, in.len));
                in.* = in.*[len..];
                control.left -= @intCast(len);
                if (control.left == 0) control.state = .header;
                try conn.discardOctets(len);
                return null;
            },
            .settings => {
                const value = try control.payloadVarint(conn, in) orelse return null;
                const setting = control.setting orelse {
                    if (control.left == 0) return conn.fail(.frame_error);
                    if (std.mem.findScalar(u62, control.seen[0..control.seen_count], value) != null) return conn.fail(.settings_error);
                    if (control.seen_count == settings_max) return conn.fail(.excessive_load);
                    control.seen[control.seen_count] = value;
                    control.seen_count += 1;
                    control.setting = @fromBackingInt(value);
                    return null;
                };
                control.setting = null;
                try applySetting(conn, setting, value);
                if (control.left > 0) return null;
                control.state = .header;
                return .settings;
            },
            .priority_update => {
                const id = try control.payloadVarint(conn, in) orelse return null;
                // Only requests have priorities (RFC 9218 Section 7.2).
                if (id % 4 != 0) return conn.fail(.id_error);
                control.state = if (control.left > 0) .skip else .header;
                return null;
            },
            .goaway, .max_push_id, .cancel_push => |state| {
                const id = try control.payloadVarint(conn, in) orelse return null;
                if (control.left != 0) return conn.fail(.frame_error);
                control.state = .header;
                switch (state) {
                    .goaway => {
                        if (conn.role == .client and id % 4 != 0) return conn.fail(.id_error);
                        if (conn.peer_goaway) |previous| {
                            if (id > previous) return conn.fail(.id_error);
                            try conn.chargeIdle(1);
                        }
                        conn.peer_goaway = id;
                        return .{ .goaway = .{ .id = id } };
                    },
                    .max_push_id => {
                        if (conn.peer_max_push_id) |previous| {
                            if (id < previous) return conn.fail(.id_error);
                            try conn.chargeIdle(1);
                        }
                        conn.peer_max_push_id = id;
                        return null;
                    },
                    // No push was ever promised or allowed.
                    .cancel_push => return conn.fail(.id_error),
                    else => unreachable,
                }
            },
        }
    }

    /// Reads an integer that must end within the frame.
    fn payloadVarint(control: *ControlReader, conn: *Connection, in: *[]const u8) ConnectionError!?u62 {
        var payload = in.*[0..@intCast(@min(control.left, in.len))];
        const before = payload.len;
        const value = control.varint.feed(&payload);
        const used = before - payload.len;
        in.* = in.*[used..];
        control.left -= @intCast(used);
        if (value == null and control.left == 0) return conn.fail(.frame_error);
        return value;
    }

    fn beginFrame(control: *ControlReader, conn: *Connection, header: frame.FrameHeader) ConnectionError!?Event {
        if (!control.settings_received and header.type != .settings) return conn.fail(.missing_settings);
        control.left = header.len;
        switch (header.type) {
            .settings, .goaway, .max_push_id, .cancel_push => {
                if (header.len > conn.options.control_frame_bytes_max) return conn.fail(.excessive_load);
            },
            else => {},
        }
        switch (header.type) {
            .settings => {
                if (control.settings_received) return conn.fail(.frame_unexpected);
                control.settings_received = true;
                if (header.len == 0) return .settings;
                control.state = .settings;
            },
            .goaway, .max_push_id, .cancel_push => {
                if (header.type == .max_push_id and conn.role == .client) return conn.fail(.frame_unexpected);
                if (header.len == 0 or header.len > frame.varint_len_max) return conn.fail(.frame_error);
                control.state = switch (header.type) {
                    .goaway => .goaway,
                    .max_push_id => .max_push_id,
                    else => .cancel_push,
                };
            },
            .data, .headers, .push_promise, .h2_priority, .h2_ping, .h2_window_update, .h2_continuation => {
                return conn.fail(.frame_unexpected);
            },
            // Only clients send priorities, and never for a push that we did
            // not make. We have nothing to reorder.
            .priority_update_push => return conn.fail(if (conn.role == .server) .id_error else .frame_unexpected),
            .priority_update_request => {
                if (conn.role == .client) return conn.fail(.frame_unexpected);
                if (header.len == 0) return conn.fail(.frame_error);
                try conn.chargeIdle(1);
                control.state = .priority_update;
            },
            _ => {
                try conn.chargeIdle(1);
                if (header.len > 0) control.state = .skip;
            },
        }
        return null;
    }

    fn applySetting(conn: *Connection, setting: frame.Setting, value: u62) ConnectionError!void {
        if (setting.isForbidden()) return conn.fail(.settings_error);
        const settings = &conn.peer_settings;
        const slot = switch (setting) {
            .max_field_section_size => &settings.max_field_section_size,
            .qpack_max_table_capacity => &settings.qpack_max_table_capacity,
            .qpack_blocked_streams => &settings.qpack_blocked_streams,
            .enable_connect_protocol => &settings.enable_connect_protocol,
            .h3_datagram => &settings.h3_datagram,
            _ => return,
        };
        switch (setting) {
            .enable_connect_protocol, .h3_datagram => if (value > 1) return conn.fail(.settings_error),
            else => {},
        }
        slot.* = value;
    }
};

/// Pieces of one stream that can be unacknowledged at once.
const segments_max = 8;
/// A stream type and a frame with a short payload, or a frame header.
const segment_head_max = 24;

const Segment = struct {
    head: [segment_head_max]u8,
    head_len: u8,
    body: []const u8,
    /// Allocation that holds `body`, or null when it is borrowed.
    owned: ?[]u8,

    fn len(segment: *const Segment) usize {
        return segment.head_len + segment.body.len;
    }
};

/// The sending side of one stream. Segments stay in place until acknowledged.
const Outgoing = struct {
    ring: [segments_max]Segment = undefined,
    first: u8 = 0,
    count: u8 = 0,
    /// Stream offsets: start of the first segment, end of the last one, and how
    /// far the transport and the peer have got.
    base: u64 = 0,
    queued: u64 = 0,
    sent: u64 = 0,
    acked: u64 = 0,
    /// Nothing follows the queued segments.
    ended: bool = false,
    fin_offered: bool = false,
    fin_sent: bool = false,
    blocked: bool = false,
    shut: bool = false,

    fn pending(out: *const Outgoing) bool {
        return !out.blocked and !out.shut and (out.sent < out.queued or (out.ended and !out.fin_sent));
    }

    fn at(out: *Outgoing, index: usize) *Segment {
        return &out.ring[(out.first + index) % segments_max];
    }

    fn push(out: *Outgoing, head: []const u8, body: []const u8, owned: ?[]u8) error{WouldBlock}!void {
        assert(head.len > 0);
        if (out.count == segments_max) return error.WouldBlock;
        const segment = out.at(out.count);
        segment.* = .{ .head = undefined, .head_len = @intCast(head.len), .body = body, .owned = owned };
        @memcpy(segment.head[0..head.len], head);
        out.count += 1;
        out.queued += segment.len();
    }

    fn fill(out: *Outgoing, stream: StreamId, vectors: [][]const u8) Write {
        var used: usize = 0;
        var skip: usize = @intCast(out.sent - out.base);
        const complete = filled: for (0..out.count) |index| {
            const segment = out.at(index);
            for ([_][]const u8{ segment.head[0..segment.head_len], segment.body }) |part| {
                if (skip >= part.len) {
                    skip -= part.len;
                    continue;
                }
                if (used == vectors.len) break :filled false;
                vectors[used] = part[skip..];
                used += 1;
                skip = 0;
            }
        } else true;
        out.fin_offered = out.ended and complete;
        return .{ .stream = stream, .count = used, .fin = out.fin_offered };
    }

    fn acknowledge(out: *Outgoing, gpa: std.mem.Allocator, count: u64) usize {
        assert(count <= out.sent - out.acked);
        out.acked += count;
        var borrowed: usize = 0;
        while (out.count > 0) {
            const segment = out.at(0);
            if (out.base + segment.len() > out.acked) break;
            if (segment.owned) |allocation| gpa.free(allocation) else borrowed += segment.body.len;
            out.base += segment.len();
            out.first = (out.first + 1) % segments_max;
            out.count -= 1;
        }
        return borrowed;
    }

    fn release(out: *Outgoing, gpa: std.mem.Allocator) void {
        for (0..out.count) |index| if (out.at(index).owned) |allocation| gpa.free(allocation);
        out.* = .{};
    }
};

test {
    _ = @import("h3_session_test.zig");
}
