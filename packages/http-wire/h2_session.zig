//! h2_session: one HTTP/2 connection (RFC 9113) for a server or a client,
//! without I/O.
//!
//! Received octets go in through `receive`, which returns one `Event` at a time.
//! Octets to send come out of `output`, and `sent` reports how many the
//! transport took. Nothing calls back into the application except the body
//! source passed to `output`, so events may be handled by closing streams. Whoever
//! might release the session meanwhile, such as a body source, does not free it
//! while the caller of `receive` or `output` holds a reference.
//!
//! Memory is allocated once in `create`, apart from the queue of control frames
//! and header blocks, which grows on demand up to `Options.output_bytes_max`.
//! Bodies are never queued: they are read from the source only when both flow
//! control windows have room.
//!
//! A peer that breaks the protocol costs either its stream (RST_STREAM) or the
//! connection (GOAWAY, after which all input is ignored). `Options` names every
//! limit against abuse.

const std = @import("std");
const hpack = @import("hpack.zig");
const frame = @import("h2_frame.zig");
const field_rules = @import("field_rules.zig");
const assert = std.debug.assert;

pub const Field = hpack.Field;
pub const ErrorCode = frame.ErrorCode;
pub const StreamId = u31;

pub const Role = enum { server, client };

/// Allows `burst` events at once and `per_second` in the long run.
pub const RateLimit = struct { burst: u32, per_second: u32 };

pub const Options = struct {
    /// Sent in this order. The values take effect when the peer acknowledges
    /// them (RFC 9113 Section 6.5.3). A client must disable push.
    settings: []const frame.SettingValue = &.{},
    /// Streams open at once. A server refuses more; it should also announce
    /// this number as SETTINGS_MAX_CONCURRENT_STREAMS.
    streams_max: u32 = 100,
    /// Return flow control credit as data arrives. Otherwise the application
    /// returns it with `consume`, `consumeStream` and `consumeConnection`.
    auto_credit: bool = true,
    /// Name and value octets kept of one received field. Longer fields arrive
    /// with `Event.Field.truncated` set and make their list too large.
    field_bytes_max: u32 = 16 * 1024 + 256,
    /// Received field list, as SETTINGS_MAX_HEADER_LIST_SIZE counts it. Fields
    /// beyond this or `fields_max` are decoded but not reported.
    header_list_max: u32 = 64 * 1024,
    fields_max: u32 = 256,
    /// Drop regular response fields with an invalid name or value, as
    /// `field_rules.Message.drop_invalid` describes, instead of resetting the
    /// stream. Only for clients.
    drop_invalid_fields: bool = false,
    /// Encoded size of one received field section, over all its frames.
    header_block_max: u32 = 9 * 16 * 1024,
    /// CONTINUATION frames in one field section (CVE-2024-27316).
    continuations_max: u32 = 8,
    /// RST_STREAM frames from clients (Rapid Reset, CVE-2023-44487).
    peer_resets: RateLimit = .{ .burst = 50, .per_second = 10 },
    /// Streams that we reset because the client broke a rule (MadeYouReset,
    /// CVE-2025-8671).
    provoked_resets: RateLimit = .{ .burst = 50, .per_second = 10 },
    /// Frames that cost work but make no progress: PING, SETTINGS, PRIORITY,
    /// WINDOW_UPDATE, unknown and empty frames, 1xx heads, refused or ignored
    /// requests.
    /// Every `idle_frame_refund_bytes` of body sent earns one back, so window
    /// updates that a download needs are free.
    idle_frames: RateLimit = .{ .burst = 10_000, .per_second = 330 },
    /// Entries in one SETTINGS frame.
    settings_entries_max: u32 = 32,
    /// Control frames queued since the queue was last empty. A peer that sends
    /// without reading our replies reaches this.
    control_frames_max: u32 = 1000,
    /// Control frames and field sections queued but not taken by the transport.
    output_bytes_max: u32 = 1024 * 1024,
};

pub const idle_frame_refund_bytes = 1024;

pub const HeadKind = enum {
    request,
    response,
    /// A 1xx response; the final one follows.
    interim,
    trailers,
};

pub const Event = union(enum) {
    /// A field section starts. A server sees each new stream here first.
    head: struct { stream: StreamId, kind: HeadKind },
    field: struct {
        stream: StreamId,
        /// Valid until the next call to `receive`.
        name: []const u8,
        value: []const u8,
        truncated: bool,
    },
    /// The section is complete and well-formed.
    head_end: struct {
        stream: StreamId,
        kind: HeadKind,
        end_stream: bool,
        /// The list exceeded a limit, so some of it was neither checked nor
        /// reported. The request can only be refused. Other sections over a
        /// limit reset their stream.
        too_large: bool,
    },
    /// Body octets, valid until the next call to `receive`.
    data: struct { stream: StreamId, bytes: []const u8 },
    /// The body ended with a DATA frame.
    data_end: struct { stream: StreamId },
    /// The peer reset the stream; `closed` follows.
    reset: struct { stream: StreamId, code: ErrorCode },
    /// The transport has taken our END_STREAM.
    end_sent: struct { stream: StreamId },
    /// The stream is gone. `code` is `no_error` after a normal end.
    closed: struct { stream: StreamId, code: ErrorCode, by_peer: bool },
    /// The peer applied our settings.
    settings_acknowledged,
    /// The peer accepts no new streams, and streams above `last_stream` were
    /// not processed. A `closed` with `refused_stream` follows for each.
    goaway: struct { last_stream: StreamId, code: ErrorCode },
};

/// What a body source did when asked for data.
pub const Read = union(enum) {
    data: struct {
        len: usize,
        end: enum {
            more,
            /// The stream ends here.
            stream,
            /// The body ends here. The source has called `sendTrailers`.
            body,
        },
    },
    /// Nothing to send until `resumeBody`.
    blocked,
    /// The body cannot be completed, so the stream is reset.
    failed,
};

/// Whether a head we send is followed by a body from the source.
pub const Body = enum { none, source };

pub const SendError = error{
    /// The stream is closed, or cannot send this now.
    InvalidStream,
    /// A name or value would be refused or misread by the peer.
    InvalidField,
    /// `Options.output_bytes_max` would be exceeded.
    OutputFull,
    OutOfMemory,
};

pub const RequestError = SendError || error{
    /// The peer or `Options.streams_max` allows no further stream for now.
    ConcurrencyLimit,
    /// The connection accepts no further request.
    ConnectionClosing,
};

/// The connection must be closed without further output.
pub const ReceiveError = error{ BadPreface, OutputFlood, OutOfMemory };

const Stream = struct {
    /// Zero when the entry is free.
    id: StreamId = 0,
    message: field_rules.Message = .init(.{ .request = .{} }),
    /// The peer sent END_STREAM or RST_STREAM.
    remote_closed: bool = false,
    /// Our END_STREAM is queued or sent.
    local_closed: bool = false,
    /// A final head was received (client) or sent (server).
    head_done: bool = false,
    /// We queued RST_STREAM, so nothing more of this stream is reported.
    resetting: bool = false,
    is_tunnel: bool = false,
    body: enum { none, ready, blocked } = .none,
    /// Value of `Session.queue_total` once our last frame is taken, if queued.
    end_offset: ?u64 = null,
    end_sent: bool = false,
    /// Set when the stream is over; the entry is freed by the `closed` event.
    close: ?struct { code: ErrorCode, by_peer: bool } = null,
    reset_code: ErrorCode = .no_error,
    /// Octets we may send; a settings change can make it negative.
    send_window: i64 = 0,
    receive: ReceiveWindow = .{},
    urgency: u3 = default_urgency,
    incremental: bool = false,
};

const default_urgency = 3;

/// Flow control for received data (RFC 9113 Section 5.2).
const ReceiveWindow = struct {
    size: i64 = frame.default_window,
    /// Received and not yet returned to the peer.
    used: i64 = 0,
    /// The part of `used` that the application has released.
    released: i64 = 0,

    /// Returns false when the peer exceeded the window.
    fn take(window: *ReceiveWindow, len: u32) bool {
        if (window.used + len > window.size) return false;
        window.used += len;
        return true;
    }

    /// Returns the increment to announce, once half of the window is released.
    fn release(window: *ReceiveWindow, len: usize) ?u31 {
        window.released = @min(window.used, window.released +| (std.math.cast(i64, len) orelse std.math.maxInt(i64)));
        if (window.released == 0 or window.released < @divTrunc(window.size, 2)) return null;
        const increment: u31 = @intCast(window.released);
        window.used -= window.released;
        window.released = 0;
        return increment;
    }
};

const TokenBucket = struct {
    limit: RateLimit,
    tokens: u32,
    refilled_ns: i64 = 0,

    fn init(limit: RateLimit) TokenBucket {
        return .{ .limit = limit, .tokens = limit.burst };
    }

    fn give(bucket: *TokenBucket, count: u64) void {
        bucket.tokens = @intCast(@min(bucket.limit.burst, bucket.tokens + @min(count, bucket.limit.burst)));
    }

    /// Returns false when the limit is exceeded.
    fn take(bucket: *TokenBucket, now_ns: i64) bool {
        const elapsed = now_ns -| bucket.refilled_ns;
        if (elapsed < 0) {
            bucket.refilled_ns = now_ns;
        } else if (bucket.limit.per_second > 0) {
            const interval = @max(1, std.time.ns_per_s / bucket.limit.per_second);
            const earned = @divTrunc(elapsed, interval);
            bucket.give(@intCast(earned));
            bucket.refilled_ns += earned * interval;
        }
        if (bucket.tokens == 0) return false;
        bucket.tokens -= 1;
        return true;
    }
};

pub const Session = struct {
    gpa: std.mem.Allocator,
    references: u32 = 1,
    role: Role,
    options: Options,
    /// Time for the rate limits, which the caller keeps current. Only
    /// differences matter.
    now_ns: i64 = 0,

    streams: []Stream,
    streams_open: u32 = 0,
    /// Streams with `end_offset` or `close` set.
    streams_ending: u32 = 0,
    /// Highest stream the peer (server role) or we (client role) opened.
    last_stream: StreamId = 0,
    /// Streams that the peer itself ended most recently. A frame that opens or
    /// continues a body on one of them cannot be a race with our reset.
    ended: [16]StreamId = @splat(0),
    ended_next: u8 = 0,

    // Receiving.
    step: Step = .preface,
    /// The octets of the current fixed-size part.
    fixed: [10]u8 = undefined,
    fixed_len: u8 = 0,
    header: frame.Header = undefined,
    /// Payload octets of the current frame that have not been read.
    payload_left: u32 = 0,
    padding_left: u8 = 0,
    data_stream: ?*Stream = null,
    settings_seen: bool = false,
    settings_entries: u32 = 0,
    settings_acked: bool = false,
    block: ?Block = null,
    decoder: hpack.Decoder,
    scratch: []u8,
    receive_window: ReceiveWindow = .{},
    /// SETTINGS_INITIAL_WINDOW_SIZE that the peer has acknowledged.
    local_window: u31 = frame.default_window,
    payload_max: u32 = frame.payload_len_min_limit,

    // Sending.
    encoder: hpack.Encoder,
    peer: struct {
        window: u31 = frame.default_window,
        payload_max: u32 = frame.payload_len_min_limit,
        streams_max: u32 = std.math.maxInt(u32),
        /// Largest field list it says it accepts.
        header_list_max: ?u32 = null,
    } = .{},
    send_window: i64 = frame.default_window,
    /// Control frames and field sections, in order.
    queue: []u8,
    queue_start: usize = 0,
    queue_end: usize = 0,
    /// Octets ever taken from `queue`.
    queue_total: u64 = 0,
    control_frames: u32 = 0,
    /// One DATA frame. Once started it goes out before `queue`.
    data: []u8,
    data_start: usize = 0,
    data_end: usize = 0,
    data_ends: ?StreamId = null,
    /// Last stream served among incremental ones, for round-robin.
    turn: StreamId = 0,
    refund_bytes: u32 = 0,
    in_source: bool = false,

    // Shutting down.
    /// Streams the peer opens above this are ignored.
    goaway_last: ?StreamId = null,
    peer_goaway: bool = false,
    failure: ?ErrorCode = null,
    /// A control frame was lost, so the connection cannot go on. `receive` and
    /// `output` report it even if the caller that lost it could not.
    control_error: ?ControlError = null,

    peer_resets: TokenBucket,
    provoked_resets: TokenBucket,
    idle_frames: TokenBucket,

    local_settings: LocalSettings = .{},

    const ControlError = error{ OutputFlood, OutOfMemory };

    const Step = enum { preface, header, prefix, control, settings, block, data, skip, end };

    /// A field section being received.
    const Block = struct {
        id: StreamId,
        /// Null when the section is only decoded to keep the tables in step.
        stream: ?*Stream,
        kind: HeadKind,
        end_stream: bool,
        reported: bool = false,
        too_large: bool = false,
        list_size: u64 = 0,
        fields: u32 = 0,
        encoded: u32 = 0,
        continuations: u32 = 0,
    };

    /// Allocates a session and queues the connection preface.
    pub fn create(gpa: std.mem.Allocator, role: Role, options: Options) error{OutOfMemory}!*Session {
        assert(options.streams_max > 0);
        assert(role == .client or !options.drop_invalid_fields);
        var table_max: u32 = hpack.default_table_capacity;
        var payload_max: u32 = frame.payload_len_min_limit;
        for (options.settings) |setting| {
            setting.check() catch unreachable;
            switch (setting.id) {
                .header_table_size => table_max = @max(table_max, setting.value),
                .max_frame_size => payload_max = setting.value,
                else => {},
            }
        }
        const session = try gpa.create(Session);
        errdefer gpa.destroy(session);
        const streams = try gpa.alloc(Stream, options.streams_max);
        errdefer gpa.free(streams);
        @memset(streams, .{});
        const scratch = try gpa.alloc(u8, @max(options.field_bytes_max, table_max));
        errdefer gpa.free(scratch);
        const decoder_storage = try createTable(gpa, table_max);
        errdefer destroyTable(gpa, decoder_storage.text, decoder_storage.entries);
        const encoder_storage = try createTable(gpa, hpack.default_table_capacity);
        errdefer destroyTable(gpa, encoder_storage.text, encoder_storage.entries);
        const queue = try gpa.alloc(u8, queue_bytes_min);
        errdefer gpa.free(queue);
        const data = try gpa.alloc(u8, frame.header_len + data_bytes_max);

        session.* = .{
            .gpa = gpa,
            .role = role,
            .options = options,
            .streams = streams,
            .step = if (role == .server) .preface else .header,
            .decoder = .init(decoder_storage),
            .scratch = scratch,
            .payload_max = payload_max,
            .encoder = .init(encoder_storage, hpack.default_table_capacity),
            .queue = queue,
            .data = data,
            .peer_resets = .init(options.peer_resets),
            .provoked_resets = .init(options.provoked_resets),
            .idle_frames = .init(options.idle_frames),
        };
        errdefer comptime unreachable;
        assert(options.settings.len <= settings_max);
        if (role == .client) session.append(frame.client_preface);
        var buffer: [frame.settingsLen(settings_max)]u8 = undefined;
        session.append(frame.writeSettings(options.settings, &buffer));
        // The caller's slice need not outlive this call.
        for (options.settings) |setting| session.local_settings.set(setting);
        session.options.settings = &.{};
        return session;
    }

    /// Our settings that change what we accept once they are acknowledged.
    const LocalSettings = struct {
        window: ?u31 = null,
        table_size: ?u32 = null,

        fn set(settings: *LocalSettings, setting: frame.SettingValue) void {
            switch (setting.id) {
                .initial_window_size => settings.window = @intCast(setting.value),
                .header_table_size => settings.table_size = setting.value,
                else => {},
            }
        }
    };

    pub const settings_max = 16;
    const queue_bytes_min = 8192;
    /// Larger DATA frames would only add latency for other streams.
    const data_bytes_max = 16 * 1024;

    fn createTable(gpa: std.mem.Allocator, capacity: u32) !hpack.TableStorage {
        const text = try gpa.alloc(u8, hpack.TableStorage.textLen(capacity));
        errdefer gpa.free(text);
        return .{ .text = text, .entries = try gpa.alloc(hpack.TableEntry, hpack.TableStorage.entryCount(capacity)) };
    }

    fn destroyTable(gpa: std.mem.Allocator, text: []u8, entries: []hpack.TableEntry) void {
        std.crypto.secureZero(u8, text);
        gpa.free(text);
        gpa.free(entries);
    }

    pub fn retain(session: *Session) void {
        session.references += 1;
    }

    /// Drops the reference from `create` or `retain`. The last one frees the
    /// session, after erasing field text and queued output.
    pub fn release(session: *Session) void {
        session.references -= 1;
        if (session.references > 0) return;
        const gpa = session.gpa;
        for ([_][]u8{ session.scratch, session.queue, session.data }) |buffer| {
            std.crypto.secureZero(u8, buffer);
            gpa.free(buffer);
        }
        destroyTable(gpa, session.decoder.table.text, session.decoder.table.entries);
        destroyTable(gpa, session.encoder.table.text, session.encoder.table.entries);
        gpa.free(session.streams);
        gpa.destroy(session);
    }

    // State.

    /// Whether the connection has nothing left to do and should be closed: it
    /// failed or was shut down, and all output has been taken.
    pub fn isFinished(session: *const Session) bool {
        if (session.hasQueued()) return false;
        if (session.failure != null) return true;
        // GOAWAY from a client is about pushed streams, so it may open more.
        const closing = session.goaway_last != null or (session.role == .client and session.peer_goaway);
        return closing and session.streams_open == 0;
    }

    /// Whether the peer broke the protocol. Streams can make no more progress.
    pub fn hasFailed(session: *const Session) bool {
        return session.failure != null;
    }

    /// Whether a client may still open streams on this connection.
    pub fn acceptsRequests(session: *const Session) bool {
        return session.failure == null and session.goaway_last == null and !session.peer_goaway and
            session.last_stream < std.math.maxInt(StreamId) - 1;
    }

    /// Whether `output` would return anything, unless the source is blocked.
    pub fn wantsWrite(session: *const Session) bool {
        return session.hasQueued() or session.nextToSend() != null;
    }

    /// Octets the peer still allows us to send on a stream.
    pub fn streamSendWindow(session: *const Session, id: StreamId) ?i64 {
        return if (session.find(id)) |stream| stream.send_window else null;
    }

    /// Octets the peer may still send on the connection.
    pub fn connectionReceiveWindow(session: *const Session) i64 {
        return session.receive_window.size - session.receive_window.used;
    }

    fn hasQueued(session: *const Session) bool {
        return session.data_start < session.data_end or session.queue_start < session.queue_end;
    }

    fn find(session: *const Session, id: StreamId) ?*Stream {
        if (id == 0) return null;
        for (session.streams) |*stream| if (stream.id == id) return stream;
        return null;
    }

    /// A stream that the application may still act on.
    fn findLive(session: *const Session, id: StreamId) ?*Stream {
        const stream = session.find(id) orelse return null;
        return if (stream.resetting or stream.close != null) null else stream;
    }

    fn open(session: *Session, id: StreamId, kind: field_rules.Message.Kind) ?*Stream {
        for (session.streams) |*stream| {
            if (stream.id != 0) continue;
            stream.* = .{
                .id = id,
                .message = .{ .kind = kind, .drop_invalid = session.options.drop_invalid_fields },
                .send_window = session.peer.window,
                .receive = .{ .size = session.local_window },
            };
            session.streams_open += 1;
            return stream;
        }
        return null;
    }

    // Receiving.

    /// Handles received octets up to the next event and advances `input` past
    /// them. Null means that all of the input was used. After a connection
    /// error the rest is ignored, and `isFinished` turns true once GOAWAY is
    /// sent.
    pub fn receive(session: *Session, input: *[]const u8) ReceiveError!?Event {
        while (true) {
            if (session.control_error) |err| return err;
            if (session.takeEvent()) |event| return event;
            if (session.failure != null) {
                input.* = input.*[input.len..];
                return null;
            }
            switch (session.step) {
                .preface => {
                    const expected = frame.client_preface[session.payload_left..];
                    const len = @min(expected.len, input.len);
                    if (!std.mem.eql(u8, expected[0..len], input.*[0..len])) return error.BadPreface;
                    input.* = input.*[len..];
                    session.payload_left += @intCast(len);
                    if (len < expected.len) return null;
                    session.payload_left = 0;
                    session.step = .header;
                },
                .header => {
                    const raw = session.takeFixed(frame.header_len, input) orelse return null;
                    session.header = .parse(raw[0..frame.header_len]);
                    session.payload_left = session.header.len;
                    try session.beginFrame();
                },
                .prefix => {
                    const raw = session.takeFixed(@intCast(session.header.fixedLen()), input) orelse return null;
                    session.payload_left -= session.header.fixedLen();
                    if (try session.beginPadded(raw)) |event| return event;
                },
                .control => {
                    const len: u8 = if (session.header.type == .priority) frame.Priority.len else @intCast(@min(8, session.header.len));
                    const raw = session.takeFixed(len, input) orelse return null;
                    session.payload_left -= len;
                    // GOAWAY can carry debug data, which is not kept.
                    session.step = .skip;
                    if (try session.controlFrame(raw)) |event| return event;
                },
                .settings => {
                    if (session.payload_left == 0) {
                        session.step = .header;
                        var ack: [frame.header_len]u8 = undefined;
                        frame.writeSettingsAck(&ack);
                        try session.queueControl(&ack);
                        continue;
                    }
                    const raw = session.takeFixed(frame.SettingsIterator.entry_len, input) orelse return null;
                    session.payload_left -= frame.SettingsIterator.entry_len;
                    var entries: frame.SettingsIterator = .{ .payload = raw };
                    try session.applySetting(entries.next().?);
                },
                .block => {
                    const content = session.payload_left - session.padding_left;
                    if (content == 0) {
                        session.step = .skip;
                        continue;
                    }
                    if (input.len == 0) return null;
                    var piece = input.*[0..@min(content, input.len)];
                    const piece_len = piece.len;
                    const event = try session.decodeField(&piece);
                    const used: u32 = @intCast(piece_len - piece.len);
                    input.* = input.*[used..];
                    session.payload_left -= used;
                    if (event) |field| return field;
                },
                .data => {
                    const content = session.payload_left - session.padding_left;
                    if (content == 0) {
                        session.step = .skip;
                        continue;
                    }
                    if (input.len == 0) return null;
                    const bytes = input.*[0..@min(content, input.len)];
                    input.* = input.*[bytes.len..];
                    session.payload_left -= @intCast(bytes.len);
                    // The stream may have been reset after an earlier piece.
                    const live = if (session.data_stream) |stream| !stream.resetting else false;
                    if (!live) {
                        try session.credit(null, bytes.len);
                        continue;
                    }
                    const stream = session.data_stream.?;
                    if (session.options.auto_credit) try session.credit(stream, bytes.len);
                    return .{ .data = .{ .stream = stream.id, .bytes = bytes } };
                },
                .skip => {
                    const len: u32 = @intCast(@min(session.payload_left, input.len));
                    input.* = input.*[len..];
                    session.payload_left -= len;
                    if (session.payload_left > 0) return null;
                    session.step = .end;
                },
                .end => {
                    session.step = .header;
                    if (try session.endFrame()) |event| return event;
                },
            }
        }
    }

    /// Collects `len` octets that may arrive in pieces.
    fn takeFixed(session: *Session, len: u8, input: *[]const u8) ?[]const u8 {
        const take = @min(len - session.fixed_len, input.len);
        @memcpy(session.fixed[session.fixed_len..][0..take], input.*[0..take]);
        input.* = input.*[take..];
        session.fixed_len += @intCast(take);
        if (session.fixed_len < len) return null;
        session.fixed_len = 0;
        return session.fixed[0..len];
    }

    fn beginFrame(session: *Session) !void {
        const header = session.header;
        header.check(session.payload_max) catch |err| return session.fail(switch (err) {
            error.FrameSize => .frame_size_error,
            error.Protocol => .protocol_error,
        });
        // The peer's preface is a SETTINGS frame (RFC 9113 Section 3.4).
        if (!session.settings_seen and (header.type != .settings or header.has(frame.flag.ack)))
            return session.fail(.protocol_error);
        session.padding_left = 0;
        if (session.block) |*block| {
            if (header.type != .continuation or header.stream != block.id) return session.fail(.protocol_error);
            block.continuations += 1;
            if (block.continuations > session.options.continuations_max) return session.fail(.enhance_your_calm);
            session.step = .block;
            return session.countBlock(header.len);
        }
        switch (header.type) {
            .data, .headers => {
                session.step = .prefix;
            },
            .settings => {
                session.settings_seen = true;
                if (header.has(frame.flag.ack)) {
                    session.step = .end;
                } else if (header.len / frame.SettingsIterator.entry_len > session.options.settings_entries_max) {
                    try session.fail(.enhance_your_calm);
                } else {
                    session.step = .settings;
                    try session.idleFrame();
                }
            },
            .priority => {
                if (header.len != frame.Priority.len) return session.fail(.frame_size_error);
                session.step = .control;
                try session.idleFrame();
            },
            .rst_stream, .goaway => session.step = .control,
            .ping, .window_update => {
                session.step = .control;
                try session.idleFrame();
            },
            // We never allow push: a server cannot be sent one, and a client
            // disables it.
            .push_promise, .continuation => try session.fail(.protocol_error),
            _ => {
                session.step = .skip;
                try session.idleFrame();
            },
        }
    }

    /// Handles the start of DATA or HEADERS once padding and priority are known.
    fn beginPadded(session: *Session, raw: []const u8) !?Event {
        const header = session.header;
        const padding = frame.Padding.parse(header, if (header.has(frame.flag.padded)) raw[0] else 0) catch {
            try session.fail(.protocol_error);
            return null;
        };
        session.padding_left = padding.pad_len;
        if (header.type == .data) {
            try session.beginData(padding.content_len);
            return null;
        }
        if (header.has(frame.flag.priority)) {
            const priority = frame.Priority.parse(raw[raw.len - frame.Priority.len ..]) catch unreachable;
            if (priority.dependency == header.stream) {
                try session.fail(.protocol_error);
                return null;
            }
        }
        session.step = .block;
        const event = try session.beginHead();
        if (session.failure == null) try session.countBlock(padding.content_len);
        return if (session.failure == null) event else null;
    }

    fn countBlock(session: *Session, len: u32) !void {
        const block = &session.block.?;
        block.encoded +|= len;
        if (block.encoded > session.options.header_block_max) try session.fail(.enhance_your_calm);
    }

    fn beginHead(session: *Session) !?Event {
        const id = session.header.stream;
        const end_stream = session.header.has(frame.flag.end_stream);
        session.block = .{ .id = id, .stream = null, .kind = .request, .end_stream = end_stream };
        const block = &session.block.?;
        if (session.find(id)) |stream| {
            if (stream.remote_closed) return session.failNull(.stream_closed);
            if (stream.resetting or stream.close != null) {
                try session.idleFrame();
                return null;
            }
            if (session.role == .client and !stream.head_done) {
                block.kind = .response;
            } else {
                block.kind = .trailers;
                // A tunnel carries only DATA (RFC 9113 Section 8.5), and
                // trailers end the stream.
                if (stream.is_tunnel or !end_stream) {
                    try session.resetProvoked(stream, .protocol_error);
                    return null;
                }
                stream.message.beginTrailers() catch {
                    try session.resetProvoked(stream, .protocol_error);
                    return null;
                };
            }
            block.stream = stream;
        } else if (session.role == .client) {
            if (session.isIdle(id)) return session.failNull(.protocol_error);
            if (session.wasEnded(id)) return session.failNull(.stream_closed);
            try session.idleFrame();
            return null;
        } else {
            if (id % 2 == 0) return session.failNull(.protocol_error);
            if (id <= session.last_stream) {
                if (session.wasEnded(id)) return session.failNull(.stream_closed);
                // It may be a race with our RST_STREAM.
                try session.idleFrame();
                return null;
            }
            session.last_stream = id;
            if (session.goaway_last != null) {
                try session.idleFrame();
                return null;
            }
            block.stream = session.open(id, .{ .request = .{} }) orelse {
                // The peer knows the limit once it acknowledged our settings.
                if (session.settings_acked) return session.failNull(.protocol_error);
                try session.queueReset(id, .refused_stream);
                try session.idleFrame();
                return null;
            };
        }
        block.reported = true;
        return .{ .head = .{ .stream = id, .kind = block.kind } };
    }

    fn decodeField(session: *Session, piece: *[]const u8) !?Event {
        const block = &session.block.?;
        while (session.decoder.next(piece, session.scratch) catch return session.failNull(.compression_error)) |decoded| {
            block.list_size += decoded.size;
            block.fields +|= 1;
            const stream = block.stream orelse continue;
            if (stream.resetting) continue;
            const field = decoded.field;
            // What is left of a truncated value may end in a space.
            const value = if (decoded.truncated) std.mem.trimEnd(u8, field.value, " \t") else field.value;
            const reported = !block.too_large;
            if (decoded.truncated or block.list_size > session.options.header_list_max or
                block.fields > session.options.fields_max) block.too_large = true;
            // The field that breaks the limit is reported if it was cut.
            if (block.too_large and !(reported and decoded.truncated)) {
                stream.message.skip(field.name, value) catch try session.resetProvoked(stream, .protocol_error);
                continue;
            }
            const action = stream.message.field(field.name, value) catch {
                try session.resetProvoked(stream, .protocol_error);
                continue;
            };
            if (action == .drop) continue;
            if (block.kind == .request and std.mem.eql(u8, field.name, "priority")) setPriority(stream, field.value);
            return .{ .field = .{
                .stream = stream.id,
                .name = field.name,
                .value = field.value,
                .truncated = decoded.truncated,
            } };
        }
        return null;
    }

    fn endHead(session: *Session) !?Event {
        const block = session.block.?;
        session.block = null;
        session.decoder.finishBlock() catch return session.failNull(.compression_error);
        const stream = block.stream orelse return null;
        if (stream.resetting) return null;
        // What was not examined completely must not complete a message. A
        // request can still be answered, so the application refuses it.
        if (block.too_large and block.kind != .request) {
            try session.resetProvoked(stream, .enhance_your_calm);
            return null;
        }
        var kind = block.kind;
        session.checkHead(stream, block, &kind) catch {
            try session.resetProvoked(stream, .protocol_error);
            return null;
        };
        if (block.end_stream) session.endRemote(stream);
        if (kind == .interim) try session.idleFrame();
        return .{ .head_end = .{
            .stream = stream.id,
            .kind = kind,
            .end_stream = block.end_stream,
            .too_large = block.too_large,
        } };
    }

    fn checkHead(session: *Session, stream: *Stream, block: Block, kind: *HeadKind) field_rules.Error!void {
        if (block.kind != .trailers) {
            const status = stream.message.status;
            if (try stream.message.finishHead() == .informational) {
                kind.* = .interim;
                // It announces a final response, which cannot follow.
                if (block.end_stream) return error.Malformed;
                return;
            }
            switch (session.role) {
                .client => {
                    stream.head_done = true;
                    if (stream.is_tunnel and (status < 200 or status >= 300)) stream.is_tunnel = false;
                },
                .server => stream.is_tunnel = stream.message.method == .connect,
            }
        }
        if (block.end_stream) try stream.message.finish();
    }

    fn beginData(session: *Session, content_len: u32) !void {
        const header = session.header;
        session.step = .data;
        session.data_stream = null;
        const stream = session.find(header.stream) orelse {
            if (session.isIdle(header.stream)) return session.fail(.protocol_error);
            if (session.wasEnded(header.stream)) return session.fail(.stream_closed);
            return session.ignoreData();
        };
        if (stream.remote_closed) return session.fail(.stream_closed);
        if (stream.resetting or stream.close != null) return session.ignoreData();
        if (!session.receive_window.take(header.len) or !stream.receive.take(header.len))
            return session.fail(.flow_control_error);
        // The application never sees padding, so it cannot release it.
        try session.credit(stream, header.len - content_len);
        if (header.len == 0 and !header.has(frame.flag.end_stream)) try session.idleFrame();
        stream.message.data(content_len) catch {
            try session.resetProvoked(stream, .protocol_error);
            try session.credit(null, content_len);
            session.padding_left = 0;
            session.step = .skip;
            return;
        };
        session.data_stream = stream;
    }

    /// Data for a stream we closed still counts against the connection.
    fn ignoreData(session: *Session) !void {
        if (!session.receive_window.take(session.header.len)) return session.fail(.flow_control_error);
        try session.credit(null, session.header.len);
        try session.idleFrame();
        session.padding_left = 0;
        session.step = .skip;
    }

    fn endFrame(session: *Session) !?Event {
        const header = session.header;
        switch (header.type) {
            .headers, .continuation => if (header.has(frame.flag.end_headers)) return session.endHead(),
            .data => {
                const stream = session.data_stream orelse return null;
                session.data_stream = null;
                if (stream.resetting or !header.has(frame.flag.end_stream)) return null;
                stream.message.finish() catch {
                    try session.resetProvoked(stream, .protocol_error);
                    return null;
                };
                session.endRemote(stream);
                return .{ .data_end = .{ .stream = stream.id } };
            },
            .settings => {
                if (session.settings_acked) return session.failNull(.protocol_error);
                session.settings_acked = true;
                try session.applyLocalSettings();
                return .settings_acknowledged;
            },
            else => {},
        }
        return null;
    }

    fn applyLocalSettings(session: *Session) !void {
        if (session.local_settings.table_size) |size| session.decoder.setCapacityLimit(size);
        const window = session.local_settings.window orelse return;
        const change = @as(i64, window) - session.local_window;
        session.local_window = window;
        for (session.streams) |*stream| if (stream.id != 0) {
            stream.receive.size += change;
        };
    }

    fn controlFrame(session: *Session, raw: []const u8) !?Event {
        const id = session.header.stream;
        switch (session.header.type) {
            .priority => {
                const priority = frame.Priority.parse(raw) catch unreachable;
                if (priority.dependency == id) try session.fail(.protocol_error);
            },
            .ping => if (!session.header.has(frame.flag.ack)) {
                var reply: [frame.ping_len]u8 = undefined;
                frame.writePing(raw[0..8].*, true, &reply);
                try session.queueControl(&reply);
            },
            .rst_stream => {
                if (session.isIdle(id)) return session.failNull(.protocol_error);
                if (session.role == .server and !session.peer_resets.take(session.now_ns)) try session.refuseNewStreams();
                const stream = session.find(id) orelse return null;
                if (stream.close != null) return null;
                const code = frame.readErrorCode(raw[0..4]);
                const live = !stream.resetting;
                session.rememberEnded(stream);
                session.finish(stream, code, true);
                return if (live) .{ .reset = .{ .stream = id, .code = code } } else null;
            },
            .window_update => {
                const increment = frame.readStream(raw[0..4]);
                if (id == 0) {
                    if (increment == 0) return session.failNull(.protocol_error);
                    session.send_window += increment;
                    if (session.send_window > frame.window_max) try session.fail(.flow_control_error);
                    return null;
                }
                if (session.isIdle(id)) return session.failNull(.protocol_error);
                const stream = session.findLive(id) orelse return null;
                stream.send_window += increment;
                if (increment == 0) {
                    try session.resetProvoked(stream, .protocol_error);
                } else if (stream.send_window > frame.window_max) {
                    try session.resetProvoked(stream, .flow_control_error);
                }
            },
            .goaway => {
                const goaway = frame.GoAway.parse(raw) catch unreachable;
                session.peer_goaway = true;
                if (session.role == .client) for (session.streams) |*stream| {
                    if (stream.id > goaway.last_stream and stream.close == null) session.finish(stream, .refused_stream, true);
                };
                return .{ .goaway = .{ .last_stream = goaway.last_stream, .code = goaway.code } };
            },
            else => unreachable,
        }
        return null;
    }

    fn applySetting(session: *Session, setting: frame.SettingValue) !void {
        setting.check() catch |err| return session.fail(switch (err) {
            error.Protocol => .protocol_error,
            error.FlowControl => .flow_control_error,
        });
        switch (setting.id) {
            .header_table_size => session.encoder.setPeerLimit(setting.value),
            // Only a client may offer to be pushed to.
            .enable_push => if (session.role == .client and setting.value != 0) try session.fail(.protocol_error),
            .max_concurrent_streams => session.peer.streams_max = setting.value,
            .initial_window_size => {
                const change = @as(i64, setting.value) - session.peer.window;
                session.peer.window = @intCast(setting.value);
                for (session.streams) |*stream| if (stream.id != 0) {
                    stream.send_window += change;
                    if (stream.send_window > frame.window_max) return session.fail(.flow_control_error);
                };
            },
            .max_frame_size => session.peer.payload_max = setting.value,
            .max_header_list_size => session.peer.header_list_max = setting.value,
            else => {},
        }
    }

    /// Whether the stream has never been opened.
    fn isIdle(session: *const Session, id: StreamId) bool {
        // Clients open odd streams; servers would open even ones to push.
        return id % 2 == 0 or id > session.last_stream;
    }

    fn wasEnded(session: *const Session, id: StreamId) bool {
        return std.mem.indexOfScalar(StreamId, &session.ended, id) != null;
    }

    fn endRemote(session: *Session, stream: *Stream) void {
        session.rememberEnded(stream);
        if (stream.end_sent) session.finish(stream, .no_error, false);
    }

    fn rememberEnded(session: *Session, stream: *Stream) void {
        if (stream.remote_closed) return;
        stream.remote_closed = true;
        session.ended[session.ended_next] = stream.id;
        session.ended_next = (session.ended_next + 1) % @as(u8, session.ended.len);
    }

    /// Counts a frame that makes no progress.
    fn idleFrame(session: *Session) !void {
        if (!session.idle_frames.take(session.now_ns)) try session.fail(.enhance_your_calm);
    }

    // Closing streams.

    /// Marks the stream as over; `takeEvent` reports it and frees the entry.
    fn finish(session: *Session, stream: *Stream, code: ErrorCode, by_peer: bool) void {
        assert(stream.close == null);
        if (stream.end_offset == null) session.streams_ending += 1;
        stream.close = .{ .code = code, .by_peer = by_peer };
        stream.body = .none;
    }

    fn queueEnd(session: *Session, stream: *Stream) void {
        if (stream.end_offset == null) session.streams_ending += 1;
        stream.end_offset = session.queue_total + (session.queue_end - session.queue_start);
    }

    /// Returns the next event that does not depend on input: our END_STREAM
    /// was taken by the transport, or a stream is over. Call it until null
    /// after `sent`; `receive` calls it too.
    pub fn takeEvent(session: *Session) ?Event {
        if (session.streams_ending == 0) return null;
        for (session.streams) |*stream| {
            if (stream.id == 0) continue;
            if (stream.close == null) {
                const offset = stream.end_offset orelse continue;
                if (offset > session.queue_total) continue;
                stream.end_offset = null;
                session.streams_ending -= 1;
                if (stream.resetting) {
                    session.finish(stream, stream.reset_code, false);
                } else {
                    stream.end_sent = true;
                    if (stream.remote_closed) session.finish(stream, .no_error, false);
                    return .{ .end_sent = .{ .stream = stream.id } };
                }
            }
            const close = stream.close.?;
            const event: Event = .{ .closed = .{ .stream = stream.id, .code = close.code, .by_peer = close.by_peer } };
            if (session.block) |*block| if (block.stream == stream) {
                block.stream = null;
            };
            if (session.data_stream == stream) session.data_stream = null;
            stream.* = .{};
            session.streams_ending -= 1;
            session.streams_open -= 1;
            return event;
        }
        return null;
    }

    /// Resets a stream. The `closed` event follows when the frame is sent. Does
    /// nothing if the stream is already over.
    pub fn reset(session: *Session, id: StreamId, code: ErrorCode) error{ OutputFlood, OutOfMemory }!void {
        const stream = session.findLive(id) orelse return;
        if (stream.end_sent and stream.remote_closed) return;
        try session.queueReset(id, code);
        stream.resetting = true;
        stream.reset_code = code;
        stream.body = .none;
        session.queueEnd(stream);
    }

    fn resetProvoked(session: *Session, stream: *Stream, code: ErrorCode) !void {
        try session.reset(stream.id, code);
        if (session.role == .server and !session.provoked_resets.take(session.now_ns)) try session.refuseNewStreams();
    }

    /// Too many resets: accept no new stream, but let the open ones end.
    fn refuseNewStreams(session: *Session) !void {
        if (session.goaway_last == null) try session.goAway(session.last_stream, .enhance_your_calm);
    }

    /// Announces that streams above `last_stream` are not processed. Streams
    /// that are open continue.
    pub fn goAway(session: *Session, last_stream: StreamId, code: ErrorCode) error{ OutputFlood, OutOfMemory }!void {
        var raw: [frame.goaway_len]u8 = undefined;
        frame.writeGoAway(last_stream, code, &raw);
        try session.queueControl(&raw);
        session.goaway_last = last_stream;
    }

    /// Ends the connection with an error once GOAWAY has been sent.
    fn fail(session: *Session, code: ErrorCode) error{ OutputFlood, OutOfMemory }!void {
        if (session.failure != null) return;
        session.failure = code;
        // An announced limit must not be raised (RFC 9113 Section 6.8).
        const last = if (session.role == .server) session.last_stream else 0;
        try session.goAway(@min(last, session.goaway_last orelse last), code);
    }

    fn failNull(session: *Session, code: ErrorCode) error{ OutputFlood, OutOfMemory }!?Event {
        try session.fail(code);
        return null;
    }

    // Flow control.

    /// Returns credit for received body octets to the stream and connection.
    pub fn consume(session: *Session, id: StreamId, len: usize) error{ OutputFlood, OutOfMemory }!void {
        try session.credit(session.findLive(id), len);
    }

    pub fn consumeConnection(session: *Session, len: usize) error{ OutputFlood, OutOfMemory }!void {
        try session.credit(null, len);
    }

    pub fn consumeStream(session: *Session, id: StreamId, len: usize) error{ OutputFlood, OutOfMemory }!void {
        if (session.findLive(id)) |stream| try session.creditStream(stream, len);
    }

    /// Lets the peer send `increment` octets more than its current window, on
    /// a stream or, with `id` zero, on the connection.
    pub fn enlargeWindow(session: *Session, id: StreamId, increment: u31) error{ InvalidStream, WindowTooLarge, OutputFlood, OutOfMemory }!void {
        const window = if (id == 0) &session.receive_window else &(session.findLive(id) orelse return error.InvalidStream).receive;
        if (increment == 0 or window.size + increment > frame.window_max) return error.WindowTooLarge;
        try session.queueWindowUpdate(id, increment);
        window.size += increment;
    }

    fn credit(session: *Session, stream: ?*Stream, len: usize) !void {
        if (session.receive_window.release(len)) |increment| try session.queueWindowUpdate(0, increment);
        if (stream) |open_stream| try session.creditStream(open_stream, len);
    }

    fn creditStream(session: *Session, stream: *Stream, len: usize) !void {
        // Nothing more can arrive on a stream that the peer ended.
        if (stream.remote_closed or stream.resetting) return;
        if (stream.receive.release(len)) |increment| try session.queueWindowUpdate(stream.id, increment);
    }

    fn queueWindowUpdate(session: *Session, id: StreamId, increment: u31) !void {
        var raw: [frame.window_update_len]u8 = undefined;
        frame.writeWindowUpdate(id, increment, &raw);
        try session.queueControl(&raw);
    }

    // Sending.

    pub const RequestOptions = struct {
        body: Body = .none,
        /// The deprecated priority fields of HEADERS, if any.
        priority: ?frame.Priority = null,
    };

    /// Opens a stream with the given fields in the given order. Names must be
    /// lowercase, pseudo-headers first.
    pub fn request(session: *Session, fields: []const Field, options: RequestOptions) RequestError!StreamId {
        assert(session.role == .client);
        if (!session.acceptsRequests()) return error.ConnectionClosing;
        if (session.streams_open >= @min(session.peer.streams_max, session.streams.len)) return error.ConcurrencyLimit;
        const id = if (session.last_stream == 0) 1 else session.last_stream + 2;
        const method = for (fields) |field| {
            if (std.mem.eql(u8, field.name, ":method")) break field_rules.Message.methodOf(field.value);
        } else .other;
        const stream = session.open(id, .{ .response = method }).?;
        errdefer {
            stream.* = .{};
            session.streams_open -= 1;
        }
        try session.queueHead(id, fields, options.body == .none, options.priority);
        stream.is_tunnel = method == .connect;
        session.last_stream = id;
        session.headQueued(stream, options.body);
        return id;
    }

    /// Sends the final response head.
    pub fn respond(session: *Session, id: StreamId, fields: []const Field, body: Body) SendError!void {
        assert(session.role == .server);
        const stream = session.findLive(id) orelse return error.InvalidStream;
        if (stream.head_done) return error.InvalidStream;
        try session.queueHead(id, fields, body == .none, null);
        stream.head_done = true;
        session.headQueued(stream, body);
    }

    /// Sends a 1xx response head.
    pub fn respondInterim(session: *Session, id: StreamId, fields: []const Field) SendError!void {
        assert(session.role == .server);
        const stream = session.findLive(id) orelse return error.InvalidStream;
        if (stream.head_done) return error.InvalidStream;
        try session.queueHead(id, fields, false, null);
    }

    /// Sends trailers and ends the stream. A source calls this before it
    /// returns `Read.data` with `end = .body`.
    pub fn sendTrailers(session: *Session, id: StreamId, fields: []const Field) SendError!void {
        const stream = session.findLive(id) orelse return error.InvalidStream;
        if (stream.local_closed or stream.body == .none) return error.InvalidStream;
        try session.queueHead(id, fields, true, null);
        session.headQueued(stream, .none);
    }

    fn headQueued(session: *Session, stream: *Stream, body: Body) void {
        if (body == .source) {
            stream.body = .ready;
        } else {
            stream.body = .none;
            stream.local_closed = true;
            session.queueEnd(stream);
        }
    }

    /// Continues a body whose source reported `Read.blocked`.
    pub fn resumeBody(session: *Session, id: StreamId) void {
        const stream = session.findLive(id) orelse return;
        if (stream.body == .blocked) stream.body = .ready;
    }

    /// Returns octets for the transport, or an empty slice when there is
    /// nothing to send. The slice is valid until the next call to any method
    /// except `sent`.
    ///
    /// `source.read(id: StreamId, out: []u8) Read` provides body octets for
    /// streams sent with `Body.source`. It may call other methods of the
    /// session except `receive`, `takeEvent` and `sent`.
    pub fn output(session: *Session, source: anytype) error{ OutputFlood, OutOfMemory }![]const u8 {
        // The source may flush the connection that is asking it. What it queued
        // belongs after the frame being filled.
        if (session.in_source) return "";
        if (session.control_error) |err| return err;
        if (!session.hasQueued()) try session.readBody(source);
        if (session.data_start < session.data_end) return session.data[session.data_start..session.data_end];
        return session.queue[session.queue_start..session.queue_end];
    }

    /// Reports that the transport took the first `len` octets of `output`.
    pub fn sent(session: *Session, len: usize) void {
        if (session.data_start < session.data_end) {
            session.data_start += len;
            assert(session.data_start <= session.data_end);
            if (session.data_start < session.data_end) return;
            session.data_start = 0;
            session.data_end = 0;
            const id = session.data_ends orelse return;
            session.data_ends = null;
            // The stream may have been reset or closed meanwhile.
            const stream = session.findLive(id) orelse return;
            session.streams_ending += 1;
            stream.end_offset = 0;
            return;
        }
        session.queue_start += len;
        session.queue_total += len;
        assert(session.queue_start <= session.queue_end);
        if (session.queue_start < session.queue_end) return;
        session.queue_start = 0;
        session.queue_end = 0;
        session.control_frames = 0;
        if (session.queue.len > queue_bytes_min) {
            // Return the memory of a burst of large heads.
            const smaller = session.gpa.alloc(u8, queue_bytes_min) catch return;
            std.crypto.secureZero(u8, session.queue);
            session.gpa.free(session.queue);
            session.queue = smaller;
        }
    }

    /// Chooses the stream to send from: the lowest urgency (RFC 9218), and
    /// within it the oldest non-incremental stream or else the next
    /// incremental one in turn.
    fn nextToSend(session: *const Session) ?*Stream {
        if (session.send_window <= 0 or session.failure != null) return null;
        var best: ?*Stream = null;
        for (session.streams) |*stream| {
            if (stream.id == 0 or stream.body != .ready or stream.send_window <= 0) continue;
            const other = best orelse {
                best = stream;
                continue;
            };
            if (session.sendOrder(stream) < session.sendOrder(other)) best = stream;
        }
        return best;
    }

    fn sendOrder(session: *const Session, stream: *const Stream) u64 {
        // Streams after the last one served come before those up to it.
        const waited = stream.incremental and stream.id <= session.turn;
        return @as(u64, stream.urgency) << 33 | @as(u64, @intFromBool(stream.incremental)) << 32 |
            @as(u64, @intFromBool(waited)) << 31 | stream.id;
    }

    fn readBody(session: *Session, source: anytype) !void {
        while (session.nextToSend()) |stream| {
            const id = stream.id;
            const room: usize = @intCast(@min(session.send_window, stream.send_window, session.peer.payload_max, data_bytes_max));
            session.in_source = true;
            const read: Read = source.read(id, session.data[frame.header_len..][0..room]);
            session.in_source = false;
            // The source may have reset the stream.
            const live = session.findLive(id) == stream;
            switch (read) {
                .blocked => if (live) {
                    stream.body = .blocked;
                },
                .failed => if (live) {
                    try session.reset(id, .internal_error);
                    return;
                },
                .data => |data| {
                    assert(data.len <= room);
                    if (!live) continue;
                    if (data.len == 0 and data.end == .more) {
                        // An empty frame would tell the peer nothing.
                        stream.body = .blocked;
                        continue;
                    }
                    if (data.len == 0 and data.end == .body) {
                        assert(stream.local_closed);
                        return;
                    }
                    (frame.Header{
                        .len = @intCast(data.len),
                        .type = .data,
                        .flags = if (data.end == .stream) frame.flag.end_stream else 0,
                        .stream = id,
                    }).write(session.data[0..frame.header_len]);
                    session.data_end = frame.header_len + data.len;
                    session.send_window -= @intCast(data.len);
                    stream.send_window -= @intCast(data.len);
                    if (stream.incremental) session.turn = id;
                    session.refund_bytes += @intCast(data.len);
                    session.idle_frames.give(session.refund_bytes / idle_frame_refund_bytes);
                    session.refund_bytes %= idle_frame_refund_bytes;
                    switch (data.end) {
                        .more => {},
                        .stream => {
                            stream.body = .none;
                            stream.local_closed = true;
                            session.data_ends = id;
                        },
                        .body => assert(stream.local_closed),
                    }
                    return;
                },
            }
        }
    }

    // Queueing.

    fn append(session: *Session, bytes: []const u8) void {
        @memcpy(session.queue[session.queue_end..][0..bytes.len], bytes);
        session.queue_end += bytes.len;
    }

    fn reserve(session: *Session, len: usize) error{ OutputFull, OutOfMemory }!void {
        if (session.queue.len - session.queue_end >= len) return;
        const pending = session.queue[session.queue_start..session.queue_end];
        const needed = pending.len + len;
        if (needed > session.options.output_bytes_max) return error.OutputFull;
        if (needed <= session.queue.len) {
            std.mem.copyForwards(u8, session.queue, pending);
        } else {
            const size = @min(@max(needed, session.queue.len * 2), session.options.output_bytes_max);
            const larger = try session.gpa.alloc(u8, size);
            @memcpy(larger[0..pending.len], pending);
            std.crypto.secureZero(u8, session.queue);
            session.gpa.free(session.queue);
            session.queue = larger;
        }
        session.queue_start = 0;
        session.queue_end = pending.len;
    }

    fn queueControl(session: *Session, raw: []const u8) ControlError!void {
        session.control_frames += 1;
        if (session.control_frames > session.options.control_frames_max) return session.failControl(error.OutputFlood);
        session.reserve(raw.len) catch |err| return session.failControl(switch (err) {
            error.OutputFull => error.OutputFlood,
            error.OutOfMemory => error.OutOfMemory,
        });
        session.append(raw);
    }

    fn failControl(session: *Session, err: ControlError) ControlError {
        session.control_error = err;
        return err;
    }

    fn queueReset(session: *Session, id: StreamId, code: ErrorCode) !void {
        var raw: [frame.rst_stream_len]u8 = undefined;
        frame.writeRstStream(id, code, &raw);
        try session.queueControl(&raw);
    }

    /// Encodes a field section into the queue as HEADERS and CONTINUATION.
    fn queueHead(session: *Session, id: StreamId, fields: []const Field, end_stream: bool, priority: ?frame.Priority) SendError!void {
        const priority_len: usize = if (priority != null) frame.Priority.len else 0;
        const payload_max = session.peer.payload_max;
        var bound = priority_len + hpack.Encoder.block_prefix_max;
        for (fields) |field| {
            const name = if (field.name.len > 0 and field.name[0] == ':') field.name[1..] else field.name;
            if (!field_rules.isFieldName(name) or !field_rules.isFieldValue(trim(field.value))) return error.InvalidField;
            bound += hpack.Encoder.encodedLenMax(field);
        }
        bound += (bound / payload_max + 1) * frame.header_len;
        try session.reserve(bound);
        errdefer comptime unreachable;

        const start = session.queue_end;
        const out = session.queue[start..][0..bound];
        var len: usize = frame.header_len;
        if (priority) |value| {
            value.write(out[len..][0..frame.Priority.len]);
            len += frame.Priority.len;
        }
        len += session.encoder.beginBlock(out[len..]) catch unreachable;
        for (fields) |field| {
            const value: Field = .{ .name = field.name, .value = trim(field.value), .never_index = field.never_index };
            len += session.encoder.encodeField(value, out[len..]) catch unreachable;
        }

        // Make room for the headers of later frames, from the last one back.
        const payload_len = len - frame.header_len;
        const extra = if (payload_len == 0) 0 else (payload_len - 1) / payload_max;
        var index = extra;
        while (index > 0) : (index -= 1) {
            const from = frame.header_len + index * payload_max;
            const piece = @min(payload_max, len - from);
            const to = from + index * frame.header_len;
            std.mem.copyBackwards(u8, out[to..][0..piece], out[from..][0..piece]);
            (frame.Header{
                .len = @intCast(piece),
                .type = .continuation,
                .flags = if (index == extra) frame.flag.end_headers else 0,
                .stream = id,
            }).write(out[to - frame.header_len ..][0..frame.header_len]);
        }
        var flags: u8 = if (extra == 0) frame.flag.end_headers else 0;
        if (end_stream) flags |= frame.flag.end_stream;
        if (priority != null) flags |= frame.flag.priority;
        (frame.Header{
            .len = @intCast(@min(payload_len, payload_max)),
            .type = .headers,
            .flags = flags,
            .stream = id,
        }).write(out[0..frame.header_len]);
        session.queue_end = start + len + extra * frame.header_len;
    }

    /// Blanks around a value have no meaning, and peers refuse them.
    fn trim(value: []const u8) []const u8 {
        return std.mem.trim(u8, value, " \t");
    }
};

/// Reads the `u` and `i` members of a Priority field (RFC 9218 Section 4). A
/// value that does not parse leaves the defaults.
fn setPriority(stream: *Stream, value: []const u8) void {
    var urgency: u3 = default_urgency;
    var incremental = false;
    var members = std.mem.splitScalar(u8, value, ',');
    while (members.next()) |raw| {
        const member = std.mem.trim(u8, raw, " \t");
        // Parameters after a semicolon carry no meaning yet.
        const item = member[0 .. std.mem.indexOfScalar(u8, member, ';') orelse member.len];
        if (std.mem.startsWith(u8, item, "u=")) {
            if (item.len != 3 or item[2] < '0' or item[2] > '7') return;
            urgency = @intCast(item[2] - '0');
        } else if (std.mem.eql(u8, item, "i") or std.mem.eql(u8, item, "i=?1")) {
            incremental = true;
        } else if (std.mem.eql(u8, item, "i=?0")) {
            incremental = false;
        } else if (item.len == 0) return;
    }
    stream.urgency = urgency;
    stream.incremental = incremental;
}

test {
    _ = @import("h2_session_test.zig");
}
