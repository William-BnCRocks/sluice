//! stream_pump: Single-threaded, pull-based, transport-agnostic event pump (`StreamPump`) supporting `SimNet` replay and live non-blocking `poll()`.

const std = @import("std");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const realtime = @import("realtime");
const tls = @import("tls");
const http_server = @import("root.zig");
const wire = @import("stream_pump_wire.zig");
const stream_pump_h2 = @import("stream_pump_h2.zig");
const stream_pump_realtime = @import("stream_pump_realtime.zig");
const tunnel = @import("stream_pump_tunnel.zig");
const stream_pump_io = @import("stream_pump_io.zig");

pub const c = wire.c;
pub const WakeInterest = stream_pump_io.WakeInterest;
pub const ConnId = wire.ConnId;
pub const conns_max_cap = wire.conns_max_cap;
pub const events_max_cap = wire.events_max_cap;
pub const req_buf_bytes = wire.req_buf_bytes;
pub const tx_buf_bytes = wire.tx_buf_bytes;
pub const ws_payload_bytes_max = wire.ws_payload_bytes_max;
pub const sse_event_bytes_max = wire.sse_event_bytes_max;
pub const h2_streams_max = wire.h2_streams_max;
pub const h2_extra_header_bytes = wire.h2_extra_header_bytes;
pub const h2_list_bytes = wire.h2_list_bytes;
pub const h2_path_bytes = wire.h2_path_bytes;
pub const h2_body_bytes = wire.h2_body_bytes;
pub const h2_raw_req_bytes = wire.h2_raw_req_bytes;
pub const h2_resp_buf_bytes = wire.h2_resp_buf_bytes;
pub const h1_resp_head_bytes = wire.h1_resp_head_bytes;
pub const HandshakeResult = wire.HandshakeResult;
pub const ReadResult = wire.ReadResult;
pub const ConnMode = wire.ConnMode;
pub const CloseReason = wire.CloseReason;
pub const RequestBodyRead = wire.RequestBodyRead;
pub const HttpRequestEvent = wire.HttpRequestEvent;
pub const RequestView = wire.RequestView;
pub const WsFrameEvent = wire.WsFrameEvent;
pub const StreamPumpEvent = wire.StreamPumpEvent;
pub const PassThroughFilter = wire.PassThroughFilter;
pub const H2StreamSlot = wire.H2StreamSlot;
pub const h2DataReadCb = wire.h2DataReadCb;
pub const normalizeDechunkedRequest = wire.normalizeDechunkedRequest;
pub const Http1HeadScanner = wire.Http1HeadScanner;

pub const UploadNotice = @import("upload_driver.zig").UploadNotice;

const h2_stream_timeouts_max = wire.h2_stream_timeouts_max;
const BodyStreamState = wire.BodyStreamState;
const proxyClientAddress = wire.proxyClientAddress;

/// Realtime filters must provide tryWriteRecord(bytes) !bool, with false
/// meaning no bytes were consumed, or writePlainPartial(bytes) !usize.
/// A partial record cannot be retried safely and closes that connection.
pub fn StreamPump(comptime ByteFilter: type, comptime max_conns: u32, comptime max_events: u32) type {
    comptime {
        assert(max_conns > 0 and max_conns <= conns_max_cap);
        assert(max_events > 0 and max_events <= events_max_cap);
    }

    const _use_h2 = build_options.enable_h2 and (ByteFilter != PassThroughFilter);

    return struct {
        const Self = @This();
        pub const use_h2 = _use_h2;
        pub const max_conns_count = max_conns;
        pub const max_events_count = max_events;
        /// Only uploads started before the SETTINGS ACK need a reservation.
        /// At capacity refuse the new upload before dispatch, never its connection.
        pub const h2_early_capacity = if (use_h2) @min(max_conns, wire.h2_early_windows_max) else 0;
        // Bound the wait for SETTINGS ACK from the first reservation, even
        // when ordinary request timeouts are disabled or control traffic flows.
        pub const h2_early_ack_timeout_ns: i64 = 5 * std.time.ns_per_s;
        pub const h2_ops = stream_pump_h2.Ops(Self);
        pub const rt_ops = stream_pump_realtime.Ops(Self);
        pub const tunnel_ops = tunnel.Ops(Self);
        pub const io_ops = stream_pump_io.Ops(Self);

        pub const H2CbCtx = struct {
            pump: ?*Self = null,
            slot_idx: u16 = 0,
            now_ns: i64 = 0,
            last_refused_stream_id: i32 = 0,
            last_accepted_stream_id: i32 = 0,
            manual_credit: bool = false,
            window_acknowledged: bool = false,
            early_index: ?u8 = null,
            early_reserved_ns: i64 = 0,
            early_withheld: u16 = 0,
        };

        const H2SessionPtr = if (use_h2) ?*c.nghttp2_session else void;
        const H2OptionPtr = if (use_h2) ?*c.nghttp2_option else void;
        const H2CallbacksPtr = if (use_h2) ?*c.nghttp2_session_callbacks else void;
        const H2StreamsArray = if (use_h2) [h2_streams_max]H2StreamSlot else void;

        pub const ConnSlot = struct {
            active: bool = false,
            mode: ConnMode = .http1,
            conn_id: ConnId = 0,
            fd: core_io.poller.SocketHandle = core_io.poller.invalid_socket,
            upstream: tunnel.Upstream = .{},
            transport_is_loopback: bool = false,
            client_is_loopback: bool = false,
            peer_addr: core_io.Address = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 },
            proxy_v2_done: bool = true,
            proxy_v2_len: u16 = 0,
            proxy_v2_buf: [core_io.proxy_v2.header_bytes_max]u8 = @splat(0),
            filter: ByteFilter.ConnState = .{},
            handshake_done: bool = false,
            pending_close: bool = false,
            pending_close_conn_id: ConnId = 0,
            pending_close_reason: CloseReason = .app_closed,
            pending_connected: bool = false,
            connected_now_ns: i64 = 0,
            request_ready: bool = false,
            ready_raw_len: u32 = 0,
            ready_now_ns: i64 = 0,
            request_dispatched: bool = false,
            http1_sequence: u16 = 0,
            http1_extra_input: bool = false,
            http1_reuse: enum { disabled, pushing, flushing } = .disabled,
            /// The current request asked for the connection to stay open.
            http1_keep_alive: bool = false,
            backpressure_paused: bool = false,
            req_chunked: bool = false,
            req_body_streaming: bool = false,
            req_head_consumed: bool = false,
            req_spans: ?http_wire.ParsedRequestSpans = null,
            req_body_started: bool = false,
            req_local_buffered_only: bool = false,
            req_body_chunked: bool = false,
            req_body_chunks_verified: bool = false,
            req_body_read_queued: bool = false,
            req_body_eof: bool = false,
            req_body_err: bool = false,
            req_body_off: u32 = 0,
            req_body_remaining: u64 = 0,
            req_chunk_decoded_len: u32 = 0,
            req_body_content_length: ?u64 = null,
            req_body_decoder: http_wire.ChunkedDecoder = .{},
            retained_for_drain: bool = false,
            close_after_flush: bool = false,
            peer_read_eof: bool = false,
            poll_hangup: bool = false,
            close_reason: CloseReason = .response_sent,
            last_activity_ns: i64 = 0,
            request_started_ns: ?i64 = null,
            /// See `setResponseDeadline`.
            response_deadline_ns: ?i64 = null,
            body_stream: BodyStreamState = .none,
            req_buf: [req_buf_bytes]u8 = @splat(0),
            req_len: u32 = 0,
            expected_req_len: ?u32 = null,
            head_scanner: Http1HeadScanner = .{},
            ws_frag_opcode: ?realtime.WsOpcode = null,
            ws_frag_len: u16 = 0,
            ws_frag_buf: [ws_payload_bytes_max]u8 = @splat(0),
            ws_tx_frag_open: bool = false,
            tx_buf: [tx_buf_bytes]u8 = @splat(0),
            tx_off: u32 = 0,
            tx_len: u32 = 0,
            h2_sess: H2SessionPtr = if (use_h2) null else {},
            h2_cb_ctx: H2CbCtx = .{},
            h2_streams: H2StreamsArray = if (use_h2) @splat(.{}) else {},
            h2_stream_timeouts: u8 = 0,

            pub fn applyProxyIdentity(self: *ConnSlot, command: core_io.proxy_v2.Command, endpoint: core_io.proxy_v2.Endpoint) void {
                // LOCAL and UNSPEC supply no client identity. Keep the transport
                // address for forwarding without granting local-client privileges.
                const client = if (command == .proxy) proxyClientAddress(endpoint) else null;
                self.client_is_loopback = if (client) |addr| addr.isLoopback() else false;
                if (client) |addr| self.peer_addr = addr;
                self.proxy_v2_done = true;
            }

            // Inactive streams are only inspected for activity. Seed the two
            // resources reset() releases before getOrAllocH2Stream publishes one.
            fn initInactiveH2Streams(self: *ConnSlot) void {
                if (comptime !use_h2) return;
                for (&self.h2_streams) |*st| {
                    st.active = false;
                    st.upload = null;
                    st.body_stream = .none;
                }
            }

            pub fn findH2Stream(self: *ConnSlot, stream_id: i32) ?*H2StreamSlot {
                if (comptime !use_h2) return null;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.stream_id == stream_id) return st;
                }
                return null;
            }

            pub fn findH2StreamConst(self: *const ConnSlot, stream_id: i32) ?*const H2StreamSlot {
                if (comptime !use_h2) return null;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.stream_id == stream_id) return st;
                }
                return null;
            }

            pub fn getOrAllocH2Stream(self: *ConnSlot, stream_id: i32, now_ns: i64) ?*H2StreamSlot {
                if (comptime !use_h2) return null;
                if (self.findH2Stream(stream_id)) |st| return st;
                for (&self.h2_streams) |*st| {
                    if (!st.active) {
                        st.reset();
                        st.active = true;
                        st.started_ns = now_ns;
                        st.stream_id = stream_id;
                        return st;
                    }
                }
                return null;
            }

            pub fn hasPendingH1Request(self: *const ConnSlot) bool {
                return self.request_ready or self.request_dispatched;
            }

            pub fn hasDispatchedH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and (st.request_ready or st.request_dispatched)) return true;
                }
                return false;
            }

            pub fn hasAnyActiveH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and !st.rst_submitted) return true;
                }
                return false;
            }

            pub fn clearReqBodyStream(self: *ConnSlot) void {
                self.req_body_streaming = false;
                self.req_head_consumed = false;
                self.req_body_started = false;
                self.req_local_buffered_only = false;
                self.req_body_chunked = false;
                self.req_body_chunks_verified = false;
                self.req_body_read_queued = false;
                self.req_body_eof = false;
                self.req_body_err = false;
                self.req_body_off = 0;
                self.req_body_remaining = 0;
                self.req_chunk_decoded_len = 0;
                self.req_body_content_length = null;
                self.req_body_decoder = .{};
            }

            pub fn hasReadyH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.request_ready and !st.request_dispatched) return true;
                }
                return false;
            }

            pub fn h2MaxReadableBytes(_: *const ConnSlot, _: bool) usize {
                // A full upload must never gate SETTINGS, WINDOW_UPDATE or siblings.
                return if (use_h2) h2_body_bytes else 0;
            }

            pub fn hasPendingTx(self: *const ConnSlot) bool {
                if (self.tx_off < self.tx_len) return true;
                if (self.body_stream != .none) return true;
                if (comptime use_h2) {
                    for (&self.h2_streams) |*st| {
                        if (st.active and (st.resp_off < st.resp_len or st.body_stream != .none)) return true;
                    }
                    if (self.h2_sess) |hs| {
                        if (c.nghttp2_session_want_write(hs) != 0) return true;
                    }
                }
                return self.filter.pendingRawBytes() > 0;
            }

            pub fn wantsSocketWrite(self: *const ConnSlot) bool {
                if (self.tx_off < self.tx_len) return true;
                if (self.filter.pendingRawBytes() > 0) return true;
                if (comptime use_h2) {
                    if (self.h2_sess) |hs| {
                        if (c.nghttp2_session_want_write(hs) != 0) return true;
                    }
                }
                return false;
            }
        };

        cfg: ByteFilter.Config,
        filter_ctx: ByteFilter.Context,
        h2_opts: H2OptionPtr = if (use_h2) null else {},
        h2_cbs: H2CallbacksPtr = if (use_h2) null else {},
        proxy_v2_mode: http_server.snapshot.ProxyV2Mode = .off,
        trusted_proxies: http_server.conn_pipeline.TrustedProxyList = .{},

        slots: [max_conns]ConnSlot = @splat(.{}),
        // A hint only. Churn can map two live IDs to the same bucket, so
        // always validate the full ID and fall back to the authoritative slots.
        slot_hint: [max_conns]u16 = @splat(0),
        h2_early_windows: [h2_early_capacity]wire.H2EarlyWindow = @splat(.{}),
        h2_uploads: [if (use_h2) @min(max_conns * h2_streams_max, 32) else 0]wire.H2UploadBlock = @splat(.{}),
        upload_notice: ?UploadNotice = null,
        h2_early_rejections: u64 = 0,
        active_conns: u32 = 0,
        accept_enabled: bool = true,
        draining: bool = false,
        handover_draining: bool = false,
        upload_draining: bool = false,
        stream_request_bodies: bool = false,
        http1_streamed_body_deadline_delegated: bool = false,
        /// Set by `setHttp1KeepAlive`.
        http1_keep_alive: bool = false,
        application_body_policy: ?*const fn ([]const u8, []const u8) bool = null,
        stream_h2_at_headers: ?*const H2BodyPolicy = null,
        next_conn_id: ConnId = 1,
        next_possible_collision: ConnId = 0,
        rr_cursor: u32 = 0,
        in_flush: bool = false,
        pending_work: bool = false,

        events: [max_events]StreamPumpEvent = undefined,
        ev_head: u32 = 0,
        ev_count: u32 = 0,
        events_dropped: u64 = 0,
        body_stream_errors: u64 = 0,
        accept_backoff_until_ns: i64 = 0,
        last_accept_error: ?core_io.poller.AcceptError = null,
        invalid_listener_fd: core_io.poller.SocketHandle = core_io.poller.invalid_socket,
        invalid_listener_generation: u64 = 0,

        /// Borrowed for the pump lifetime. Bind the route owner and selector
        /// together so a callback cannot accidentally use a different table.
        pub const H2BodyPolicy = struct {
            ctx: *const anyopaque,
            select: *const fn (*const anyopaque, []const u8, []const u8) bool,

            pub fn bind(comptime T: type, owner: *const T, comptime decide: fn (*const T, []const u8, []const u8) bool) H2BodyPolicy {
                return .{ .ctx = owner, .select = struct {
                    fn call(ctx: *const anyopaque, host: []const u8, path: []const u8) bool {
                        return decide(@ptrCast(@alignCast(ctx)), host, path);
                    }
                }.call };
            }
        };

        pub const accept_resource_backoff_ns: i64 = 10 * std.time.ns_per_ms;

        pub fn initInPlace(self: *Self, io: std.Io, cfg: ByteFilter.Config) !void {
            assert(cfg.idle_timeout_ns > 0);
            assert(cfg.request_timeout_ns >= 0);
            assert(cfg.max_body_bytes <= req_buf_bytes);

            var filter_ctx = try ByteFilter.Context.init(io, cfg);
            errdefer filter_ctx.deinit();

            var h2_opts: H2OptionPtr = if (use_h2) null else {};
            var h2_cbs: H2CallbacksPtr = if (use_h2) null else {};
            if (comptime use_h2) {
                if (cfg.enable_h2) {
                    if (c.nghttp2_option_new(&h2_opts) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_option_del(h2_opts);
                    c.nghttp2_option_set_stream_reset_rate_limit(h2_opts, 50, 10);
                    c.nghttp2_option_set_max_continuations(h2_opts, 8);

                    if (c.nghttp2_session_callbacks_new(&h2_cbs) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_session_callbacks_del(h2_cbs);
                    c.nghttp2_session_callbacks_set_on_begin_headers_callback(h2_cbs, h2_ops.h2OnBeginHeaders);
                    c.nghttp2_session_callbacks_set_on_header_callback(h2_cbs, h2_ops.h2OnHeader);
                    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(h2_cbs, h2_ops.h2OnDataChunk);
                    c.nghttp2_session_callbacks_set_on_frame_recv_callback(h2_cbs, h2_ops.h2OnFrameRecv);
                    c.nghttp2_session_callbacks_set_on_frame_send_callback(h2_cbs, h2_ops.h2OnFrameSend);
                    c.nghttp2_session_callbacks_set_on_stream_close_callback(h2_cbs, h2_ops.h2OnStreamClose);
                    c.nghttp2_session_callbacks_set_send_callback2(h2_cbs, h2_ops.h2SendCb);
                }
            }

            self.cfg = cfg;
            self.filter_ctx = filter_ctx;
            self.h2_opts = h2_opts;
            self.h2_cbs = h2_cbs;
            self.proxy_v2_mode = .off;
            self.stream_request_bodies = false;
            self.http1_streamed_body_deadline_delegated = false;
            self.http1_keep_alive = false;
            self.application_body_policy = null;
            self.stream_h2_at_headers = null;
            self.upload_notice = null;
            self.h2_early_rejections = 0;
            for (&self.h2_early_windows) |*window| window.* = .{};
            for (&self.h2_uploads) |*block| block.occupied = false;
            self.trusted_proxies.clear();
            @memset(&self.slot_hint, 0);
            for (&self.slots) |*slot| {
                slot.active = false;
                slot.mode = .http1;
                slot.conn_id = 0;
                slot.fd = core_io.poller.invalid_socket;
                slot.upstream = .{};
                slot.peer_addr = .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 };
                slot.proxy_v2_done = true;
                slot.proxy_v2_len = 0;
                slot.filter = .{};
                slot.handshake_done = false;
                slot.pending_close = false;
                slot.pending_close_conn_id = 0;
                slot.pending_close_reason = .app_closed;
                slot.pending_connected = false;
                slot.connected_now_ns = 0;
                slot.request_ready = false;
                slot.ready_raw_len = 0;
                slot.ready_now_ns = 0;
                slot.req_len = 0;
                slot.expected_req_len = null;
                slot.req_spans = null;
                slot.head_scanner.reset();
                slot.ws_frag_opcode = null;
                slot.ws_frag_len = 0;
                slot.ws_tx_frag_open = false;
                slot.request_dispatched = false;
                slot.http1_sequence = 0;
                slot.http1_extra_input = false;
                slot.http1_reuse = .disabled;
                slot.http1_keep_alive = false;
                slot.clearReqBodyStream();
                slot.backpressure_paused = false;
                slot.req_chunked = false;
                slot.clearReqBodyStream();
                slot.retained_for_drain = false;
                slot.tx_off = 0;
                slot.tx_len = 0;
                slot.body_stream = .none;
                slot.close_after_flush = false;
                slot.close_reason = .app_closed;
                slot.last_activity_ns = 0;
                slot.request_started_ns = null;
                slot.response_deadline_ns = null;
                if (comptime use_h2) {
                    slot.h2_sess = null;
                    slot.h2_cb_ctx = .{};
                    slot.initInactiveH2Streams();
                    slot.h2_stream_timeouts = 0;
                }
            }
            self.next_conn_id = 1;
            self.next_possible_collision = 0;
            self.rr_cursor = 0;
            self.in_flush = false;
            self.pending_work = false;
            self.active_conns = 0;
            self.accept_enabled = true;
            self.draining = false;
            self.handover_draining = false;
            self.upload_draining = false;
            self.ev_head = 0;
            self.ev_count = 0;
            self.events_dropped = 0;
            self.body_stream_errors = 0;
            self.accept_backoff_until_ns = 0;
            self.last_accept_error = null;
            self.invalid_listener_fd = core_io.poller.invalid_socket;
            self.invalid_listener_generation = 0;
        }

        pub fn lastAcceptError(self: *const Self) ?core_io.poller.AcceptError {
            return self.last_accept_error;
        }

        pub fn isListenerInvalid(self: *const Self) bool {
            return self.invalid_listener_fd != core_io.poller.invalid_socket or self.last_accept_error == .listener_invalid;
        }

        pub fn clearAcceptError(self: *Self) void {
            self.accept_backoff_until_ns = 0;
            self.last_accept_error = null;
            self.invalid_listener_fd = core_io.poller.invalid_socket;
            self.invalid_listener_generation = 0;
        }

        pub fn init(io: std.Io, cfg: ByteFilter.Config) !Self {
            assert(cfg.idle_timeout_ns > 0);
            assert(cfg.request_timeout_ns >= 0);
            assert(cfg.max_body_bytes <= req_buf_bytes);

            var filter_ctx = try ByteFilter.Context.init(io, cfg);
            errdefer filter_ctx.deinit();

            var h2_opts: H2OptionPtr = if (use_h2) null else {};
            var h2_cbs: H2CallbacksPtr = if (use_h2) null else {};
            if (comptime use_h2) {
                if (cfg.enable_h2) {
                    if (c.nghttp2_option_new(&h2_opts) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_option_del(h2_opts);
                    c.nghttp2_option_set_stream_reset_rate_limit(h2_opts, 50, 10);
                    c.nghttp2_option_set_max_continuations(h2_opts, 8);

                    if (c.nghttp2_session_callbacks_new(&h2_cbs) != 0) return error.H2InitFailed;
                    errdefer c.nghttp2_session_callbacks_del(h2_cbs);
                    c.nghttp2_session_callbacks_set_on_begin_headers_callback(h2_cbs, h2_ops.h2OnBeginHeaders);
                    c.nghttp2_session_callbacks_set_on_header_callback(h2_cbs, h2_ops.h2OnHeader);
                    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(h2_cbs, h2_ops.h2OnDataChunk);
                    c.nghttp2_session_callbacks_set_on_frame_recv_callback(h2_cbs, h2_ops.h2OnFrameRecv);
                    c.nghttp2_session_callbacks_set_on_frame_send_callback(h2_cbs, h2_ops.h2OnFrameSend);
                    c.nghttp2_session_callbacks_set_on_stream_close_callback(h2_cbs, h2_ops.h2OnStreamClose);
                    c.nghttp2_session_callbacks_set_send_callback2(h2_cbs, h2_ops.h2SendCb);
                }
            }

            return .{
                .cfg = cfg,
                .filter_ctx = filter_ctx,
                .h2_opts = h2_opts,
                .h2_cbs = h2_cbs,
            };
        }

        pub fn deinit(self: *Self) void {
            self.application_body_policy = null;
            self.stream_h2_at_headers = null;
            for (&self.slots) |*slot| {
                if (slot.active) {
                    self.releaseSlot(slot, false, .app_closed);
                }
                slot.pending_close = false;
                slot.pending_close_conn_id = 0;
            }
            if (comptime use_h2) {
                if (self.h2_cbs) |cbs| {
                    c.nghttp2_session_callbacks_del(cbs);
                    self.h2_cbs = null;
                }
                if (self.h2_opts) |opts| {
                    c.nghttp2_option_del(opts);
                    self.h2_opts = null;
                }
            }
            self.filter_ctx.deinit();
        }

        /// Configures pre-TLS PROXY protocol v2 parsing mode (`.off`, `.optional`, `.required`).
        pub fn setProxyV2Mode(self: *Self, mode: http_server.snapshot.ProxyV2Mode) void {
            self.proxy_v2_mode = mode;
        }

        /// HTTP/2 sessions capture this mode when negotiating their receive window.
        pub fn setStreamRequestBodies(self: *Self, enabled: bool) void {
            self.stream_request_bodies = enabled;
        }

        /// Call before accepting connections when the consumer enforces its own HTTP/1 body deadlines.
        /// The pump enforces the original read deadline until it queues the request event.
        pub fn delegateHttp1StreamedBodyDeadline(self: *Self) void {
            self.http1_streamed_body_deadline_delegated = true;
        }

        /// Keep HTTP/1 connections open between requests when the client asks for it. Off by
        /// default. Applies to `respondStream` and `dispatchApp`, and lets a full pump close its
        /// longest idle connection to accept a new one.
        pub fn setHttp1KeepAlive(self: *Self, enabled: bool) void {
            self.http1_keep_alive = enabled;
        }

        /// Install before negotiation. The selector borrows the wire method and target including query.
        pub fn setApplicationBodyPolicy(self: *Self, select: *const fn ([]const u8, []const u8) bool) void {
            self.application_body_policy = select;
            self.delegateHttp1StreamedBodyDeadline();
        }

        pub fn applicationRequestStartedNs(self: *const Self, ev: HttpRequestEvent) i64 {
            if (!self.isRequestLive(ev)) return ev.now_ns;
            const slot = &self.slots[ev.slot_idx];
            if (ev.stream_id > 0) return slot.findH2StreamConst(ev.stream_id).?.started_ns;
            return slot.request_started_ns orelse ev.now_ns;
        }

        /// Registers a trusted proxy IPv4 CIDR block permitted to supply pre-TLS PROXY v2 headers.
        pub fn allowTrustedProxyIpv4(
            self: *Self,
            net_ip: [4]u8,
            prefix_len: u8,
        ) error{ InvalidPrefixLength, TooManyEntries }!void {
            try self.trusted_proxies.allowIpv4(net_ip, prefix_len);
        }

        pub fn clearTrustedProxies(self: *Self) void {
            self.trusted_proxies.clear();
        }

        pub fn isTrustedProxyPeer(self: *const Self, peer_addr: core_io.Address) bool {
            // A native IPv6 peer cannot match an IPv4 CIDR via 0.0.0.0.
            if (peer_addr.ip_v6 != null and !peer_addr.isLoopback()) return false;
            return self.trusted_proxies.isTrusted(.{
                .inet4 = .{
                    .src_ip = peer_addr.ip_v4,
                    .dst_ip = .{ 0, 0, 0, 0 },
                    .src_port = peer_addr.port,
                    .dst_port = 0,
                },
            });
        }

        pub fn activeCount(self: *const Self) u32 {
            return self.active_conns;
        }

        /// Returns the latest non-expired handshake deadline for pending
        /// HTTP/1.1 WebSocket tunnel upgrades so shutdown drain preserves them.
        pub fn latestPendingUpgradeDeadline(self: *const Self, now_ns: i96) i96 {
            var latest = now_ns;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .http1 or !core_io.poller.isValid(slot.upstream.fd)) continue;
                if (slot.upstream.deadline_ns > latest) latest = slot.upstream.deadline_ns;
            }
            return latest;
        }

        /// The connection that has waited longest for its next request, if any.
        pub fn oldestIdleHttp1(self: *Self) ?*ConnSlot {
            var oldest: ?*ConnSlot = null;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .http1 or slot.http1_sequence == 0 or slot.req_len != 0 or
                    slot.hasPendingH1Request() or slot.hasPendingTx()) continue;
                if (oldest == null or slot.last_activity_ns < oldest.?.last_activity_ns) oldest = slot;
            }
            return oldest;
        }

        pub fn stopAccepting(self: *Self) void {
            self.accept_enabled = false;
        }

        /// Revisit on each handover tick until the owner's deadline. A connection
        /// accepted before the cutover still gets its first request, including
        /// when its TLS handshake was incomplete. Upgrades retain both directions.
        pub fn advanceHandoverDrain(self: *Self) void {
            self.stopAccepting();
            self.handover_draining = true;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.close_after_flush) continue;
                if (slot.mode == .http1) {
                    if (slot.http1_sequence == 0 or slot.req_len != 0 or slot.hasPendingH1Request() or slot.hasPendingTx()) continue;
                    self.releaseSlot(slot, true, .app_closed);
                    continue;
                }
                if (comptime use_h2) {
                    if (slot.mode != .http2 or slot.hasAnyActiveH2Stream()) continue;
                    const last = slot.h2_cb_ctx.last_accepted_stream_id;
                    if (last == 0) continue;
                    const session = slot.h2_sess orelse continue;
                    // Keep WINDOW_UPDATE and upload reads enabled until the final
                    // accepted response has been serialized ahead of GOAWAY.
                    if (c.nghttp2_submit_goaway(session, c.NGHTTP2_FLAG_NONE, last, c.NGHTTP2_NO_ERROR, null, 0) != 0) {
                        self.releaseSlot(slot, true, .tls_error);
                        continue;
                    }
                    slot.close_after_flush = true;
                    slot.close_reason = .app_closed;
                    h2_ops.flushH2Tx(self, slot);
                }
            }
        }

        /// Stop new requests while dispatched uploads still need inbound data.
        /// Revisit on each drain tick: an HTTP/2 session closes once its
        /// queued bytes flush and no admitted stream needs reads or credit.
        pub fn beginUploadDrain(self: *Self) void {
            self.stopAccepting();
            const first = !self.upload_draining;
            self.upload_draining = true;
            for (&self.slots) |*slot| {
                if (!slot.active) continue;
                if (slot.mode == .http1) {
                    if (first and !slot.hasPendingH1Request()) self.drainSlot(slot);
                } else if (use_h2 and slot.mode == .http2) {
                    if (first) self.refuseIncompleteH2(slot);
                    if (slot.active and !slot.close_after_flush and !slot.hasDispatchedH2Stream()) self.drainSlot(slot);
                }
            }
        }

        fn refuseIncompleteH2(self: *Self, slot: *ConnSlot) void {
            var reset_any = false;
            for (&slot.h2_streams) |*st| {
                if (!st.active or st.request_dispatched or st.request_ready) continue;
                if (slot.h2_sess) |hs| {
                    _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, st.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    reset_any = true;
                }
                h2_ops.discardEarly(self, slot, st.stream_id);
                st.reset();
            }
            if (reset_any) h2_ops.flushH2Tx(self, slot);
        }

        /// Stops accepting new connections and closes idle slots that have no in-flight
        /// request or pending response bytes, while allowing partially received HTTP/1.1
        /// requests and active responses to finish within the drain window.
        pub fn beginDrain(self: *Self) void {
            self.accept_enabled = false;
            self.draining = true;
            for (&self.slots) |*slot| {
                if (!slot.active) continue;
                if (comptime use_h2) {
                    if (slot.mode == .http2) {
                        self.refuseIncompleteH2(slot);
                        if (!slot.active) continue;
                    }
                }
                self.drainSlot(slot);
            }
        }

        fn drainSlot(self: *Self, slot: *ConnSlot) void {
            slot.retained_for_drain = (slot.mode == .http1 and !slot.peer_read_eof and !slot.hasPendingH1Request() and slot.req_len > 0);
            const has_in_flight = slot.hasPendingH1Request() or slot.retained_for_drain or slot.hasDispatchedH2Stream();
            if (!has_in_flight and !slot.hasPendingTx()) {
                self.releaseSlot(slot, true, if (slot.close_after_flush) slot.close_reason else .app_closed);
            } else if (!slot.close_after_flush) {
                slot.close_after_flush = true;
                slot.close_reason = .app_closed;
            }
        }

        /// Zero-downtime PEM hot-swap (available when `ByteFilter.Context` supports `reloadPemFiles`).
        pub fn reloadPemFiles(
            self: *Self,
            io: std.Io,
            cacert_pem_path: ?[]const u8,
            cert_pem_path: []const u8,
            key_pem_path: []const u8,
        ) !u64 {
            return self.filter_ctx.reloadPemFiles(io, cacert_pem_path, cert_pem_path, key_pem_path);
        }

        /// Zero-downtime ephemeral leaf rotation (available when `ByteFilter.Context` supports `rotateEphemeralLeaf`).
        pub fn rotateEphemeralLeaf(self: *Self, cn: [:0]const u8, san: [:0]const u8, serial: c_long) !u64 {
            return self.filter_ctx.rotateEphemeralLeaf(cn, san, serial);
        }

        pub fn certGeneration(self: *const Self) u64 {
            if (@hasField(ByteFilter.Context, "cert_generation")) {
                return self.filter_ctx.cert_generation;
            }
            return 0;
        }

        /// Extracts verified mTLS client certificate identity (`PeerCert`) for `conn_id`
        /// into caller-owned `cn_buf` and `san_buf` when `ByteFilter.ConnState` supports TLS peer verification.
        pub fn extractPeerCert(self: *const Self, conn_id: ConnId, cn_buf: []u8, san_buf: []u8) ?tls.PeerCert {
            if (comptime !@hasDecl(ByteFilter.ConnState, "extractPeerCert")) return null;
            const idx = self.findSlotIndex(conn_id) orelse return null;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return null;
            return slot.filter.extractPeerCert(cn_buf, san_buf);
        }

        /// Extracts the verified client certificate for `conn_id`, keeping its
        /// identity when a name does not fit `cn_buf` or `san_buf`. Null when
        /// `ByteFilter.ConnState` has no TLS peer verification.
        pub fn extractVerifiedPeer(self: *const Self, conn_id: ConnId, cn_buf: []u8, san_buf: []u8) ?http_server.tls_filter.VerifiedPeer {
            if (comptime !@hasDecl(ByteFilter.ConnState, "extractVerifiedPeer")) return null;
            const idx = self.findSlotIndex(conn_id) orelse return null;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return null;
            return slot.filter.extractVerifiedPeer(cn_buf, san_buf);
        }

        /// TLS NamedGroup after handshake. No value for plaintext, stale IDs
        /// or handshakes without a negotiated group.
        pub fn negotiatedGroupId(self: *const Self, conn_id: ConnId) ?u16 {
            if (comptime !@hasDecl(ByteFilter.ConnState, "negotiatedGroupId")) return null;
            const slot = &self.slots[self.findSlotIndex(conn_id) orelse return null];
            if (!slot.handshake_done) return null;
            return slot.filter.negotiatedGroupId();
        }

        /// Kernel peer before any PROXY header rewrites.
        pub fn transportIsLoopback(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            return self.slots[idx].transport_is_loopback;
        }

        /// Local control requires a local transport and an identified local client.
        pub fn isLocalControlPeer(self: *const Self, conn_id: ConnId) bool {
            const idx = self.findSlotIndex(conn_id) orelse return false;
            const slot = &self.slots[idx];
            return slot.proxy_v2_done and slot.transport_is_loopback and slot.client_is_loopback;
        }

        pub fn peerAddress(self: *const Self, conn_id: ConnId) ?core_io.Address {
            const idx = self.findSlotIndex(conn_id) orelse return null;
            return self.slots[idx].peer_addr;
        }

        pub fn hasEventCapacity(self: *const Self, needed: u32) bool {
            return (max_events - self.ev_count) >= needed;
        }

        pub fn pollEvent(self: *Self) ?StreamPumpEvent {
            self.flushPendingEvents();
            if (self.ev_count == 0) return null;
            const ev = self.events[self.ev_head];
            self.ev_head = (self.ev_head + 1) % max_events;
            self.ev_count -= 1;
            self.flushPendingEvents();
            return ev;
        }

        /// Borrow through the current dispatch or synchronous enqueue only.
        /// Store the event, never this view, across an event-loop turn.
        pub fn requestView(self: *const Self, ev: HttpRequestEvent) ?RequestView {
            if (!self.isRequestLive(ev)) return null;
            const slot = &self.slots[ev.slot_idx];
            if (ev.stream_id > 0) {
                const st = slot.findH2StreamConst(ev.stream_id) orelse return null;
                if (st.body_started or st.body_aborted or st.body_err or !st.request_dispatched or
                    ev.body_streaming != st.body_streaming or ev.raw_len != st.raw_req_len) return null;
                return st.view();
            }
            if (!slot.request_dispatched or slot.req_head_consumed or slot.req_body_started or
                ev.body_streaming != slot.req_body_streaming or ev.raw_len != slot.ready_raw_len or
                ev.raw_len > slot.req_len) return null;
            const spans = &(slot.req_spans orelse return null);
            if (spans.body_offset > ev.raw_len) return null;
            const raw = slot.req_buf[0..ev.raw_len];
            return RequestView.fromHead(spans.materialize(raw), raw);
        }

        /// Compatibility boundary. The first H2 call fills the reserved delimiters
        /// in stream storage. Reborrow a view after calling this method.
        pub fn requestBytes(self: *Self, ev: HttpRequestEvent) ?[]const u8 {
            if (ev.slot_idx >= max_conns) return null;
            const slot = &self.slots[ev.slot_idx];
            if (!slot.active or slot.conn_id != ev.conn_id) return null;
            if (ev.stream_id > 0) {
                const st = slot.findH2Stream(ev.stream_id) orelse return null;
                if (!st.request_dispatched or ev.body_streaming != st.body_streaming or ev.raw_len != st.raw_req_len) return null;
                return st.compatibilityBytes();
            }
            if (slot.http1_sequence != ev.http1_sequence or slot.req_head_consumed) return null;
            if (ev.raw_len > slot.req_buf.len) return null;
            return slot.req_buf[0..ev.raw_len];
        }

        pub fn isRequestLive(self: *const Self, ev: HttpRequestEvent) bool {
            if (ev.slot_idx >= max_conns) return false;
            const slot = &self.slots[ev.slot_idx];
            if (!slot.active or slot.conn_id != ev.conn_id) return false;
            if (ev.stream_id > 0) {
                return slot.findH2StreamConst(ev.stream_id) != null;
            }
            return slot.http1_sequence == ev.http1_sequence;
        }

        /// Queued requests already carry the slot and request generation.
        /// Reject stale events before refreshing any connection's deadline.
        pub fn touchRequestIfLive(self: *Self, ev: HttpRequestEvent, now_ns: i64) bool {
            if (!self.isRequestLive(ev)) return false;
            const slot = &self.slots[ev.slot_idx];
            slot.last_activity_ns = @max(slot.last_activity_ns, now_ns);
            return true;
        }

        pub fn tryPushEvent(self: *Self, ev: StreamPumpEvent) bool {
            if (self.ev_count >= max_events) return false;
            const tail = (self.ev_head + self.ev_count) % max_events;
            self.events[tail] = ev;
            self.ev_count += 1;
            return true;
        }

        pub fn pushEvent(self: *Self, ev: StreamPumpEvent) void {
            if (!self.tryPushEvent(ev)) {
                self.events_dropped += 1;
            }
        }

        /// Pair every deferred event or paused reader with a future flush.
        /// The event ring itself does not require a slot scan.
        pub fn markPending(self: *Self, flag: *bool) void {
            flag.* = true;
            self.pending_work = true;
        }

        pub fn flushPendingEvents(self: *Self) void {
            if (!self.pending_work or self.in_flush or self.ev_count == max_events) return;
            self.in_flush = true;
            defer self.in_flush = false;

            var made_progress = true;
            while (made_progress and self.ev_count < max_events) {
                made_progress = false;
                const start: usize = self.rr_cursor;
                for (0..max_conns) |offset| {
                    if (self.ev_count >= max_events) break;
                    const idx: usize = (start + offset) % max_conns;
                    const slot = &self.slots[idx];

                    if (slot.pending_close) {
                        const cid = slot.pending_close_conn_id;
                        const reason = slot.pending_close_reason;
                        slot.pending_close = false;
                        slot.pending_close_conn_id = 0;
                        const pushed = self.tryPushEvent(.{ .closed = .{ .conn_id = cid, .reason = reason } });
                        assert(pushed);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        made_progress = true;
                        if (self.ev_count >= max_events) break;
                    }

                    if (!slot.active) continue;

                    if (slot.pending_connected) {
                        slot.pending_connected = false;
                        const pushed = self.tryPushEvent(.{ .connected = .{
                            .conn_id = slot.conn_id,
                            .now_ns = slot.connected_now_ns,
                        } });
                        assert(pushed);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        made_progress = true;
                        if (self.ev_count >= max_events) break;
                    }

                    if (slot.mode == .http1 and slot.request_ready and !slot.request_dispatched) {
                        slot.request_ready = false;
                        slot.request_dispatched = true;
                        const pushed = self.tryPushEvent(.{ .http_request = .{
                            .conn_id = slot.conn_id,
                            .http1_sequence = slot.http1_sequence,
                            .slot_idx = @intCast(idx),
                            .raw_len = slot.ready_raw_len,
                            .now_ns = slot.ready_now_ns,
                            .peer_addr = slot.peer_addr,
                            .body_streaming = slot.req_body_streaming,
                            .content_length = slot.req_body_content_length,
                        } });
                        assert(pushed);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        made_progress = true;
                        if (self.ev_count >= max_events) break;
                    }

                    if (comptime use_h2) {
                        if (slot.mode == .http2) {
                            for (&slot.h2_streams) |*st| {
                                if (self.ev_count >= max_events) break;
                                if (st.active and st.request_ready and !st.request_dispatched) {
                                    st.request_ready = false;
                                    st.request_dispatched = true;
                                    const pushed = self.tryPushEvent(.{ .http_request = .{
                                        .conn_id = slot.conn_id,
                                        .slot_idx = @intCast(idx),
                                        .stream_id = st.stream_id,
                                        .raw_len = st.raw_req_len,
                                        .now_ns = st.ready_now_ns,
                                        .peer_addr = slot.peer_addr,
                                        .body_streaming = st.body_streaming,
                                        .content_length = st.content_length_hdr,
                                    } });
                                    assert(pushed);
                                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                                    made_progress = true;
                                }
                            }
                        }
                    }
                }

                if (!made_progress and self.ev_count < max_events) {
                    // Only a complete, quiet pass proves no events are staged.
                    // Clear before calling stepSlot so reentrant marks survive.
                    self.pending_work = false;
                    const before_ev = self.ev_count;
                    var any_slot_progressed = false;
                    for (0..max_conns) |offset| {
                        if (self.ev_count >= max_events) break;
                        const idx: usize = (start + offset) % max_conns;
                        const slot = &self.slots[idx];
                        if (!slot.active or !slot.backpressure_paused) continue;
                        defer if (slot.active and slot.backpressure_paused) {
                            self.pending_work = true;
                        };
                        if (!slot.proxy_v2_done) continue;
                        if (slot.mode == .http1 and slot.hasPendingH1Request() and !(slot.req_body_streaming and !slot.req_body_eof and !slot.req_body_err and slot.req_len < slot.req_buf.len)) continue;
                        if (comptime use_h2) {
                            if (slot.mode == .http2 and slot.hasReadyH2Stream()) continue;
                        }
                        slot.backpressure_paused = false;
                        const slot_before_ev = self.ev_count;
                        const slot_before_req_len = slot.req_len;
                        io_ops.stepSlot(self, idx, slot.last_activity_ns);
                        if (self.ev_count > slot_before_ev) {
                            self.rr_cursor = @intCast((idx + 1) % max_conns);
                        } else if (slot.req_len != slot_before_req_len and slot.backpressure_paused) {
                            any_slot_progressed = true;
                        }
                    }
                    if (self.ev_count > before_ev or any_slot_progressed) {
                        made_progress = true;
                    }
                    if (self.ev_count == max_events) self.pending_work = true;
                }
            }
        }

        pub fn findSlotIndex(self: *const Self, conn_id: ConnId) ?usize {
            const hint = self.slot_hint[conn_id % max_conns];
            const candidate = &self.slots[hint];
            if (candidate.active and candidate.conn_id == conn_id) return hint;
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.active and slot.conn_id == conn_id) return idx;
            }
            return null;
        }

        pub fn releaseSlot(self: *Self, slot: *ConnSlot, emit_event: bool, reason: CloseReason) void {
            if (!slot.active) return;
            const cid = slot.conn_id;
            var bs = slot.body_stream;
            if (self.upload_notice) |*notice| {
                // A bodyless upload stays with its driver until answered.
                if (slot.request_dispatched and (slot.req_body_streaming or bs == .none)) notice.ended = true;
                if ((reason == .idle_timeout or reason == .request_timeout) and
                    (slot.request_dispatched or slot.hasDispatchedH2Stream()))
                    notice.markTimeout(self, cid);
            }
            slot.body_stream = .none;
            slot.active = false;
            if (self.active_conns > 0) self.active_conns -= 1;
            if (comptime use_h2) {
                if (slot.h2_sess) |hs| {
                    c.nghttp2_session_del(hs);
                    slot.h2_sess = null;
                }
                for (&slot.h2_streams) |*st| {
                    if (!st.active) continue;
                    if (self.upload_notice) |*notice| {
                        if (st.request_dispatched and (st.body_streaming or !st.response_submitted)) notice.ended = true;
                    }
                    st.reset();
                }
                h2_ops.releaseEarly(self, slot);
                slot.h2_stream_timeouts = 0;
            }
            slot.upstream.close();
            slot.filter.deinit();
            if (core_io.poller.isValid(slot.fd)) {
                core_io.poller.closeSocket(slot.fd);
                slot.fd = core_io.poller.invalid_socket;
                self.accept_backoff_until_ns = 0;
            }
            std.crypto.secureZero(u8, &slot.req_buf);
            std.crypto.secureZero(u8, &slot.proxy_v2_buf);
            std.crypto.secureZero(u8, &slot.ws_frag_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_spans = null;
            slot.head_scanner.reset();
            slot.ws_frag_opcode = null;
            slot.ws_frag_len = 0;
            slot.ws_tx_frag_open = false;
            slot.req_chunked = false;
            slot.clearReqBodyStream();
            slot.proxy_v2_done = true;
            slot.proxy_v2_len = 0;
            slot.tx_off = 0;
            slot.tx_len = 0;
            slot.mode = .http1;
            const had_pending_connected = slot.pending_connected;
            slot.handshake_done = false;
            slot.pending_connected = false;
            slot.connected_now_ns = 0;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.ready_now_ns = 0;
            slot.request_dispatched = false;
            slot.request_started_ns = null;
            slot.backpressure_paused = false;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.peer_read_eof = false;
            bs.clear();

            if (emit_event and !had_pending_connected) {
                if (!slot.pending_close and self.tryPushEvent(.{ .closed = .{ .conn_id = cid, .reason = reason } })) {
                    // Emitted immediately.
                } else if (!slot.pending_close) {
                    self.markPending(&slot.pending_close);
                    slot.pending_close_conn_id = cid;
                    slot.pending_close_reason = reason;
                } else {
                    self.events_dropped += 1;
                }
            }
        }

        // Within one pass through the ID space, new connections only take
        // IDs behind the cursor. Scan at wrap and at the next possible live
        // ID from a prior pass. Zero means no such ID remains this pass.
        fn allocateConnId(self: *Self) ConnId {
            while (self.next_conn_id == self.next_possible_collision) {
                var nearest: ConnId = 0;
                for (&self.slots) |*slot| {
                    const id = if (slot.active) slot.conn_id else if (slot.pending_close) slot.pending_close_conn_id else continue;
                    if (id >= self.next_conn_id and (nearest == 0 or id < nearest)) nearest = id;
                }
                // A released slot can still have a request or close notification
                // in the ring. Its identity must survive until delivery.
                for (0..self.ev_count) |offset| {
                    const id = switch (self.events[(self.ev_head + offset) % max_events]) {
                        inline else => |event| event.conn_id,
                    };
                    if (id >= self.next_conn_id and (nearest == 0 or id < nearest)) nearest = id;
                }
                if (nearest != self.next_conn_id) {
                    self.next_possible_collision = nearest;
                    break;
                }
                self.next_conn_id = nextNonzeroId(nearest);
                self.next_possible_collision = self.next_conn_id;
            }
            const id = self.next_conn_id;
            self.next_conn_id = nextNonzeroId(id);
            if (self.next_conn_id == 1) self.next_possible_collision = 1;
            return id;
        }

        fn nextNonzeroId(id: ConnId) ConnId {
            return if (id == std.math.maxInt(ConnId)) 1 else id + 1;
        }

        /// Opens a new sans-IO / `SimNet` connection slot (`fd = invalid_socket`).
        pub fn openConn(self: *Self, now_ns: i64) !ConnId {
            return self.openConnWithFdAndPeer(core_io.poller.invalid_socket, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, now_ns);
        }

        /// Opens a new sans-IO / `SimNet` connection slot with an explicit peer address.
        pub fn openConnWithPeer(self: *Self, peer_addr: core_io.Address, now_ns: i64) !ConnId {
            return self.openConnWithFdAndPeer(core_io.poller.invalid_socket, peer_addr, now_ns);
        }

        pub fn openConnWithFdAndPeer(self: *Self, fd: core_io.poller.SocketHandle, peer_addr: core_io.Address, now_ns: i64) !ConnId {
            const peer_trusted = self.isTrustedProxyPeer(peer_addr);
            if (self.proxy_v2_mode.requiredHeader() and !peer_trusted) {
                return error.UntrustedProxyPeer;
            }
            self.flushPendingEvents();
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.active or slot.pending_close) continue;

                const filter_state = try ByteFilter.ConnState.init(&self.filter_ctx);

                const cid = self.allocateConnId();
                slot.* = .{
                    .active = true,
                    .mode = .http1,
                    .conn_id = cid,
                    .fd = fd,
                    .transport_is_loopback = peer_addr.isLoopback(),
                    .client_is_loopback = peer_addr.isLoopback(),
                    .peer_addr = peer_addr,
                    .proxy_v2_done = (self.proxy_v2_mode == .off) or (self.proxy_v2_mode == .optional and !peer_trusted),
                    .proxy_v2_len = 0,
                    .filter = filter_state,
                    .connected_now_ns = now_ns,
                    .last_activity_ns = now_ns,
                    .h2_streams = undefined,
                };
                slot.initInactiveH2Streams();
                self.active_conns += 1;
                self.slot_hint[cid % max_conns] = @intCast(idx);
                self.markPending(&slot.pending_connected);
                self.flushPendingEvents();
                return cid;
            }
            return error.ConnectionPoolFull;
        }

        /// Refreshes a connection's idle activity timestamp (e.g., when queuing an async proxy response).
        pub fn touchConn(self: *Self, conn_id: ConnId, now_ns: i64) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            const slot = &self.slots[idx];
            if (now_ns > slot.last_activity_ns) slot.last_activity_ns = now_ns;
        }

        /// Makes `tick` close an HTTP/1 connection whose current response is not fully sent by
        /// `deadline_ns`. Call it before the response is finished.
        pub fn setResponseDeadline(self: *Self, conn_id: ConnId, deadline_ns: i64) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            self.slots[idx].response_deadline_ns = deadline_ns;
        }

        pub fn closeConn(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            self.releaseSlot(&self.slots[idx], true, .app_closed);
        }

        /// Feeds raw wire bytes (plaintext for `PassThroughFilter`, TLS ciphertext for `Tls13BioFilter`,
        /// preceded by the configured PROXY header when `proxy_v2_mode != .off`).
        pub fn feedCiphertext(self: *Self, conn_id: ConnId, ciphertext: []const u8, now_ns: i64) !usize {
            return self.feedRaw(conn_id, ciphertext, now_ns);
        }

        /// Drains outbound wire bytes into caller-owned `out_buf` (for sans-IO / `SimNet`).
        pub fn drainCiphertext(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            return self.drainRaw(conn_id, out_buf);
        }

        pub fn respond(self: *Self, conn_id: ConnId, resp: *const http_server.Response) !void {
            _ = try io_ops.respondHttp1WithStatus(self, conn_id, resp);
        }

        pub fn respondStream(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) !void {
            _ = try self.respondStreamWithStatus(conn_id, stream_id, resp);
        }

        /// Returns the HTTP status handed to the transport, including a formatting fallback.
        pub fn respondStreamWithStatus(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) !u16 {
            if (stream_id <= 0) return io_ops.respondHttp1WithStatus(self, conn_id, resp);
            return h2_ops.submitH2ResponseWithStatus(self, conn_id, stream_id, resp, true);
        }

        pub fn dispatchApp(
            self: *Self,
            comptime AppType: type,
            app: *AppType,
            app_ctx: ?*anyopaque,
            ev: HttpRequestEvent,
            scratch: []u8,
        ) !void {
            defer std.crypto.secureZero(u8, scratch);
            const raw = self.requestBytes(ev) orelse return error.UnknownConn;

            var peer_cn_buf: [128]u8 = undefined;
            var peer_san_buf: [256]u8 = undefined;
            const maybe_peer_cert = self.extractPeerCert(ev.conn_id, &peer_cn_buf, &peer_san_buf);
            const peer_cert_ptr: ?*const tls.PeerCert = if (maybe_peer_cert) |*pc| pc else null;

            const resp = app.dispatchRawWithContext(raw, peer_cert_ptr, ev.now_ns, app_ctx, scratch);
            if (resp.body == .slice) {
                const body_slice = resp.body.slice;
                if (body_slice.len > 0 and scratch.len > 0) {
                    const ptr_val = @intFromPtr(body_slice.ptr);
                    const scr_start = @intFromPtr(scratch.ptr);
                    const scr_end = scr_start + scratch.len;
                    const max_inline: usize = if (ev.stream_id > 0) h2_resp_buf_bytes else 8192;
                    if (ptr_val >= scr_start and ptr_val < scr_end and body_slice.len > max_inline) {
                        const err_resp = http_server.Response{
                            .status = 500,
                            .body = .{ .slice = "response exceeds inline scratch buffer" },
                        };
                        _ = self.respondStream(ev.conn_id, ev.stream_id, &err_resp) catch {};
                        return error.BufferTooSmall;
                    }
                }
            }
            try self.respondStream(ev.conn_id, ev.stream_id, &resp);
        }

        pub fn tick(self: *Self, now_ns: i64) u32 {
            self.flushPendingEvents();
            var evicted: u32 = 0;
            const start: usize = self.rr_cursor;
            for (0..max_conns) |offset| {
                const idx: usize = (start + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active) continue;
                if (core_io.poller.isValid(slot.upstream.fd) and slot.mode == .http1) {
                    if (now_ns >= slot.upstream.deadline_ns) {
                        slot.last_activity_ns = now_ns;
                        tunnel_ops.timeout(self, slot);
                    }
                    continue;
                }
                const idle_ns = if (slot.mode == .ws_tunnel) slot.upstream.tunnel_idle_ns else self.cfg.idle_timeout_ns;
                if (now_ns - slot.last_activity_ns >= idle_ns) {
                    self.releaseSlot(slot, true, .idle_timeout);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                    evicted += 1;
                    continue;
                }
                if (slot.response_deadline_ns) |deadline_ns| {
                    if (now_ns >= deadline_ns) {
                        self.releaseSlot(slot, true, .request_timeout);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        evicted += 1;
                        continue;
                    }
                }
                // Control traffic must not keep a handshake reservation forever.
                if (comptime use_h2) {
                    const ctx = &slot.h2_cb_ctx;
                    const request_limit = if (self.cfg.request_timeout_ns > 0) self.cfg.request_timeout_ns else h2_early_ack_timeout_ns;
                    const budget = @min(h2_early_ack_timeout_ns, self.cfg.idle_timeout_ns, request_limit);
                    if (ctx.early_index != null and !ctx.window_acknowledged and now_ns -| ctx.early_reserved_ns >= budget) {
                        self.releaseSlot(slot, true, .request_timeout);
                        self.rr_cursor = @intCast((idx + 1) % max_conns);
                        evicted += 1;
                        continue;
                    }
                }
                if (self.cfg.request_timeout_ns > 0) {
                    if (!slot.handshake_done) {
                        if ((now_ns -| slot.connected_now_ns) >= self.cfg.request_timeout_ns) {
                            self.releaseSlot(slot, true, .request_timeout);
                            self.rr_cursor = @intCast((idx + 1) % max_conns);
                            evicted += 1;
                            continue;
                        }
                    } else if (slot.mode == .http1) {
                        if (slot.request_started_ns) |started_ns| {
                            const reading_stream = slot.req_body_streaming and !slot.req_body_eof and
                                !slot.req_body_err and slot.body_stream == .none and
                                (!slot.request_dispatched or !self.http1_streamed_body_deadline_delegated);
                            if ((!slot.hasPendingH1Request() or reading_stream) and (now_ns -| started_ns) >= self.cfg.request_timeout_ns) {
                                self.releaseSlot(slot, true, .request_timeout);
                                self.rr_cursor = @intCast((idx + 1) % max_conns);
                                evicted += 1;
                                continue;
                            }
                        }
                    } else if (comptime use_h2) {
                        if (slot.mode == .http2) {
                            // Output can resume on a later tick without any new input.
                            slot.h2_cb_ctx.now_ns = now_ns;
                            if (slot.request_started_ns) |hdr_started_ns| {
                                if ((now_ns -| hdr_started_ns) >= self.cfg.request_timeout_ns) {
                                    self.releaseSlot(slot, true, .request_timeout);
                                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                                    evicted += 1;
                                    continue;
                                }
                            }
                            var close_conn_for_incomplete_headers = false;
                            var reset_any = false;
                            if (slot.h2_stream_timeouts >= h2_stream_timeouts_max) {
                                close_conn_for_incomplete_headers = true;
                            } else for (&slot.h2_streams) |*st| {
                                if (!st.active) continue;
                                if (st.rst_submitted) {
                                    if ((now_ns -| st.started_ns) >= self.cfg.request_timeout_ns) {
                                        close_conn_for_incomplete_headers = true;
                                        break;
                                    }
                                    continue;
                                }
                                if (st.request_ready or st.request_dispatched) continue;
                                if ((now_ns -| st.started_ns) >= self.cfg.request_timeout_ns) {
                                    if (!st.headers_done) {
                                        close_conn_for_incomplete_headers = true;
                                        break;
                                    }
                                    slot.h2_stream_timeouts +|= 1;
                                    if (slot.h2_stream_timeouts >= h2_stream_timeouts_max) {
                                        close_conn_for_incomplete_headers = true;
                                        break;
                                    }
                                    if (slot.h2_sess) |hs| {
                                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, st.stream_id, c.NGHTTP2_CANCEL);
                                    }
                                    st.rst_submitted = true;
                                    st.started_ns = now_ns;
                                    reset_any = true;
                                }
                            }
                            if (close_conn_for_incomplete_headers) {
                                self.releaseSlot(slot, true, .request_timeout);
                                self.rr_cursor = @intCast((idx + 1) % max_conns);
                                evicted += 1;
                                continue;
                            }
                            if (reset_any) {
                                h2_ops.flushH2Tx(self, slot);
                            }
                        }
                    }
                }
            }
            return evicted;
        }

        pub fn feedRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            return io_ops.feedRaw(self, conn_id, wire_bytes, now_ns);
        }

        pub fn drainRaw(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            return io_ops.drainRaw(self, conn_id, out_buf);
        }

        pub fn respondRawOwned(self: *Self, conn_id: ConnId, raw: []const u8, ctx: *anyopaque, release: *const fn (*anyopaque) void) !void {
            return io_ops.respondRawOwned(self, conn_id, raw, ctx, release);
        }

        /// `respondRawOwned` for a connection that stays open. Check `canKeepAliveHttp1` first.
        /// `raw` must hold exactly one response, framed for the current request.
        pub fn respondRawOwnedKeepAlive(self: *Self, conn_id: ConnId, raw: []const u8, ctx: *anyopaque, release: *const fn (*anyopaque) void) !void {
            if (!self.canReuseHttp1(conn_id)) return error.InvalidStreamState;
            return io_ops.respondRawOwnedKeepAlive(self, conn_id, raw, ctx, release);
        }

        pub fn beginPushResponseHead(self: *Self, conn_id: ConnId, raw_head: []const u8, chunked: bool, bodyless: bool) !void {
            return io_ops.beginPushResponseHead(self, conn_id, raw_head, chunked, bodyless);
        }

        /// Transport eligibility only. The caller must also check request and response persistence semantics.
        pub fn canReuseHttp1(self: *const Self, conn_id: ConnId) bool {
            if (comptime !@hasDecl(ByteFilter.ConnState, "writePlainPartial")) return false;
            const idx = self.findSlotIndex(conn_id) orelse return false;
            const slot = &self.slots[idx];
            if (self.draining or self.upload_draining or self.handover_draining or !slot.handshake_done or slot.mode != .http1 or !slot.request_dispatched or
                slot.close_after_flush or slot.peer_read_eof or slot.retained_for_drain or slot.http1_extra_input or
                slot.http1_sequence == std.math.maxInt(u16) or slot.http1_reuse != .disabled or
                slot.body_stream != .none or slot.req_body_err) return false;
            if (slot.req_body_streaming) return slot.req_body_eof and slot.req_body_off == slot.req_len;
            return slot.expected_req_len == slot.req_len and slot.ready_raw_len == slot.req_len;
        }

        /// Whether the connection can stay open after an exactly framed response to its current
        /// request: the client asked for it, `setHttp1KeepAlive` allows it and the request was
        /// read completely.
        pub fn canKeepAliveHttp1(self: *const Self, conn_id: ConnId) bool {
            if (!self.http1_keep_alive or !self.canReuseHttp1(conn_id)) return false;
            return self.slots[self.findSlotIndex(conn_id).?].http1_keep_alive;
        }

        /// A reusable push, including a bodyless one, must be finished or aborted by the producer.
        pub fn beginReusablePushResponseHead(self: *Self, conn_id: ConnId, raw_head: []const u8, chunked: bool, bodyless: bool) !void {
            if (!self.canReuseHttp1(conn_id)) return error.InvalidStreamState;
            return io_ops.beginReusablePushResponseHead(self, conn_id, raw_head, chunked, bodyless);
        }

        pub fn beginPushH2Response(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response, bodyless: bool) !void {
            return h2_ops.beginPushH2Response(self, conn_id, stream_id, resp, bodyless);
        }

        pub fn canPushResponse(self: *const Self, conn_id: ConnId, stream_id: i32) bool {
            if (stream_id > 0) return h2_ops.canPushResponseH2(self, conn_id, stream_id);
            return io_ops.canPushResponseHttp1(self, conn_id);
        }

        pub fn pushResponseBytes(self: *Self, conn_id: ConnId, stream_id: i32, data: []const u8) !usize {
            if (stream_id > 0) return h2_ops.pushResponseBytesH2(self, conn_id, stream_id, data);
            return io_ops.pushResponseBytesHttp1(self, conn_id, data);
        }

        pub fn finishPushResponse(self: *Self, conn_id: ConnId, stream_id: i32) !void {
            if (stream_id > 0) return h2_ops.finishPushResponseH2(self, conn_id, stream_id);
            return io_ops.finishPushResponseHttp1(self, conn_id);
        }

        pub fn finishPushResponseWithTrailers(self: *Self, conn_id: ConnId, stream_id: i32, raw_trailers: []const u8) !void {
            if (stream_id > 0) return h2_ops.finishPushResponseWithTrailersH2(self, conn_id, stream_id, raw_trailers);
            return io_ops.finishPushResponseWithTrailersHttp1(self, conn_id, raw_trailers);
        }

        pub fn abortPushResponse(self: *Self, conn_id: ConnId, stream_id: i32) void {
            if (stream_id > 0) {
                h2_ops.abortPushResponseH2(self, conn_id, stream_id);
            } else {
                io_ops.abortPushResponseHttp1(self, conn_id);
            }
        }

        /// After would_block, retry only for this request or undrained filter input.
        pub fn requestBodyReady(self: *Self, ev: HttpRequestEvent) bool {
            if (ev.slot_idx >= max_conns) return false;
            const slot = &self.slots[ev.slot_idx];
            if (!slot.active or slot.conn_id != ev.conn_id) return false;
            if (ev.stream_id > 0) {
                if (comptime !use_h2) return false;
                if (slot.mode != .http2) return false;
                const st = slot.findH2StreamConst(ev.stream_id) orelse return false;
                if (slot.peer_read_eof or st.body_err or st.body_aborted or st.body_eof or h2_ops.hasPayload(self, slot, st)) return true;
            } else {
                if (slot.mode != .http1 or slot.http1_sequence != ev.http1_sequence) return false;
                if (slot.req_body_err or slot.req_body_eof or slot.peer_read_eof or
                    slot.req_body_off < slot.req_len or (!slot.req_body_chunked and slot.req_body_remaining == 0)) return true;
            }
            return filterPending(slot) and (ev.stream_id == 0 or (self.ev_count < max_events and !slot.hasReadyH2Stream()));
        }

        fn filterPending(slot: *const ConnSlot) bool {
            return if (ByteFilter.ConnState == PassThroughFilter.ConnState)
                slot.filter.rx_off < slot.filter.rx_len
            else if (ByteFilter.ConnState == http_server.Tls13BioFilter.ConnState)
                slot.filter.pipe.hasPendingPlain() or slot.filter.pipe.hasPendingRbio()
            else
                true;
        }

        /// Advance framing without taking payload or returning stream credit.
        /// null permits a normal read. Preserve the initial reserve on an idle head.
        pub fn advanceRequestFraming(self: *Self, ev: HttpRequestEvent) ?RequestBodyRead {
            return self.advanceRequestFramingWithProgress(ev, null);
        }

        /// Report only HTTP/1 chunk framing consumed by this call, even on would_block.
        pub fn advanceRequestFramingWithProgress(self: *Self, ev: HttpRequestEvent, consumed: ?*bool) ?RequestBodyRead {
            if (consumed) |progress| progress.* = false;
            if (ev.slot_idx >= max_conns) return .err;
            const slot = &self.slots[ev.slot_idx];
            if (!slot.active or slot.conn_id != ev.conn_id) return .err;
            if (ev.stream_id > 0) {
                if (comptime !use_h2) return .err;
                if (slot.mode != .http2) return .err;
                var st = slot.findH2Stream(ev.stream_id) orelse return .err;
                if (!st.body_streaming or st.body_aborted or st.body_err) return .err;
                const receive = !st.body_eof and (slot.peer_read_eof or (st.body_off == st.body_len and filterPending(slot)));
                if (receive) {
                    const drained = h2_ops.receiveFrames(self, ev.slot_idx, slot.last_activity_ns);
                    if (!slot.active or slot.conn_id != ev.conn_id) return .err;
                    st = slot.findH2Stream(ev.stream_id) orelse return .err;
                    if (!st.body_streaming or st.body_aborted or st.body_err) return .err;
                    if (!st.body_eof and slot.peer_read_eof and drained) return .err;
                }
                if (h2_ops.hasPayload(self, slot, st)) return null;
                if (st.body_eof) return .eof;
                return if (receive or st.body_started) .would_block else null;
            }
            if (slot.mode != .http1 or slot.http1_sequence != ev.http1_sequence) return .err;
            if (!slot.req_body_streaming or slot.req_body_err) return .err;
            if (slot.req_body_eof) return .eof;
            if (!slot.req_body_chunked) {
                if (slot.req_body_remaining == 0) return .eof;
            } else {
                if (!self.requestBodyReady(ev)) return if (slot.req_body_started) .would_block else null;
                if (io_ops.advanceChunkFramingWithProgress(slot, consumed)) |result| return result;
            }
            if (!slot.peer_read_eof or slot.req_body_chunks_verified) return null;
            if (filterPending(slot)) {
                io_ops.fillBody(slot);
                if (filterPending(slot)) return null;
            }
            const unread = slot.req_buf[slot.req_body_off..slot.req_len];
            if (!slot.req_body_chunked) {
                if (slot.req_body_remaining <= unread.len) return null;
            } else if (completeChunks(slot.req_body_decoder, unread)) {
                slot.req_body_chunks_verified = true;
                return null;
            }
            slot.req_body_err = true;
            return .err;
        }

        // Probe a decoder snapshot at payload boundaries without copying or granting data.
        fn completeChunks(decoder: http_wire.ChunkedDecoder, unread: []const u8) bool {
            var probe = decoder;
            var rest = unread;
            while (probe.state == .chunk_data) {
                if (probe.chunk_remaining > rest.len) return false;
                rest = rest[probe.chunk_remaining..];
                probe.chunk_remaining = 0;
                probe.state = .chunk_data_cr;
                const step = probe.feed(rest, &.{}) catch return false;
                rest = rest[step.consumed..];
            }
            return probe.isDone();
        }

        pub fn readRequestBody(self: *Self, conn_id: ConnId, stream_id: i32, dst: []u8) RequestBodyRead {
            if (stream_id > 0) return h2_ops.readRequestBodyH2(self, conn_id, stream_id, dst);
            return io_ops.readRequestBodyHttp1(self, conn_id, dst);
        }

        pub fn abortRequestBody(self: *Self, conn_id: ConnId, stream_id: i32) void {
            if (stream_id > 0) {
                h2_ops.abortRequestBodyH2(self, conn_id, stream_id);
            } else {
                io_ops.abortRequestBodyHttp1(self, conn_id);
            }
        }

        pub fn sendInterimContinue(self: *Self, conn_id: ConnId, stream_id: i32) void {
            if (stream_id > 0) {
                h2_ops.sendH2Continue(self, conn_id, stream_id);
            } else {
                io_ops.sendHttp1Continue(self, conn_id);
            }
        }

        pub fn continueAndBufferRequest(self: *Self, conn_id: ConnId, stream_id: i32) !void {
            if (stream_id > 0) {
                return h2_ops.continueAndBufferRequestH2(self, conn_id, stream_id);
            }
            return io_ops.continueAndBufferRequestHttp1(self, conn_id);
        }

        /// Copies a complete wire response before returning. Above tx_buf_bytes,
        /// returns BufferTooSmall without consuming the request. Use respondRawOwned
        /// to stream larger responses. A filter failure closes the connection.
        pub fn respondRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8) !void {
            return io_ops.respondRaw(self, conn_id, wire_bytes);
        }

        /// `respondRaw` for a connection that stays open, under the terms of `respondRawOwnedKeepAlive`.
        pub fn respondRawKeepAlive(self: *Self, conn_id: ConnId, wire_bytes: []const u8) !void {
            if (!self.canReuseHttp1(conn_id)) return error.InvalidStreamState;
            return io_ops.respondRawKeepAlive(self, conn_id, wire_bytes);
        }

        pub fn upgradeWebSocket(self: *Self, conn_id: ConnId, ws_key: []const u8) !void {
            return rt_ops.upgradeWebSocket(self, conn_id, ws_key);
        }

        pub fn proxyWebSocket(self: *Self, ev: HttpRequestEvent, opts: tunnel.Options, now_ns: i64) !void {
            const raw = self.requestBytes(ev) orelse return error.InvalidConnMode;
            if (@import("proxy.zig").isWebSocketUpgradeRequest(raw) == null) return error.InvalidUpgrade;
            try self.proxyUpgrade(ev, opts, now_ns);
        }

        pub fn proxyUpgrade(self: *Self, ev: HttpRequestEvent, opts: tunnel.Options, now_ns: i64) !void {
            try tunnel_ops.start(self, ev, opts, now_ns);
        }

        pub fn beginRawTunnel(self: *Self, conn_id: ConnId, response_head: []const u8) !void {
            return io_ops.beginRawTunnel(self, conn_id, response_head);
        }

        pub fn readTunnelBytes(self: *Self, conn_id: ConnId, dst: []u8) RequestBodyRead {
            return io_ops.readTunnelBytes(self, conn_id, dst);
        }

        pub fn canWriteTunnel(self: *const Self, conn_id: ConnId) bool {
            return io_ops.canWriteTunnel(self, conn_id);
        }

        pub fn writeTunnelBytes(self: *Self, conn_id: ConnId, data: []const u8) !usize {
            return io_ops.writeTunnelBytes(self, conn_id, data);
        }

        pub fn closeTunnel(self: *Self, conn_id: ConnId) void {
            return io_ops.closeTunnel(self, conn_id);
        }

        /// WouldBlock leaves the entire message unqueued. Retry after draining output.
        pub fn sendWsFrame(self: *Self, conn_id: ConnId, opcode: realtime.WsOpcode, payload: []const u8) !void {
            return rt_ops.sendWsFrame(self, conn_id, opcode, payload);
        }

        /// WouldBlock leaves the entire message unqueued. Retry after draining output.
        pub fn sendWsFrameFin(self: *Self, conn_id: ConnId, opcode: realtime.WsOpcode, fin: bool, payload: []const u8) !void {
            return rt_ops.sendWsFrameFin(self, conn_id, opcode, fin, payload);
        }

        /// Counts only connections that accepted the entire message.
        pub fn broadcastWs(self: *Self, opcode: realtime.WsOpcode, payload: []const u8, except_conn_id: ?ConnId) u32 {
            return rt_ops.broadcastWs(self, opcode, payload, except_conn_id);
        }

        pub fn beginSse(self: *Self, conn_id: ConnId) !void {
            return rt_ops.beginSse(self, conn_id);
        }

        /// WouldBlock leaves the entire message unqueued. Retry after draining output.
        pub fn sendSseEvent(self: *Self, conn_id: ConnId, id: ?[]const u8, event_name: ?[]const u8, data: []const u8, retry_ms: ?u32) !void {
            return rt_ops.sendSseEvent(self, conn_id, id, event_name, data, retry_ms);
        }

        /// Counts only connections that accepted the entire message.
        pub fn broadcastSse(self: *Self, id: ?[]const u8, event_name: ?[]const u8, data: []const u8, retry_ms: ?u32) !u32 {
            return rt_ops.broadcastSse(self, id, event_name, data, retry_ms);
        }

        pub fn stepPoll(self: *Self, io: std.Io, listener: *core_io.os_driver.TcpListener, timeout_ms: i32, now_ns: i64) void {
            _ = io_ops.stepPoll(self, io, listener, timeout_ms, now_ns, 0, &.{});
        }

        /// Same as stepPoll, also waking for caller-owned sockets. True means at
        /// least one of those sockets was ready. The caller retains all I/O.
        pub fn stepPollWithWake(self: *Self, io: std.Io, listener: *core_io.os_driver.TcpListener, timeout_ms: i32, now_ns: i64, comptime capacity: usize, wakes: []const WakeInterest) bool {
            return io_ops.stepPoll(self, io, listener, timeout_ms, now_ns, capacity, wakes);
        }
    };
}

/// Pure-Zig non-blocking HTTP/1.1 + WebSocket (`ws://`) + SSE + streaming `BodySource` pump (0 C deps).
pub fn HttpPump(comptime max_conns: u32, comptime max_events: u32) type {
    return StreamPump(PassThroughFilter, max_conns, max_events);
}

test {
    _ = wire;
    _ = @import("stream_pump_test.zig");
}

test "connection hints tolerate collisions, closed IDs and slot reuse" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();
    const first = try pump.openConn(1);
    const second = try pump.openConn(2);
    pump.closeConn(second);
    const third = try pump.openConn(3);
    try std.testing.expectEqual(first % 2, third % 2);
    try std.testing.expectEqual(0, pump.findSlotIndex(first).?);
    try std.testing.expectEqual(1, pump.findSlotIndex(third).?);
    try std.testing.expect(pump.findSlotIndex(second) == null);
    const ev: HttpRequestEvent = .{ .conn_id = second, .slot_idx = 1, .raw_len = 0, .now_ns = 2 };
    try std.testing.expect(!pump.touchRequestIfLive(ev, 9));
    try std.testing.expectEqual(3, pump.slots[1].last_activity_ns);
    pump.closeConn(third);
    try std.testing.expectEqual(0, pump.findSlotIndex(first).?);
    try std.testing.expect(pump.findSlotIndex(third) == null);
}

test "handover admits the first H2 request, refuses later streams and sends GOAWAY after DATA" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true });
    defer pump.deinit();
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    pump.advanceHandoverDrain();
    pump.slots[0].handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    pump.advanceHandoverDrain();
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const first = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x01x";
    const later = "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x";
    _ = try pump.feedRaw(cid, preface ++ first, 1);
    try t.expectEqual(1, pump.pollEvent().?.http_request.stream_id);
    pump.advanceHandoverDrain();
    _ = try pump.feedRaw(cid, later, 2);
    try t.expect(pump.pollEvent() == null);
    try t.expect(pump.slots[0].findH2Stream(3) == null);
    var out: [1024]u8 = undefined;
    const rst = "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x07";
    try t.expect(std.mem.indexOf(u8, out[0..pump.drainRaw(cid, &out)], rst) != null);
    try pump.respondStream(cid, 1, &.{ .status = 200, .body = .{ .slice = "done" } });
    pump.advanceHandoverDrain();
    const data = "\x00\x00\x04\x00\x01\x00\x00\x00\x01done";
    const goaway = "\x00\x00\x08\x07\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00";
    try t.expect(std.mem.endsWith(u8, out[0..pump.drainRaw(cid, &out)], data ++ goaway));
    try t.expectEqual(0, pump.activeCount());
}

test "handover keeps the first HTTP/1 request and retires idle keepalives" {
    const t = std.testing;
    var pump = try HttpPump(2, 8).init(t.io, .{});
    defer pump.deinit();
    const idle = try pump.openConn(0);
    _ = pump.pollEvent();
    const req = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    _ = try pump.feedRaw(idle, req, 1);
    _ = pump.pollEvent();
    try pump.beginReusablePushResponseHead(idle, "HTTP/1.1 204 No Content\r\n\r\n", false, true);
    try pump.finishPushResponse(idle, 0);
    var out: [128]u8 = undefined;
    _ = pump.drainRaw(idle, &out);
    const held = try pump.openConn(2);
    _ = pump.pollEvent();
    pump.advanceHandoverDrain();
    try t.expectEqual(idle, pump.pollEvent().?.closed.conn_id);
    _ = try pump.feedRaw(held, req, 3);
    try t.expectEqual(held, pump.pollEvent().?.http_request.conn_id);
    try t.expect(!pump.canReuseHttp1(held));
    pump.advanceHandoverDrain();
    try t.expectEqual(1, pump.activeCount());
}

test "HTTP/2 drains sibling requests across repeated one-event ring saturation" {
    if (comptime !build_options.enable_h2) return;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 1);
    const pump = try std.testing.allocator.create(Pump);
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{ .enable_h2 = true });
    defer pump.deinit();
    const cid = try pump.openConn(0);
    try std.testing.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
    pump.slots[0].handshake_done = true;
    try std.testing.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    // One plaintext read carries three complete HEADERS frames.
    const batch = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x01x" ++
        "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x" ++
        "\x00\x00\x06\x01\x05\x00\x00\x00\x05\x82\x87\x84\x01\x01x";
    _ = try pump.feedRaw(cid, batch, 1);
    for ([_]i32{ 1, 3, 5 }) |id| {
        const event = pump.pollEvent() orelse return error.MissingSibling;
        try std.testing.expectEqual(id, event.http_request.stream_id);
    }
    try std.testing.expect(pump.pollEvent() == null);
    try std.testing.expect(!pump.pending_work);
    try std.testing.expectEqual(0, pump.events_dropped);
}

test "H2 pre-ACK reservation expires despite traffic and spares ACKed and GET-only peers" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 3, 32);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    // A large header borrows an upload block as well as an early window.
    const value: [8192]u8 = @splat('v');
    const upload = "\x00\x20\x0c\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x\x00\x01x\x7f\x81\x3f".* ++ value;
    const get = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x01x";
    const ack = "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
    const ping = "\x00\x00\x08\x06\x00\x00\x00\x00\x00abcdefgh";
    const sec = std.time.ns_per_s;
    const cases = [_]struct { request: i64, idle: i64, budget: i64 }{
        .{ .request = 30 * sec, .idle = 60 * sec, .budget = 5 * sec },
        .{ .request = 0, .idle = 60 * sec, .budget = 5 * sec },
        .{ .request = 0, .idle = sec, .budget = sec },
    };
    for (cases) |case| {
        const budget = case.budget;
        try pump.initInPlace(t.io, .{ .enable_h2 = true, .idle_timeout_ns = case.idle, .request_timeout_ns = case.request });
        defer pump.deinit();
        pump.setStreamRequestBodies(true);
        const start = 100;
        for (0..3) |i| {
            const cid = try pump.openConn(0);
            pump.slots[i].handshake_done = true;
            try t.expect(Pump.h2_ops.initSlotH2(pump, i, start));
            _ = try pump.feedRaw(cid, if (i == 2) preface ++ get else &(preface.* ++ upload), start);
            if (i == 1) _ = try pump.feedRaw(cid, ack, start + 1);
            _ = try pump.feedRaw(cid, ping, start + budget - 1);
        }
        const index = pump.slots[0].h2_cb_ctx.early_index.?;
        try t.expect(pump.h2_uploads[0].occupied and pump.h2_uploads[1].occupied);
        try t.expectEqual(0, pump.tick(start + budget - 1));
        try t.expectEqual(1, pump.tick(start + budget));
        try t.expect(!pump.h2_early_windows[index].claimed);
        try t.expect(!pump.slots[0].active and pump.slots[1].active and pump.slots[2].active);
        try t.expect(!pump.h2_uploads[0].occupied and pump.h2_uploads[1].occupied);
    }
}

test "HTTP/2 early upload pressure preserves GETs and releases on abort, close and timeout" {
    if (comptime !build_options.enable_h2) return;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, wire.h2_early_windows_max + 1, 32);
    const pump = try std.testing.allocator.create(Pump);
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{ .enable_h2 = true, .idle_timeout_ns = 1000, .request_timeout_ns = 100 });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);
    // Literal :authority x, static-table method, scheme and path. Withhold
    // SETTINGS ACK on all nine connections, including the GET-only peer.
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const get = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x01x";
    const upload = "\x00\x00\x06\x01\x04\x00\x00\x00\x03\x83\x87\x84\x01\x01x";
    const ack = "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
    for (0..Pump.h2_early_capacity + 1) |_| {
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        const idx = pump.findSlotIndex(cid).?;
        pump.slots[idx].handshake_done = true;
        try std.testing.expect(Pump.h2_ops.initSlotH2(pump, idx, 1));
        _ = try pump.feedRaw(cid, preface ++ get, 1);
        const event = pump.pollEvent() orelse return error.GetNotDispatched;
        try std.testing.expect(event == .http_request and event.http_request.conn_id == cid);
        try std.testing.expect(pump.slots[idx].h2_cb_ctx.early_index == null);
    }
    for (pump.slots[0..Pump.h2_early_capacity]) |*owner| {
        _ = try pump.feedRaw(owner.conn_id, upload, 1);
        try std.testing.expect(owner.h2_cb_ctx.early_index != null);
    }
    const peer = &pump.slots[Pump.h2_early_capacity];
    const late_data = "\x00\x00\x01\x00\x01\x00\x00\x00\x03x";
    const sibling = "\x00\x00\x06\x01\x05\x00\x00\x00\x05\x82\x87\x84\x01\x01x";
    _ = try pump.feedRaw(peer.conn_id, upload ++ late_data ++ sibling, 1);
    const next = pump.pollEvent() orelse return error.SiblingBlocked;
    try std.testing.expect(next == .http_request and next.http_request.stream_id == 5);
    try std.testing.expect(pump.pollEvent() == null);
    var tx: [256]u8 = undefined;
    const sent = pump.drainRaw(peer.conn_id, &tx);
    const refused = "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x07";
    try std.testing.expect(std.mem.indexOf(u8, tx[0..sent], refused) != null);
    try std.testing.expect(peer.h2_cb_ctx.early_index == null);
    // A retry on a new stream after SETTINGS ACK needs no pool entry.
    const retry = "\x00\x00\x06\x01\x04\x00\x00\x00\x07\x83\x87\x84\x01\x01x" ++
        "\x00\x00\x01\x00\x01\x00\x00\x00\x07x";
    _ = try pump.feedRaw(peer.conn_id, ack ++ retry, 2);
    const retried = pump.pollEvent() orelse return error.RetryBlocked;
    try std.testing.expect(retried == .http_request and retried.http_request.stream_id == 7);
    try std.testing.expectEqual(0, peer.h2_cb_ctx.early_withheld);
    try std.testing.expectEqual(1, pump.h2_early_rejections);
    try std.testing.expectEqual(Pump.h2_early_capacity + 1, pump.activeCount());
    pump.closeConn(peer.conn_id);
    _ = pump.pollEvent();
    const slot = &pump.slots[0];
    const index = slot.h2_cb_ctx.early_index.?;
    const window = &pump.h2_early_windows[index];
    for ([_]i32{ 3, 5 }) |id| {
        const st = slot.getOrAllocH2Stream(id, 0).?;
        st.body_streaming = true;
        st.request_dispatched = true;
        st.body_len = @intCast(st.bodyBuffer().len);
        @memset(st.bodyBuffer(), @intCast(id));
        try std.testing.expect(window.spill(st, "x"));
    }
    _ = try pump.feedRaw(slot.conn_id, ack, 3);
    pump.abortRequestBody(slot.conn_id, 3);
    try std.testing.expect(window.claimed);
    try std.testing.expect(std.mem.allEqual(u8, &window.pages[0].bytes, 0));
    try std.testing.expect(std.mem.allEqual(u8, &window.pages[1].bytes, 5));
    pump.abortRequestBody(slot.conn_id, 5);
    try std.testing.expect(!window.claimed);
    try std.testing.expect(std.mem.allEqual(u8, &window.pages[1].bytes, 0));
    const replacement = try pump.openConn(10);
    const idx = pump.findSlotIndex(replacement).?;
    pump.slots[idx].handshake_done = true;
    try std.testing.expect(Pump.h2_ops.initSlotH2(pump, idx, 10));
    _ = try pump.feedRaw(replacement, preface ++ upload, 10);
    try std.testing.expectEqual(index, pump.slots[idx].h2_cb_ctx.early_index.?);
    pump.closeConn(replacement);
    try std.testing.expect(!window.claimed);
    // Even active connections cannot reserve a window indefinitely without ACK.
    for (&pump.slots) |*s| s.last_activity_ns = 100;
    _ = pump.tick(101);
    for (&pump.h2_early_windows) |*w| try std.testing.expect(!w.claimed);
    try std.testing.expect(slot.active);
}

test "StreamPump deinit releases the borrowed H2 body policy" {
    const Pump = HttpPump(1, 16);
    var pump = try Pump.init(std.testing.io, .{
        .idle_timeout_ns = std.time.ns_per_s,
        .max_body_bytes = 4096,
    });
    const Owner = struct {
        fn select(_: *const @This(), _: []const u8, _: []const u8) bool {
            return true;
        }
    };
    const owner = Owner{};
    const policy = Pump.H2BodyPolicy.bind(Owner, &owner, Owner.select);
    pump.stream_h2_at_headers = &policy;
    pump.deinit();
    try std.testing.expect(pump.stream_h2_at_headers == null);
}

test "StreamPump stepPoll clears listener_invalid when given a valid replacement listener" {
    const io = std.testing.io;
    var pump = try HttpPump(4, 16).init(io, .{
        .idle_timeout_ns = 5 * std.time.ns_per_s,
        .max_body_bytes = 4096,
    });
    defer pump.deinit();

    var listener = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    listener.close(io);
    var invalid_listener = listener;
    invalid_listener.server.socket.handle = core_io.poller.invalid_socket;

    pump.stepPoll(io, &invalid_listener, 0, 1000);
    try std.testing.expect(pump.isListenerInvalid());
    try std.testing.expectEqual(@as(?core_io.poller.AcceptError, .listener_invalid), pump.lastAcceptError());

    var replacement = try core_io.os_driver.TcpListener.bind(io, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, 8);
    defer replacement.close(io);
    pump.stepPoll(io, &replacement, 0, 2000);
    try std.testing.expect(!pump.isListenerInvalid());
    try std.testing.expectEqual(@as(?core_io.poller.AcceptError, null), pump.lastAcceptError());

    // Simulate descriptor reuse where the prior invalid listener had the same numeric handle
    // as `replacement.handle()` on an older generation.
    pump.last_accept_error = .listener_invalid;
    pump.invalid_listener_fd = replacement.handle();
    pump.invalid_listener_generation = replacement.generation - 1;
    try std.testing.expect(pump.isListenerInvalid());
    pump.stepPoll(io, &replacement, 0, 3000);
    try std.testing.expect(!pump.isListenerInvalid());
    try std.testing.expectEqual(@as(?core_io.poller.AcceptError, null), pump.lastAcceptError());
}

test "dual PROXY mode requires trust and preserves the first byte after either header" {
    const t = std.testing;
    var pump = try HttpPump(1, 8).init(t.io, .{});
    defer pump.deinit();
    pump.setProxyV2Mode(.required_v1_or_v2);
    const peer = core_io.Address{ .ip_v4 = .{ 192, 0, 2, 1 }, .port = 999 };
    try t.expectError(error.UntrustedProxyPeer, pump.openConnWithPeer(peer, 0));
    try pump.allowTrustedProxyIpv4(peer.ip_v4, 32);
    const request = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    const line = "PROXY TCP4 198.51.100.9 192.0.2.1 1234 443\r\n";
    var buf: [core_io.proxy_v2.inet4_header_bytes]u8 = undefined;
    const binary = try core_io.proxy_v2.encode(.proxy, .stream, .{ .inet4 = .{
        .src_ip = .{ 198, 51, 100, 9 },
        .dst_ip = peer.ip_v4,
        .src_port = 1234,
        .dst_port = 443,
    } }, &buf);
    for ([_][]const u8{ line, binary, "PROXY UNKNOWN\r\n" }, 0..) |header, i| {
        const id = try pump.openConnWithPeer(peer, 1);
        _ = pump.pollEvent();
        for (header[0 .. header.len - 1]) |ch| try t.expectEqual(1, try pump.feedRaw(id, &.{ch}, 2));
        var tail = ("\n" ++ request).*;
        tail[0] = header[header.len - 1];
        try t.expectEqual(tail.len, try pump.feedRaw(id, &tail, 3));
        const event = pump.pollEvent().?.http_request;
        try t.expectEqualStrings(request, pump.requestBytes(event).?);
        const expected = if (i == 2) peer else core_io.Address{ .ip_v4 = .{ 198, 51, 100, 9 }, .port = 1234 };
        try t.expect(event.peer_addr.eql(expected));
        pump.closeConn(id);
        _ = pump.pollEvent();
    }
    pump.setProxyV2Mode(.required);
    const id = try pump.openConnWithPeer(peer, 4);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(id, line ++ request, 5);
    try t.expectEqual(CloseReason.bad_request, pump.pollEvent().?.closed.reason);
}

test "PROXY UNSPEC and LOCAL retain the IPv6 transport without local control privileges" {
    var pump = try HttpPump(2, 8).init(std.testing.io, .{});
    defer pump.deinit();
    pump.setProxyV2Mode(.required);
    try pump.allowTrustedProxyIpv4(.{ 127, 0, 0, 1 }, 32);
    try pump.allowTrustedProxyIpv4(@splat(0), 32);
    const remote = core_io.Address.fromPeer(.{ .ip6 = try std.Io.net.Ip6Address.parse("2001:db8::1", 8080) });
    try std.testing.expectError(error.UntrustedProxyPeer, pump.openConnWithPeer(remote, 1));
    const transport = core_io.Address.fromPeer(.{ .ip6 = std.Io.net.Ip6Address.loopback(8080) });
    for ([_]core_io.proxy_v2.Command{ .proxy, .local }) |command| {
        const id = try pump.openConnWithPeer(transport, 2);
        var buf: [core_io.proxy_v2.header_fixed_bytes]u8 = undefined;
        const header = try core_io.proxy_v2.encode(command, .stream, .unspec, &buf);
        _ = try pump.feedRaw(id, header, 3);
        _ = try pump.feedRaw(id, "GET / HTTP/1.1\r\nHost: local\r\n\r\n", 4);
        try std.testing.expect(!pump.isLocalControlPeer(id));
        while (pump.pollEvent()) |event| {
            if (event == .http_request and event.http_request.conn_id == id) {
                try std.testing.expect(transport.eql(event.http_request.peer_addr));
                break;
            }
        } else return error.MissingRequest;
    }
}

test "PROXY client address projection distinguishes loopback, mapped, remote and unspecified sources" {
    const cases = .{
        .{ "::1", [4]u8{ 127, 0, 0, 1 } },
        .{ "::ffff:127.0.0.2", [4]u8{ 127, 0, 0, 2 } },
        .{ "::ffff:192.0.2.1", [4]u8{ 192, 0, 2, 1 } },
        .{ "2001:db8::1", [4]u8{ 0, 0, 0, 0 } },
        .{ "::", [4]u8{ 0, 0, 0, 0 } },
    };
    var slot: HttpPump(1, 4).ConnSlot = .{};
    inline for (cases) |case| {
        const source = try std.Io.net.Ip6Address.parse(case[0], 1234);
        slot.applyProxyIdentity(.proxy, .{ .inet6 = .{ .src_ip = source.bytes, .src_port = 1234, .dst_ip = @splat(0), .dst_port = 443 } });
        try std.testing.expectEqual(case[1], slot.peer_addr.ip_v4);
        var buf: core_io.Address.IpBuffer = undefined;
        try std.testing.expectEqualStrings(if (comptime std.mem.startsWith(u8, case[0], "::ffff:")) case[0][7..] else case[0], slot.peer_addr.formatIp(&buf));
        try std.testing.expectEqual(@as(u16, 1234), slot.peer_addr.port);
        try std.testing.expectEqual(case[1][0] == 127, slot.client_is_loopback);
    }
    slot.applyProxyIdentity(.proxy, .{ .inet4 = .{ .src_ip = .{ 127, 0, 0, 2 }, .src_port = 1234, .dst_ip = @splat(0), .dst_port = 443 } });
    try std.testing.expect(slot.client_is_loopback);
    slot.applyProxyIdentity(.local, .unspec);
    try std.testing.expect(!slot.client_is_loopback);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 2 }, slot.peer_addr.ip_v4);
    slot.applyProxyIdentity(.proxy, .unspec);
    try std.testing.expect(!slot.client_is_loopback);
    try std.testing.expectEqual([4]u8{ 127, 0, 0, 2 }, slot.peer_addr.ip_v4);
    try std.testing.expectEqual(@as(u16, 1234), slot.peer_addr.port);
}

test "StreamPump wraps past live connection IDs including gaps and hint collisions" {
    const Pump = HttpPump(6, 32);
    const pump = try std.testing.allocator.create(Pump);
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{});
    defer pump.deinit();
    const first = try pump.openConn(0);
    const second = try pump.openConn(0);
    const retired = try pump.openConn(0);
    pump.closeConn(retired);
    while (pump.pollEvent() != null) {}
    pump.next_conn_id = 7; // Shadows the first slot hint.
    const later = try pump.openConn(0);
    pump.next_conn_id = std.math.maxInt(ConnId);
    try std.testing.expectEqual(std.math.maxInt(ConnId), try pump.openConn(0));
    for (retired..7) |expected| {
        const fresh = try pump.openConn(1);
        try std.testing.expectEqual(expected, fresh);
        pump.closeConn(fresh);
    }
    try std.testing.expectEqual(8, try pump.openConn(2));
    try std.testing.expectEqual(0, pump.findSlotIndex(first).?);
    try std.testing.expectEqual(1, pump.findSlotIndex(second).?);
    try std.testing.expectEqual(2, pump.findSlotIndex(later).?);
}

test "connection ID wrap cannot retarget a queued request after the slot closes" {
    const t = std.testing;
    const Pump = HttpPump(2, 16);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{});
    defer pump.deinit();
    const old = try pump.openConn(0);
    pump.next_conn_id = std.math.maxInt(ConnId);
    _ = try pump.openConn(0);
    while (pump.pollEvent() != null) {}
    _ = try pump.feedRaw(old, "GET /a HTTP/1.1\r\nHost: test\r\n\r\n", 1);
    pump.closeConn(old);
    const fresh = try pump.openConn(2);
    _ = try pump.feedRaw(fresh, "GET /b HTTP/1.1\r\nHost: test\r\n\r\n", 3);
    const stale = pump.pollEvent().?.http_request;
    try t.expect(fresh != old);
    try t.expect(pump.requestView(stale) == null);
}

const SaturatedPump = HttpPump(1024, 2048);
const saturated_conns = SaturatedPump.max_conns_count;

/// Body and path are both keyed by slot index and round, so any cross-slot
/// mixup shows up as a wrong request target or response body.
fn serveIndexedRound(pump: *SaturatedPump, cids: *const [saturated_conns]ConnId, round: u8, now_ns: i64) !void {
    const t = std.testing;
    const head = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    var buf: [64]u8 = undefined;
    for (cids, 0..) |cid, idx| {
        const req = try std.fmt.bufPrint(&buf, "GET /{d}/{d} HTTP/1.1\r\nHost: local\r\n\r\n", .{ idx, round });
        try t.expectEqual(req.len, try pump.feedRaw(cid, req, now_ns));
    }
    var seen: std.StaticBitSet(saturated_conns) = .empty;
    while (pump.pollEvent()) |ev| {
        const req = switch (ev) {
            .http_request => |req| req,
            else => return error.TestUnexpectedResult,
        };
        try t.expectEqual(cids[req.slot_idx], req.conn_id);
        try t.expect(!seen.isSet(req.slot_idx));
        seen.set(req.slot_idx);
        const raw = try std.fmt.bufPrint(&buf, "GET /{d}/{d} HTTP/1.1\r\nHost: local\r\n\r\n", .{ req.slot_idx, round });
        try t.expectEqualStrings(raw, pump.requestBytes(req).?);
        try t.expect(pump.canReuseHttp1(req.conn_id));
        try pump.beginReusablePushResponseHead(req.conn_id, head, false, false);
        const body = try std.fmt.bufPrint(&buf, "{d:0>4}{d}", .{ req.slot_idx, round });
        try t.expectEqual(body.len, try pump.pushResponseBytes(req.conn_id, 0, body));
        try pump.finishPushResponse(req.conn_id, 0);
    }
    try t.expectEqual(saturated_conns, seen.count());
    // Drain in reverse so every response stays buffered while all peers are live.
    var idx: usize = saturated_conns;
    while (idx > 0) {
        idx -= 1;
        var expected: [head.len + 5]u8 = undefined;
        _ = try std.fmt.bufPrint(&expected, head ++ "{d:0>4}{d}", .{ idx, round });
        try t.expectEqualStrings(&expected, buf[0..pump.drainRaw(cids[idx], &buf)]);
    }
    try t.expect(pump.pollEvent() == null);
}

test "StreamPump saturates all 1024 slots, reuses HTTP/1 on each and recycles a slot" {
    comptime {
        _ = core_io.poller.Poller(saturated_conns + 1);
    }
    const t = std.testing;
    const pump = try t.allocator.create(SaturatedPump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .idle_timeout_ns = 5 * std.time.ns_per_s, .max_body_bytes = 4096 });
    defer pump.deinit();

    var cids: [saturated_conns]ConnId = undefined;
    for (&cids) |*cid| cid.* = try pump.openConn(1);
    try t.expectEqual(saturated_conns, pump.activeCount());
    try t.expectError(error.ConnectionPoolFull, pump.openConn(1));
    for (cids, 0..) |cid, idx| {
        try t.expectEqual(cid, pump.pollEvent().?.connected.conn_id);
        try t.expectEqual(idx, pump.findSlotIndex(cid).?);
    }
    try t.expect(pump.pollEvent() == null);

    try serveIndexedRound(pump, &cids, 1, 2);
    try serveIndexedRound(pump, &cids, 2, 3);

    const last = saturated_conns - 1;
    const retired = cids[last];
    pump.closeConn(retired);
    const closed = pump.pollEvent().?.closed;
    try t.expectEqual(retired, closed.conn_id);
    try t.expectEqual(CloseReason.app_closed, closed.reason);
    try t.expectEqual(saturated_conns - 1, pump.activeCount());
    cids[last] = try pump.openConn(4);
    try t.expect(cids[last] != retired);
    try t.expect(pump.findSlotIndex(retired) == null);
    try t.expectEqual(last, pump.findSlotIndex(cids[last]).?);
    try t.expectEqual(cids[last], pump.pollEvent().?.connected.conn_id);
    try t.expectError(error.ConnectionPoolFull, pump.openConn(4));

    try serveIndexedRound(pump, &cids, 3, 5);

    for (cids) |cid| pump.closeConn(cid);
    try t.expectEqual(0, pump.activeCount());
    for (cids) |cid| try t.expectEqual(cid, pump.pollEvent().?.closed.conn_id);
    try t.expect(pump.pollEvent() == null);
    try t.expectEqual(0, pump.events_dropped);
}

test "StreamPump dispatches the last of 300 slots past the 256 boundary" {
    const Pump300 = HttpPump(300, 600);
    const alloc = std.testing.allocator;
    const pump = try alloc.create(Pump300);
    defer alloc.destroy(pump);

    try pump.initInPlace(std.testing.io, .{
        .idle_timeout_ns = 5 * std.time.ns_per_s,
        .max_body_bytes = 4096,
    });
    defer pump.deinit();

    var last_cid: ConnId = 0;
    for (0..300) |i| {
        last_cid = try pump.openConn(@intCast(1000 + i));
    }
    try std.testing.expectEqual(@as(u32, 300), pump.activeCount());

    // Drain connected events so the event ring has capacity for the 300th slot's HTTP request.
    while (pump.pollEvent() != null) {}

    const req = "GET /cap-check HTTP/1.1\r\nHost: localhost\r\n\r\n";
    const fed = try pump.feedRaw(last_cid, req, 2000);
    try std.testing.expectEqual(req.len, fed);

    const ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    switch (ev) {
        .http_request => |hr| {
            try std.testing.expectEqual(last_cid, hr.conn_id);
            const raw = pump.requestBytes(hr) orelse return error.TestUnexpectedResult;
            try std.testing.expectEqualStrings(req, raw);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "HTTP/1 reusable pushes retire each event only after the last byte drains" {
    var pump = try StreamPump(PassThroughFilter, 1, 2).init(std.testing.io, .{ .request_timeout_ns = 10, .idle_timeout_ns = 100 });
    defer pump.deinit();
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    const req = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    const chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
    const fixed = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n";
    const empty = "HTTP/1.1 204 No Content\r\n\r\n";
    const expected = chunked ++ "2\r\nok\r\n0\r\nX-End: yes\r\n\r\n";
    var out: [256]u8 = undefined;
    _ = try pump.feedRaw(cid, req, 1);
    const first = pump.pollEvent().?.http_request;
    try std.testing.expect(pump.canReuseHttp1(cid));
    try pump.beginReusablePushResponseHead(cid, chunked, true, false);
    try std.testing.expect(!pump.canReuseHttp1(cid));
    _ = try pump.pushResponseBytes(cid, 0, "ok");
    try pump.finishPushResponseWithTrailers(cid, 0, "X-End: yes\r\n");
    try std.testing.expectEqual(expected.len - 1, pump.drainRaw(cid, out[0 .. expected.len - 1]));
    try std.testing.expect(pump.isRequestLive(first));
    try std.testing.expect(!pump.canReuseHttp1(cid));
    try std.testing.expectEqual(1, pump.drainRaw(cid, out[expected.len - 1 ..]));
    try std.testing.expectEqualStrings(expected, out[0..expected.len]);
    try std.testing.expect(!pump.isRequestLive(first));
    try std.testing.expect(pump.pollEvent() == null);

    _ = try pump.feedRaw(cid, req, 1);
    const second = pump.pollEvent().?.http_request;
    try std.testing.expectEqual(cid, second.conn_id);
    try std.testing.expect(pump.requestView(first) == null);
    try std.testing.expectEqualStrings("local", pump.requestView(second).?.head.authority.?);
    try std.testing.expect(pump.requestBytes(first) == null);
    try std.testing.expectEqualStrings(req, pump.requestBytes(second).?);
    try pump.beginReusablePushResponseHead(cid, fixed, false, false);
    _ = try pump.pushResponseBytes(cid, 0, "ok");
    const n = pump.drainRaw(cid, &out);
    try std.testing.expectEqualStrings(fixed ++ "ok", out[0..n]);
    try std.testing.expect(pump.isRequestLive(second));
    try pump.finishPushResponse(cid, 0);
    try std.testing.expect(!pump.isRequestLive(second));

    _ = try pump.feedRaw(cid, req, 2);
    _ = pump.pollEvent();
    try pump.beginReusablePushResponseHead(cid, empty, false, true);
    try std.testing.expect(!pump.canPushResponse(cid, 0));
    try pump.finishPushResponse(cid, 0);
    try std.testing.expectEqualStrings(empty, out[0..pump.drainRaw(cid, &out)]);
    try std.testing.expectEqual(0, pump.tick(20));
    _ = try pump.feedRaw(cid, "GE", 21);
    try std.testing.expectEqual(1, pump.tick(31));
    try std.testing.expectEqual(CloseReason.request_timeout, pump.pollEvent().?.closed.reason);
}

test "HTTP/1 push reuse excludes dirty, unfinished, half-closed and exhausted requests" {
    var pump = try StreamPump(PassThroughFilter, 1, 2).init(std.testing.io, .{});
    defer pump.deinit();
    pump.setStreamRequestBodies(true);
    const req = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid, req ++ req, 1);
    _ = pump.pollEvent();
    try std.testing.expect(!pump.canReuseHttp1(cid));
    try std.testing.expectError(error.InvalidStreamState, pump.beginReusablePushResponseHead(cid, "", false, true));
    pump.closeConn(cid);
    _ = pump.pollEvent();
    const upload = try pump.openConn(2);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(upload, "POST / HTTP/1.1\r\nHost: local\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n", 3);
    try std.testing.expect(pump.pollEvent().?.http_request.body_streaming);
    try std.testing.expect(!pump.canReuseHttp1(upload));
    _ = try pump.feedRaw(upload, "ok", 4);
    var body: [2]u8 = undefined;
    try std.testing.expectEqual(2, pump.readRequestBody(upload, 0, &body).bytes);
    try std.testing.expect(pump.canReuseHttp1(upload));
    pump.slots[0].peer_read_eof = true;
    try std.testing.expect(!pump.canReuseHttp1(upload));
    pump.slots[0].peer_read_eof = false;
    pump.slots[0].http1_sequence = std.math.maxInt(u16);
    try std.testing.expect(!pump.canReuseHttp1(upload));
}

test "upload drain rejects reusable HTTP/1 pushes after body consumption" {
    try checkUploadReuse(.before_head);
    try checkUploadReuse(.before_body);
}

test "upload drain flushes a reusable HTTP/1 push without publishing another request" {
    try checkUploadReuse(.running);
    try checkUploadReuse(.before_flush);
}

fn checkUploadReuse(stop: enum { before_body, before_head, before_flush, running }) !void {
    const t = std.testing;
    var pump = try StreamPump(PassThroughFilter, 1, 2).init(t.io, .{});
    defer pump.deinit();
    pump.setApplicationBodyPolicy(selectUpload);
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    _ = try pump.feedRaw(cid, "POST /u?q HTTP/1.1\r\nHost: local\r\nContent-Length: 2\r\n\r\n", 1);
    try t.expect(pump.pollEvent().?.http_request.body_streaming);
    if (stop == .before_body) pump.beginUploadDrain();
    _ = try pump.feedRaw(cid, "ok", 2);
    var body: [2]u8 = undefined;
    try t.expectEqual(2, pump.readRequestBody(cid, 0, &body).bytes);
    try t.expectEqualStrings("ok", &body);
    try t.expectEqual(stop != .before_body, pump.canReuseHttp1(cid));
    const head = "HTTP/1.1 204 No Content\r\n\r\n";
    var out: [head.len]u8 = undefined;
    if (stop == .before_head or stop == .before_body) {
        if (stop == .before_head) pump.beginUploadDrain();
        try t.expectError(error.InvalidStreamState, pump.beginReusablePushResponseHead(cid, head, false, true));
        try t.expect(!pump.canReuseHttp1(cid));
        try pump.beginPushResponseHead(cid, head, false, true);
        try t.expectEqualStrings(head, out[0..pump.drainRaw(cid, &out)]);
        try t.expectEqual(cid, pump.pollEvent().?.closed.conn_id);
        return;
    }
    try pump.beginReusablePushResponseHead(cid, head, false, true);
    try pump.finishPushResponse(cid, 0);
    try t.expectEqual(head.len - 1, pump.drainRaw(cid, out[0 .. head.len - 1]));
    if (stop == .before_flush) pump.beginUploadDrain();
    try t.expectEqual(1, pump.drainRaw(cid, out[head.len - 1 ..]));
    try t.expectEqualStrings(head, &out);
    const next = pump.feedRaw(cid, "GET / HTTP/1.1\r\nHost: local\r\n\r\n", 3);
    if (stop == .running) {
        _ = try next;
        try t.expectEqual(cid, pump.pollEvent().?.http_request.conn_id);
    } else {
        const event = pump.pollEvent() orelse return error.MissingClose;
        try t.expectEqual(.closed, std.meta.activeTag(event));
        try t.expectEqual(cid, event.closed.conn_id);
        try t.expectError(error.UnknownConn, next);
    }
    try t.expect(pump.pollEvent() == null);
}

test "HTTP/1 reusable push closes on abort, drain or bytes arriving before final flush" {
    const Action = enum { abort, drain, pipeline };
    for ([_]Action{ .abort, .drain, .pipeline }) |action| {
        var pump = try StreamPump(PassThroughFilter, 1, 2).init(std.testing.io, .{});
        defer pump.deinit();
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        const req = "GET / HTTP/1.1\r\nHost: local\r\n\r\n";
        _ = try pump.feedRaw(cid, req, 1);
        _ = pump.pollEvent();
        try pump.beginReusablePushResponseHead(cid, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", true, false);
        if (action == .abort) {
            pump.abortPushResponse(cid, 0);
        } else {
            try pump.finishPushResponse(cid, 0);
            if (action == .drain) {
                pump.beginDrain();
            } else {
                _ = try pump.feedRaw(cid, req, 2);
            }
        }
        var out: [256]u8 = undefined;
        const n = pump.drainRaw(cid, &out);
        try std.testing.expectEqual(action != .abort, std.mem.endsWith(u8, out[0..n], "0\r\n\r\n"));
        try std.testing.expectEqual(cid, pump.pollEvent().?.closed.conn_id);
        try std.testing.expect(pump.pollEvent() == null);
    }
}

test "HttpPump push response streaming enforces backpressure, chunked framing, and clean mid-stream abort" {
    const io = std.testing.io;
    var pump = try StreamPump(PassThroughFilter, 4, 16).init(io, .{ .idle_timeout_ns = 1_000_000_000 });
    defer pump.deinit();

    // 1. Chunked push response with backpressure: fill tx_buf above half, verify push returns 0 until drained.
    const cid = try pump.openConn(0);
    _ = pump.pollEvent(); // .connected
    _ = try pump.feedRaw(cid, "GET /big HTTP/1.1\r\nHost: local\r\n\r\n", 1);
    const req_ev = pump.pollEvent() orelse return error.TestUnexpectedResult;
    try std.testing.expect(req_ev == .http_request);

    try pump.beginPushResponseHead(cid, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", true, false);
    try std.testing.expect(pump.canPushResponse(cid, 0));

    var block: [8192]u8 = @splat('A');
    const n1 = try pump.pushResponseBytes(cid, 0, &block);
    try std.testing.expectEqual(@as(usize, 8192), n1);
    const n2 = try pump.pushResponseBytes(cid, 0, &block);
    try std.testing.expectEqual(@as(usize, 8192), n2);
    // Now pending tx > tx_buf_bytes / 2 (16384): next push must backpressure with 0.
    try std.testing.expect(!pump.canPushResponse(cid, 0));
    try std.testing.expectEqual(@as(usize, 0), try pump.pushResponseBytes(cid, 0, &block));

    // Drain everything pushed so far.
    var wire_out: [32768]u8 = undefined;
    var total_out: usize = 0;
    while (true) {
        const d = pump.drainRaw(cid, wire_out[total_out..]);
        if (d == 0) break;
        total_out += d;
    }
    try std.testing.expect(pump.canPushResponse(cid, 0));
    try std.testing.expectEqual(@as(usize, 4), try pump.pushResponseBytes(cid, 0, "tail"));
    try pump.finishPushResponse(cid, 0);
    while (true) {
        const d = pump.drainRaw(cid, wire_out[total_out..]);
        if (d == 0) break;
        total_out += d;
    }
    try std.testing.expect(std.mem.endsWith(u8, wire_out[0..total_out], "4\r\ntail\r\n0\r\n\r\n"));

    // 2. Aborted chunked push response must NOT emit a terminating 0\r\n\r\n chunk.
    const cid2 = try pump.openConn(10);
    while (pump.pollEvent()) |_| {}
    _ = try pump.feedRaw(cid2, "GET /abort HTTP/1.1\r\nHost: local\r\n\r\n", 11);
    while (pump.pollEvent()) |_| {}
    try pump.beginPushResponseHead(cid2, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", true, false);
    try std.testing.expectEqual(@as(usize, 5), try pump.pushResponseBytes(cid2, 0, "hello"));
    pump.abortPushResponse(cid2, 0);

    var abort_out: [512]u8 = undefined;
    var abort_len: usize = 0;
    while (true) {
        const d = pump.drainRaw(cid2, abort_out[abort_len..]);
        if (d == 0) break;
        abort_len += d;
    }
    try std.testing.expect(std.mem.indexOf(u8, abort_out[0..abort_len], "5\r\nhello\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, abort_out[0..abort_len], "0\r\n\r\n") == null);
    try std.testing.expectEqual(@as(u64, 1), pump.body_stream_errors);
}

test "StreamPump streams HTTP/1 fixed-length and chunked request bodies above req_buf_bytes when enabled" {
    const Pump = StreamPump(PassThroughFilter, 4, 16);
    var pump = try std.testing.allocator.create(Pump);
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{
        .idle_timeout_ns = 5_000_000_000,
        .request_timeout_ns = 5_000_000_000,
        .max_body_bytes = 4096,
    });
    pump.setStreamRequestBodies(true);
    defer pump.deinit();

    // 1. Fixed Content-Length > req_buf_bytes (64 KiB)
    const cid1 = try pump.openConn(10);
    _ = pump.pollEvent(); // connected
    const total_len: usize = 64 * 1024;
    const hdr = "POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: 65536\r\n\r\n";
    _ = try pump.feedRaw(cid1, hdr, 20);
    const ev1 = pump.pollEvent().?;
    try std.testing.expect(ev1 == .http_request);
    try std.testing.expect(ev1.http_request.body_streaming);
    try std.testing.expectEqual(@as(?u64, total_len), ev1.http_request.content_length);
    try std.testing.expectEqualStrings(hdr, pump.requestBytes(ev1.http_request).?);

    var sent: usize = 0;
    var received: usize = 0;
    var src_chunk: [4096]u8 = undefined;
    var dst_chunk: [3000]u8 = undefined;
    var expected_hasher = std.hash.Wyhash.init(0);
    var actual_hasher = std.hash.Wyhash.init(0);
    var fixed_iters: u32 = 0;
    while (received < total_len) {
        fixed_iters += 1;
        if (fixed_iters > 4096) return error.TestTimedOut;
        if (sent < total_len) {
            const n = @min(src_chunk.len, total_len - sent);
            for (0..n) |i| src_chunk[i] = @truncate((sent + i) *% 31 +% 7);
            const fed = try pump.feedRaw(cid1, src_chunk[0..n], 30);
            if (fed > 0) {
                expected_hasher.update(src_chunk[0..fed]);
                sent += fed;
            }
        }
        switch (pump.readRequestBody(cid1, 0, &dst_chunk)) {
            .bytes => |n| {
                actual_hasher.update(dst_chunk[0..n]);
                received += n;
            },
            .would_block => {},
            .eof => break,
            .err => return error.UnexpectedStreamError,
        }
    }
    try std.testing.expectEqual(total_len, received);
    try std.testing.expectEqual(expected_hasher.final(), actual_hasher.final());
    try std.testing.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid1, 0, &dst_chunk));
    pump.closeConn(cid1);
    _ = pump.pollEvent();

    // 2. Chunked request body > req_buf_bytes promotes cleanly and decodes exact bytes
    const cid2 = try pump.openConn(40);
    _ = pump.pollEvent(); // connected
    const chunked_hdr = "POST /chunked HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n";
    _ = try pump.feedRaw(cid2, chunked_hdr, 50);
    var dispatched: ?HttpRequestEvent = null;
    var c_sent: usize = 0;
    var c_recv: usize = 0;
    var c_exp = std.hash.Wyhash.init(1);
    var c_act = std.hash.Wyhash.init(1);
    var encoded_chunk: [4200]u8 = undefined;
    var e_off: usize = 0;
    var e_len: usize = 0;
    var sent_term = false;
    var chunk_iters: u32 = 0;
    while (true) {
        chunk_iters += 1;
        if (chunk_iters > 4096) return error.TestTimedOut;
        if (e_off == e_len) {
            if (c_sent < total_len) {
                const payload_n = @min(@as(usize, 4096), total_len - c_sent);
                for (0..payload_n) |i| src_chunk[i] = @truncate((c_sent + i) *% 17 +% 3);
                c_exp.update(src_chunk[0..payload_n]);
                c_sent += payload_n;
                var w = std.Io.Writer.fixed(&encoded_chunk);
                try w.print("{x}\r\n", .{payload_n});
                try w.writeAll(src_chunk[0..payload_n]);
                try w.writeAll("\r\n");
                e_off = 0;
                e_len = w.buffered().len;
            } else if (!sent_term) {
                @memcpy(encoded_chunk[0..5], "0\r\n\r\n");
                e_off = 0;
                e_len = 5;
                sent_term = true;
            }
        }
        if (e_off < e_len) {
            const fed = try pump.feedRaw(cid2, encoded_chunk[e_off..e_len], 60);
            e_off += fed;
        }
        if (dispatched == null) {
            if (pump.pollEvent()) |ev| {
                if (ev == .http_request) dispatched = ev.http_request;
            }
        }
        if (dispatched) |req_ev| {
            try std.testing.expect(req_ev.body_streaming);
            try std.testing.expectEqual(@as(?u64, null), req_ev.content_length);
            switch (pump.readRequestBody(cid2, 0, &dst_chunk)) {
                .bytes => |n| {
                    c_act.update(dst_chunk[0..n]);
                    c_recv += n;
                },
                .would_block => {},
                .eof => break,
                .err => return error.UnexpectedStreamError,
            }
        }
    }
    try std.testing.expectEqual(total_len, c_recv);
    try std.testing.expectEqual(c_exp.final(), c_act.final());
    pump.closeConn(cid2);
    _ = pump.pollEvent();

    // 3. Fixed-length read invalidates requestBytes once req_buf is consumed, while isRequestLive stays true.
    const cid3 = try pump.openConn(70);
    _ = pump.pollEvent();
    const fix_hdr = "POST /fix HTTP/1.1\r\nHost: test\r\nContent-Length: 20000\r\n\r\n";
    _ = try pump.feedRaw(cid3, fix_hdr ++ "hello", 80);
    const ev3 = pump.pollEvent().?.http_request;
    try std.testing.expectEqualStrings("/fix", pump.requestView(ev3).?.head.path);
    try std.testing.expect(pump.requestBytes(ev3) != null);
    try std.testing.expect(pump.isRequestLive(ev3));
    const r3 = pump.readRequestBody(cid3, 0, &dst_chunk);
    try std.testing.expectEqual(RequestBodyRead{ .bytes = 5 }, r3);
    try std.testing.expect(pump.requestView(ev3) == null);
    try std.testing.expect(pump.requestBytes(ev3) == null);
    try std.testing.expect(pump.isRequestLive(ev3));
    pump.closeConn(cid3);
    _ = pump.pollEvent();

    // 4. Chunked Expect: 100-continue dispatches immediately on headers without waiting for body bytes.
    const cid4 = try pump.openConn(90);
    _ = pump.pollEvent();
    const exp_hdr = "POST /exp HTTP/1.1\r\nHost: test\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    _ = try pump.feedRaw(cid4, exp_hdr, 100);
    const ev4 = pump.pollEvent().?.http_request;
    try std.testing.expect(ev4.body_streaming);
    try std.testing.expectEqual(@as(?u64, null), ev4.content_length);
    pump.sendInterimContinue(cid4, 0);
    var cont_out: [64]u8 = undefined;
    const cn = pump.drainRaw(cid4, &cont_out);
    try std.testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", cont_out[0..cn]);
    pump.closeConn(cid4);
    _ = pump.pollEvent();

    // 5. Local non-upstream Expect: 100-continue within max_body_bytes transitions back to buffered mode.
    const cid5 = try pump.openConn(110);
    _ = pump.pollEvent();
    const local_exp = "PUT /admin/routes HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nContent-Length: 11\r\n\r\n";
    _ = try pump.feedRaw(cid5, local_exp, 120);
    const ev5_stream = pump.pollEvent().?.http_request;
    try std.testing.expect(ev5_stream.body_streaming);
    try std.testing.expectEqual(@as(?u64, 11), ev5_stream.content_length);
    try pump.continueAndBufferRequest(cid5, 0);
    const cn5 = pump.drainRaw(cid5, &cont_out);
    try std.testing.expectEqualStrings("HTTP/1.1 100 Continue\r\n\r\n", cont_out[0..cn5]);
    _ = try pump.feedRaw(cid5, "hello world", 130);
    const ev5_buf = pump.pollEvent().?.http_request;
    try std.testing.expect(!ev5_buf.body_streaming);
    try std.testing.expectEqualStrings(local_exp ++ "hello world", pump.requestBytes(ev5_buf).?);
    pump.closeConn(cid5);
    _ = pump.pollEvent();

    // 6. Local chunked Expect: 100-continue that overflows max_body_bytes gets 413 instead of re-streaming.
    const cid6 = try pump.openConn(140);
    _ = pump.pollEvent();
    const local_chunk_exp = "PUT /admin/routes HTTP/1.1\r\nHost: localhost\r\nExpect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n";
    _ = try pump.feedRaw(cid6, local_chunk_exp, 150);
    const ev6_stream = pump.pollEvent().?.http_request;
    try std.testing.expect(ev6_stream.body_streaming);
    try pump.continueAndBufferRequest(cid6, 0);
    _ = pump.drainRaw(cid6, &cont_out);
    var big_chunk: [4200]u8 = undefined;
    var cw = std.Io.Writer.fixed(&big_chunk);
    try cw.print("{x}\r\n", .{@as(usize, 4100)});
    @memset(big_chunk[cw.buffered().len .. cw.buffered().len + 4100], 'A');
    const chunk_end = cw.buffered().len + 4100;
    @memcpy(big_chunk[chunk_end .. chunk_end + 7], "\r\n0\r\n\r\n");
    _ = try pump.feedRaw(cid6, big_chunk[0 .. chunk_end + 7], 160);
    try std.testing.expect(pump.pollEvent() == null);
    var err_out: [256]u8 = undefined;
    const en6 = pump.drainRaw(cid6, &err_out);
    try std.testing.expect(std.mem.indexOf(u8, err_out[0..en6], "413 Payload Too Large") != null);
}

test "H2 upload blocks refuse only excess uploads and return after timeout and close" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 16);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true, .idle_timeout_ns = 1000, .request_timeout_ns = 100 });
    defer pump.deinit();
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    const slot = &pump.slots[0];
    slot.handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    _ = try pump.feedRaw(cid, preface, 1);
    // Simulate other clients occupying all but one loan. The literal HPACK
    // field x contains 8192 'v' bytes, crossing the inline upload boundary.
    for (pump.h2_uploads[1..]) |*block| block.occupied = true;
    defer for (pump.h2_uploads[1..]) |*block| {
        block.occupied = false;
    };
    const block = &pump.h2_uploads[0];
    const value: [8192]u8 = @splat('v');
    var frame = "\x00\x20\x0c\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x\x00\x01x\x7f\x81\x3f".* ++ value;
    _ = try pump.feedRaw(cid, &frame, 2);
    try t.expect(block.occupied);
    try t.expect(!slot.findH2Stream(1).?.request_dispatched);
    frame[8] = 3;
    _ = try pump.feedRaw(cid, &frame, 3);
    var tx: [256]u8 = undefined;
    const n = pump.drainRaw(cid, &tx);
    const refused = "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x07";
    try t.expect(std.mem.indexOf(u8, tx[0..n], refused) != null);
    try t.expect(slot.findH2Stream(3) == null);
    try t.expect(pump.pollEvent() == null);

    frame[4] = 5;
    frame[8] = 5;
    _ = try pump.feedRaw(cid, &frame, 4);
    const sibling = pump.pollEvent().?.http_request;
    try t.expectEqual(5, sibling.stream_id);
    try t.expectEqualStrings(&value, pump.requestView(sibling).?.head.getHeader("x").?);
    try t.expect(slot.findH2Stream(5).?.upload == null);
    @memset(&block.data, 0xa5);
    _ = pump.tick(103);
    try t.expect(slot.active and !block.occupied);
    try t.expect(std.mem.allEqual(u8, &block.data, 0));
    try t.expect(pump.requestView(sibling) != null);

    frame[4] = 4;
    frame[8] = 7;
    _ = try pump.feedRaw(cid, &frame, 104);
    try t.expect(block.occupied);
    const data = "\x00\x00\x04\x00\x01\x00\x00\x00\x07body";
    _ = try pump.feedRaw(cid, data, 105);
    const retried = pump.pollEvent().?.http_request;
    try t.expectEqual(7, retried.stream_id);
    try t.expectEqualStrings("body", pump.requestView(retried).?.body);
    const bytes = pump.requestBytes(retried).?;
    try t.expect(std.mem.endsWith(u8, bytes, "Content-Length: 4\r\n\r\nbody"));
    try t.expectEqualStrings("body", pump.requestView(retried).?.body);
    pump.closeConn(cid);
    try t.expect(!block.occupied and std.mem.allEqual(u8, &block.data, 0));
    try t.expect(pump.requestView(retried) == null);
}

test "H2 response bounds reject oversized names and aggregate values before submission" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true });
    defer pump.deinit();
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    const batch = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x01x";
    _ = try pump.feedRaw(cid, batch, 1);
    const ev = pump.pollEvent().?.http_request;
    const Producer = struct {
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            unreachable;
        }

        fn release(ctx: *anyopaque) void {
            const count: *usize = @ptrCast(@alignCast(ctx));
            count.* += 1;
        }
    };
    var count: usize = 0;
    var response = http_server.Response{
        .status = 201,
        .body = .{ .stream = .{ .ctx = &count, .nextFn = Producer.next, .releaseFn = Producer.release } },
    };
    const name: [9 * 1024]u8 = @splat('x');
    try t.expect(response.addHeader(&name, "1"));
    try t.expect(response.addHeader(&name, "2"));
    try t.expectEqual(500, try pump.respondStreamWithStatus(cid, ev.stream_id, &response));
    var tx: [1024]u8 = undefined;
    const n = pump.drainRaw(cid, &tx);
    try t.expect(std.mem.indexOf(u8, tx[0..n], "internal error") != null);
    _ = try pump.feedRaw(cid, "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x", 2);
    const second = pump.pollEvent().?.http_request;
    const value: [32 * 1024]u8 = @splat('v');
    var large = http_server.Response{ .status = 201, .content_type = &value };
    try t.expect(large.addHeader("x", &value));
    try t.expectError(error.BufferTooSmall, pump.beginPushH2Response(cid, second.stream_id, &large, false));
    try t.expectEqual(500, try pump.respondStreamWithStatus(cid, second.stream_id, &large));
    try t.expect(std.mem.indexOf(u8, tx[0..pump.drainRaw(cid, &tx)], "internal error") != null);
    pump.closeConn(cid);
    try t.expectEqual(1, count);
}

test "H2 classic CONNECT preserves the embedded target and response status survives release" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 4);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true });
    defer pump.deinit();
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    const batch = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00" ++
        "\x00\x00\x15\x01\x05\x00\x00\x00\x01\x02\x07CONNECT\x01\x05x:443\x00\x01x\x01v";
    _ = try pump.feedRaw(cid, batch, 1);
    const ev = pump.pollEvent().?.http_request;
    const view = pump.requestView(ev).?;
    try t.expectEqualStrings("CONNECT", view.head.methodToken());
    try t.expectEqualStrings("x:443", view.head.authority.?);
    try t.expectEqualStrings("/", view.head.path);
    try t.expectEqualStrings("v", view.head.getHeader("x").?);
    try t.expect(std.mem.startsWith(u8, pump.requestBytes(ev).?, "CONNECT / HTTP/1.1\r\nHost: x:443\r\n"));
    const Producer = struct {
        fn next(_: *anyopaque, _: []u8) anyerror!?u32 {
            unreachable;
        }
        fn release(ctx: *anyopaque) void {
            const response: *http_server.Response = @ptrCast(@alignCast(ctx));
            response.status = 599;
        }
    };
    var response = http_server.Response{ .status = 204 };
    response.body = .{ .stream = .{ .ctx = &response, .nextFn = Producer.next, .releaseFn = Producer.release } };
    try t.expectEqual(204, try pump.respondStreamWithStatus(cid, ev.stream_id, &response));
    try t.expectEqual(599, response.status);
}

test "H2 rejected generated framing cannot redispatch at END_STREAM" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 8);
    const pump = try t.allocator.create(Pump);
    defer t.allocator.destroy(pump);
    try pump.initInPlace(t.io, .{ .enable_h2 = true });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    pump.slots[0].handshake_done = true;
    try t.expect(Pump.h2_ops.initSlotH2(pump, 0, 1));
    var data: [1024]u8 = undefined;
    var w = std.Io.Writer.fixed(&data);
    try w.writeAll("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00");
    // 6 pseudo-field bytes + 21 Expect bytes + 62 five-byte literal fields.
    try w.writeAll("\x00\x01\x51\x01\x04\x00\x00\x00\x01\x83\x87\x84\x01\x01x");
    try w.writeAll("\x00\x06expect\x0c100-continue");
    for (0..62) |_| try w.writeAll("\x00\x01x\x01v");
    try w.writeAll("\x00\x00\x00\x00\x01\x00\x00\x00\x01");
    try w.writeAll("\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x");
    _ = try pump.feedRaw(cid, w.buffered(), 1);
    const event = pump.pollEvent() orelse return error.SiblingBlocked;
    try t.expectEqual(3, event.http_request.stream_id);
    try t.expect(pump.pollEvent() == null);
    var out: [512]u8 = undefined;
    const n = pump.drainRaw(cid, &out);
    try t.expect(std.mem.indexOf(u8, out[0..n], "headers too large") != null);
}

test "buffered chunked input advances once per fragment and dispatches only after trailers" {
    const Pump = StreamPump(PassThroughFilter, 1, 16);
    const pump = try std.testing.allocator.create(Pump);
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{ .max_body_bytes = 4096 });
    defer pump.deinit();
    const cid = try pump.openConn(1);
    _ = pump.pollEvent();
    const head = "POST /upload HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n";
    const chunk = "1;x=y\r\na\r\n";
    const end = "0\r\nX-End: yes\r\n\r\n";
    var body: [chunk.len * 256 + end.len]u8 = undefined;
    for (0..256) |i| @memcpy(body[i * chunk.len ..][0..chunk.len], chunk);
    @memcpy(body[chunk.len * 256 ..], end);
    const payload: [256]u8 = @splat('a');
    _ = try pump.feedRaw(cid, head, 2);
    for (0..body.len) |i| {
        try std.testing.expect(pump.pollEvent() == null);
        try std.testing.expectEqual(1, try pump.feedRaw(cid, body[i..][0..1], 3));
        if (i + 1 < body.len) try std.testing.expectEqual(head.len + i + 1, pump.slots[0].req_body_off);
    }
    const req = pump.pollEvent().?.http_request;
    try std.testing.expect(!req.body_streaming);
    try std.testing.expectEqualStrings("POST /upload HTTP/1.1\r\nHost: test\r\nContent-Length: 256\r\n\r\n" ++ payload, pump.requestBytes(req).?);
    try std.testing.expect(pump.pollEvent() == null);
}

test "fragmented chunks promote cumulatively after keepalive and replay the full wire body" {
    var pump = try StreamPump(PassThroughFilter, 1, 2).init(std.testing.io, .{ .max_body_bytes = 3 });
    defer pump.deinit();
    pump.setStreamRequestBodies(true);
    const cid = try pump.openConn(0);
    _ = pump.pollEvent();
    const head = "POST /upload HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n";
    _ = try pump.feedRaw(cid, head ++ "3\r\nabc", 1);
    try std.testing.expect(pump.pollEvent() == null);
    _ = try pump.feedRaw(cid, "\r\n0\r\n\r\n", 2);
    const first = pump.pollEvent().?.http_request;
    try std.testing.expect(!first.body_streaming);
    try std.testing.expect(pump.canReuseHttp1(cid));
    try pump.beginReusablePushResponseHead(cid, "HTTP/1.1 204 No Content\r\n\r\n", false, true);
    try pump.finishPushResponse(cid, 0);
    var out: [128]u8 = undefined;
    _ = pump.drainRaw(cid, &out);
    _ = try pump.feedRaw(cid, head ++ "2\r\nab\r\n2\r\nc", 3);
    try std.testing.expect(pump.pollEvent() == null);
    _ = try pump.feedRaw(cid, "d\r\n0\r\nX-End: yes\r\n\r\n", 4);
    const second = pump.pollEvent().?.http_request;
    try std.testing.expect(second.body_streaming);
    try std.testing.expectEqualStrings(head, pump.requestBytes(second).?);
    try std.testing.expectEqualStrings("abcd", out[0..pump.readRequestBody(cid, 0, &out).bytes]);
    try std.testing.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 0, &out));
    try std.testing.expect(pump.pollEvent() == null);
}

test "buffered chunks reject malformed split trailers and bytes beyond the terminator" {
    for ([_][]const u8{ "\r\n\r\n", ": yes\r\n\r\nextra" }) |tail| {
        var pump = try StreamPump(PassThroughFilter, 1, 2).init(std.testing.io, .{});
        defer pump.deinit();
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(cid, "POST / HTTP/1.1\r\nHost: test\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX-End", 1);
        try std.testing.expect(pump.pollEvent() == null);
        _ = try pump.feedRaw(cid, tail, 2);
        try std.testing.expect(pump.pollEvent() == null);
        var out: [256]u8 = undefined;
        try std.testing.expect(std.mem.startsWith(u8, out[0..pump.drainRaw(cid, &out)], "HTTP/1.1 400 Bad Request"));
    }
}

test "reopened H2 slots expose no previous request, response or upload" {
    if (comptime !build_options.enable_h2) return;
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 2);
    const pump = try std.testing.allocator.create(Pump);
    defer std.testing.allocator.destroy(pump);
    try pump.initInPlace(std.testing.io, .{ .enable_h2 = true });
    defer pump.deinit();
    const slot = &pump.slots[0];
    const first = try pump.openConn(1);
    _ = pump.pollEvent();
    for (0..h2_streams_max) |i| {
        const st = slot.getOrAllocH2Stream(@intCast(2 * i + 1), 2).?;
        st.upload = &pump.h2_uploads[i];
        st.upload.?.occupied = true;
        st.upload.?.data[0] = 'u';
        st.storage[0] = 's';
        st.raw_req_len = 1;
        st.resp_buf[0] = 'r';
        st.resp_len = 1;
        st.trailer_buf[0] = 't';
        st.trailer_len = 1;
        st.request_ready = true;
    }
    pump.closeConn(first);
    _ = pump.pollEvent();
    for (&slot.h2_streams, 0..) |*st, i| {
        try std.testing.expect(!pump.h2_uploads[i].occupied and pump.h2_uploads[i].data[0] == 0);
        try std.testing.expect(st.storage[0] == 0 and st.trailer_buf[0] == 0);
    }
    const second = try pump.openConn(3);
    try std.testing.expectEqual(second, pump.pollEvent().?.connected.conn_id);
    try std.testing.expect(!slot.hasAnyActiveH2Stream() and !slot.hasPendingTx());
    for (0..h2_streams_max) |i| {
        const id: i32 = @intCast(2 * i + 1);
        try std.testing.expect(slot.findH2Stream(id) == null);
        const st = slot.getOrAllocH2Stream(id, 4).?;
        try std.testing.expect(st.upload == null and st.body_stream == .none);
        try std.testing.expect(!st.request_ready and st.raw_req_len == 0 and st.trailer_len == 0);
        var source = c.nghttp2_data_source{ .ptr = st };
        var flags: u32 = 0;
        var out = [_]u8{'x'};
        try std.testing.expectEqual(0, h2DataReadCb(null, id, &out, out.len, &flags, &source, null));
        try std.testing.expectEqual('x', out[0]);
    }
}

fn selectUpload(method: []const u8, target: []const u8) bool {
    return std.mem.eql(u8, method, "POST") and std.mem.eql(u8, target, "/u?q");
}

test "application HTTP/1 streams tiny requests once across every body split and deferred delivery" {
    const t = std.testing;
    inline for (.{ false, true }) |chunked| {
        const framing = if (chunked) "Transfer-Encoding: chunked\r\nExpect: 100-continue" else "Content-Length: 2";
        const head = "POST /u?q HTTP/1.1\r\nHost: x\r\n" ++ framing ++ "\r\n\r\n";
        const body = if (chunked) "1\r\na\r\n1\r\nb\r\n0\r\nX-T: t\r\n\r\n" else "ab";
        const request = head ++ body;
        for (0..body.len + 1) |split| {
            var pump = try HttpPump(1, 1).init(t.io, .{ .max_body_bytes = 2 });
            defer pump.deinit();
            pump.setApplicationBodyPolicy(selectUpload);
            const cid = try pump.openConn(0);
            _ = try pump.feedRaw(cid, request[0..5], 10);
            _ = try pump.feedRaw(cid, request[5 .. head.len + split], 20);
            try t.expect(pump.slots[0].request_ready);
            try t.expect(pump.pollEvent().? == .connected);
            const ev = pump.pollEvent().?.http_request;
            try t.expectEqual(10, pump.applicationRequestStartedNs(ev));
            try t.expectEqual(20, ev.now_ns);
            try t.expect(ev.body_streaming);
            try t.expectEqual(@as(?u64, if (chunked) null else 2), ev.content_length);
            try t.expectEqualStrings(head, pump.requestBytes(ev).?);
            var out: [64]u8 = undefined;
            try t.expectEqual(0, pump.drainRaw(cid, &out));
            var n: usize = 0;
            var fed = split == body.len;
            while (true) {
                switch (pump.readRequestBody(cid, 0, out[n..][0..1])) {
                    .bytes => |count| n += count,
                    .would_block => {
                        try t.expect(!fed);
                        _ = try pump.feedRaw(cid, body[split..], 30);
                        fed = true;
                    },
                    .eof => break,
                    .err => return error.UnexpectedBodyError,
                }
            }
            try t.expect(fed);
            try t.expectEqualStrings("ab", out[0..n]);
            try t.expect(pump.pollEvent() == null);
            pump.closeConn(cid);
            try t.expectEqual(ev.now_ns, pump.applicationRequestStartedNs(ev));
        }
    }
}

test "application HTTP/1 leaves sibling bodies buffered and enforces their cap" {
    const t = std.testing;
    for ([_][]const u8{ "post /u?q", "PUT /u?q", "POST /other" }) |line| {
        for ([_]bool{ false, true }) |chunked| {
            for ([_]bool{ false, true }) |large| {
                var pump = try HttpPump(1, 2).init(t.io, .{ .max_body_bytes = 1 });
                defer pump.deinit();
                pump.setApplicationBodyPolicy(selectUpload);
                const cid = try pump.openConn(0);
                _ = pump.pollEvent();
                _ = try pump.feedRaw(cid, line, 1);
                _ = try pump.feedRaw(cid, " HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\n", 2);
                _ = try pump.feedRaw(cid, if (chunked) "Transfer-Encoding: chunked\r\n\r\n" else if (large) "Content-Length: 2\r\n\r\n" else "Content-Length: 1\r\n\r\n", 3);
                try t.expect(pump.pollEvent() == null);
                var out: [256]u8 = undefined;
                if (chunked or !large) {
                    try t.expectEqual(0, pump.drainRaw(cid, &out));
                    _ = try pump.feedRaw(cid, if (!chunked) "x" else if (large) "2\r\nxy\r\n0\r\n\r\n" else "1\r\nx\r\n0\r\n\r\n", 4);
                }
                if (large) {
                    try t.expect(std.mem.startsWith(u8, out[0..pump.drainRaw(cid, &out)], "HTTP/1.1 413"));
                } else {
                    const ev = pump.pollEvent().?.http_request;
                    try t.expect(!ev.body_streaming);
                    try t.expectEqualStrings("x", pump.requestView(ev).?.body);
                    try t.expectEqual(1, pump.applicationRequestStartedNs(ev));
                }
            }
        }
    }
}

test "application HTTP/1 preserves wide lengths, rejects malformed chunks and skips empty bodies" {
    const t = std.testing;
    const head = "POST /u?q HTTP/1.1\r\nHost: x\r\n";
    for ([_][]const u8{ "\r\n", "Content-Length: 0\r\n\r\n", "Content-Length: 4294967297\r\n\r\n", "Transfer-Encoding: chunked\r\n\r\nz\r\n" }, 0..) |tail, i| {
        var pump = try HttpPump(1, 2).init(t.io, .{ .max_body_bytes = 1 });
        defer pump.deinit();
        pump.setApplicationBodyPolicy(selectUpload);
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        _ = try pump.feedRaw(cid, head, 1);
        _ = try pump.feedRaw(cid, tail, 2);
        const ev = pump.pollEvent().?.http_request;
        try t.expectEqual(i >= 2, ev.body_streaming);
        var out: [1]u8 = undefined;
        if (i == 2) {
            try t.expectEqual(4294967297, ev.content_length.?);
            try t.expectEqual(RequestBodyRead.would_block, pump.readRequestBody(cid, 0, &out));
        }
        if (i == 3) try t.expectEqual(RequestBodyRead.err, pump.readRequestBody(cid, 0, &out));
    }
}

const ApplicationH2 = struct {
    const Filter = struct {
        pub const Config = PassThroughFilter.Config;
        pub const Context = PassThroughFilter.Context;
        pub const ConnState = PassThroughFilter.ConnState;
    };
    const Pump = StreamPump(Filter, 1, 1);
    const preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00";
    const ack = "\x00\x00\x00\x04\x01\x00\x00\x00\x00";
    const target = "\x87\x04\x04/u?q\x01\x01x";
    const expect = "\x0f\x14\x0c100-continue";
    const upload = "\x00\x00\x0b\x01\x04\x00\x00\x00\x01\x83" ++ target;
    const end = "\x00\x00\x01\x00\x01\x00\x00\x00\x01x";

    const PairPump = StreamPump(Filter, 2, 1);

    fn open(pump: *Pump) !ConnId {
        try pump.initInPlace(std.testing.io, .{ .enable_h2 = true, .max_body_bytes = 1 });
        errdefer pump.deinit();
        pump.setApplicationBodyPolicy(selectUpload);
        return connect(pump, 0);
    }

    fn openPair(pump: *PairPump) ![2]ConnId {
        try pump.initInPlace(std.testing.io, .{ .enable_h2 = true, .max_body_bytes = 1 });
        errdefer pump.deinit();
        pump.setApplicationBodyPolicy(selectUpload);
        return .{ try connect(pump, 0), try connect(pump, 1) };
    }

    fn connect(pump: anytype, idx: usize) !ConnId {
        const cid = try pump.openConn(0);
        _ = pump.pollEvent();
        pump.slots[idx].handshake_done = true;
        try std.testing.expect(@TypeOf(pump.*).h2_ops.initSlotH2(pump, idx, 1));
        _ = try pump.feedRaw(cid, preface, 1);
        return cid;
    }

    fn flush(pump: anytype, cid: ConnId, out: []u8) []const u8 {
        var len: usize = 0;
        while (len < out.len) {
            const n = pump.drainRaw(cid, out[len..]);
            if (n == 0) break;
            len += n;
        }
        return out[0..len];
    }
};

test "application HTTP/2 publishes before DATA and preserves pending coalesced uploads" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    var pump: h.Pump = undefined;
    const cid = try h.open(&pump);
    defer pump.deinit();
    var buf: [256]u8 = undefined;
    try t.expect(pump.drainRaw(cid, &buf) != 0);
    const fixed = "\x00\x00\x1e\x01\x04\x00\x00\x00\x01\x83" ++ h.target ++ "\x0f\x0d\x011" ++ h.expect;
    _ = try pump.feedRaw(cid, h.ack ++ fixed[0..12], 10);
    try t.expect(pump.pollEvent() == null);
    _ = try pump.feedRaw(cid, fixed[12..], 20);
    const first = pump.pollEvent().?.http_request;
    try t.expect(first.body_streaming and first.content_length.? == 1);
    try t.expectEqual(10, pump.applicationRequestStartedNs(first));
    try t.expectEqual(20, first.now_ns);
    try t.expectEqualStrings("/u?q", pump.requestView(first).?.head.path);
    try t.expectEqual(0, pump.drainRaw(cid, &buf));
    try t.expectEqual(RequestBodyRead.would_block, pump.readRequestBody(cid, 1, &buf));
    _ = try pump.feedRaw(cid, h.end, 30);
    try t.expectEqualStrings("x", buf[0..pump.readRequestBody(cid, 1, &buf).bytes]);
    try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 1, &buf));
    try t.expect(pump.pollEvent() == null);

    const empty = "\x00\x00\x0b\x01\x05\x00\x00\x00\x03\x83" ++ h.target;
    const unknown = "\x00\x00\x0b\x01\x04\x00\x00\x00\x05\x83" ++ h.target;
    const data = "\x00\x00\x02\x00\x01\x00\x00\x00\x05ab";
    _ = try pump.feedRaw(cid, empty ++ unknown ++ data, 40);
    try t.expect(pump.slots[0].findH2Stream(5).?.request_ready);
    try t.expect(!pump.pollEvent().?.http_request.body_streaming);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(ev.stream_id == 5 and ev.body_streaming and ev.content_length == null);
    try t.expectEqual(0, pump.requestView(ev).?.body.len);
    try t.expectEqualStrings("ab", buf[0..pump.readRequestBody(cid, 5, &buf).bytes]);
    try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 5, &buf));
    try t.expect(pump.pollEvent() == null);
}

test "application HTTP/2 buffers other methods through END_STREAM even with Expect or overflow" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    const sibling = "\x00\x00\x1f\x01\x04\x00\x00\x00\x01\x02\x04post" ++ h.target ++ h.expect;
    const too_large = "\x00\x00\x0f\x01\x04\x00\x00\x00\x01\x82" ++ h.target ++ "\x0f\x0d\x012";
    for ([_][]const u8{ sibling, sibling, too_large }, 0..) |headers, i| {
        var pump: h.Pump = undefined;
        const cid = try h.open(&pump);
        defer pump.deinit();
        _ = try pump.feedRaw(cid, headers, 2);
        try t.expect(pump.pollEvent() == null);
        try t.expect(pump.slots[0].h2_cb_ctx.early_index == null);
        if (i == 0) {
            _ = try pump.feedRaw(cid, h.end, 3);
            const ev = pump.pollEvent().?.http_request;
            try t.expect(!ev.body_streaming);
            try t.expectEqualStrings("x", pump.requestView(ev).?.body);
            try t.expectEqual(2, pump.applicationRequestStartedNs(ev));
        } else {
            _ = try pump.feedRaw(cid, "\x00\x00\x02\x00\x00\x00\x00\x00\x01ab", 3);
            try t.expect(pump.pollEvent() == null);
            try t.expect(pump.slots[0].findH2Stream(1).?.body_overflow);
            _ = try pump.feedRaw(cid, "\x00\x00\x00\x00\x01\x00\x00\x00\x01", 4);
            try t.expect(pump.pollEvent() == null);
            var buf: [512]u8 = undefined;
            try t.expect(std.mem.indexOf(u8, buf[0..pump.drainRaw(cid, &buf)], "payload too large") != null);
        }
    }
}

test "application HTTP/2 drains pre-ACK spill before the stream buffer without more ingress" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    var pump: h.Pump = undefined;
    const cid = try h.open(&pump);
    defer pump.deinit();
    const data = "\x00\x28\x00\x00\x00\x00\x00\x00\x01" ++ @as([8192]u8, @splat('a')) ++ @as([2048]u8, @splat('b'));
    _ = try pump.feedRaw(cid, h.upload ++ data ++ h.ack, 2);
    try t.expect(pump.pollEvent().?.http_request.body_streaming);
    try t.expect(pump.slots[0].h2_cb_ctx.early_index != null);
    var buf: [8192]u8 = undefined;
    try t.expectEqual(buf.len, pump.readRequestBody(cid, 1, &buf).bytes);
    try t.expect(std.mem.allEqual(u8, &buf, 'a'));
    try t.expect(pump.slots[0].h2_cb_ctx.early_index == null);
    try t.expectEqual(2048, pump.readRequestBody(cid, 1, &buf).bytes);
    try t.expect(std.mem.allEqual(u8, buf[0..2048], 'b'));
    try t.expectEqual(RequestBodyRead.would_block, pump.readRequestBody(cid, 1, &buf));
    _ = try pump.feedRaw(cid, h.end, 3);
    try t.expectEqualStrings("x", buf[0..pump.readRequestBody(cid, 1, &buf).bytes]);
    try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 1, &buf));
    try t.expect(pump.pollEvent() == null);
}

test "application HTTP/2 preserves wide declared lengths and fails short uploads" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    var pump: h.Pump = undefined;
    const cid = try h.open(&pump);
    defer pump.deinit();
    const head = "\x00\x00\x18\x01\x04\x00\x00\x00\x01\x83" ++ h.target ++ "\x0f\x0d\x0a4294967297";
    _ = try pump.feedRaw(cid, h.ack ++ head, 2);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(ev.body_streaming);
    try t.expectEqual(4294967297, ev.content_length.?);
    try t.expectEqual(ev.content_length, pump.requestView(ev).?.head.content_length);
    _ = try pump.feedRaw(cid, h.end, 3);
    try t.expect(!pump.isRequestLive(ev));
    var buf: [8]u8 = undefined;
    try t.expectEqual(RequestBodyRead.err, pump.readRequestBody(cid, 1, &buf));
    try t.expect(pump.pollEvent() == null);
}

test "application HTTP/2 returns stream credit on reads while a tiny sibling completes" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    var pump: h.Pump = undefined;
    const cid = try h.open(&pump);
    defer pump.deinit();
    _ = try pump.feedRaw(cid, h.ack ++ h.upload, 2);
    const ev = pump.pollEvent().?.http_request;
    try t.expect(ev.body_streaming and ev.content_length == null);
    var buf: [8192]u8 = undefined;
    try t.expectEqual(RequestBodyRead.would_block, pump.readRequestBody(cid, 1, &buf));
    _ = pump.drainRaw(cid, &buf);

    const data = "\x00\x20\x00\x00\x00\x00\x00\x00\x01" ++ @as([8192]u8, @splat('a'));
    const tiny = "\x00\x00\x0f\x01\x04\x00\x00\x00\x03\x83" ++ h.target ++ "\x0f\x0d\x011" ++
        "\x00\x00\x01\x00\x01\x00\x00\x00\x03b";
    _ = try pump.feedRaw(cid, data ++ tiny, 3);
    const sibling = pump.pollEvent().?.http_request;
    try t.expect(sibling.stream_id == 3 and sibling.body_streaming and sibling.content_length.? == 1);
    try t.expectEqualStrings("b", buf[0..pump.readRequestBody(cid, 3, &buf).bytes]);
    try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 3, &buf));
    try t.expectEqual(0, pump.drainRaw(cid, &buf));

    try t.expectEqual(buf.len, pump.readRequestBody(cid, 1, &buf).bytes);
    try t.expect(std.mem.allEqual(u8, &buf, 'a'));
    const update = "\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x20\x00";
    try t.expectEqualSlices(u8, update, buf[0..pump.drainRaw(cid, &buf)]);
    try t.expect(pump.pollEvent() == null);
}

test "application HTTP/2 reset retires a paused upload without losing its sibling" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    var pump: h.Pump = undefined;
    const cid = try h.open(&pump);
    defer pump.deinit();
    _ = try pump.feedRaw(cid, h.ack ++ h.upload, 2);
    const ev = pump.pollEvent().?.http_request;
    const data = "\x00\x24\x00\x00\x00\x00\x00\x00\x01" ++ @as([9216]u8, @splat('a'));
    const sibling = "\x00\x00\x0b\x01\x04\x00\x00\x00\x03\x83" ++ h.target;
    _ = try pump.feedRaw(cid, data ++ sibling, 3);
    try t.expect(pump.isRequestLive(ev));
    const reset = "\x00\x00\x04\x03\x00\x00\x00\x00\x01\x00\x00\x00\x08";
    const end = "\x00\x00\x01\x00\x01\x00\x00\x00\x03b";
    _ = try pump.feedRaw(cid, reset ++ end, 4);
    try t.expect(pump.slots[0].backpressure_paused);
    const other = pump.pollEvent().?.http_request;
    try t.expect(!pump.isRequestLive(ev));
    try t.expect(other.stream_id == 3 and pump.isRequestLive(other));
    var buf: [1]u8 = undefined;
    try t.expectEqual(RequestBodyRead.err, pump.readRequestBody(cid, 1, &buf));
    try t.expectEqualStrings("b", buf[0..pump.readRequestBody(cid, 3, &buf).bytes]);
    try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 3, &buf));
    try pump.respondStream(cid, 3, &.{ .status = 204 });
}

test "upload drain preserves admitted H2 DATA across cancelled buffered siblings" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    for ([_]bool{ false, true }) |drain| {
        var pump: h.Pump = undefined;
        const cid = try h.open(&pump);
        defer pump.deinit();
        var buf: [256]u8 = undefined;
        _ = pump.drainRaw(cid, &buf);
        const post = "\x00\x00\x06\x01\x04\x00\x00\x00";
        const fields = "\x83\x87\x84\x01\x01x";
        const cancel = "\x00\x00\x04\x03\x00\x00\x00\x00";
        const code = "\x00\x00\x00\x08";
        _ = try pump.feedRaw(cid, h.ack ++ h.upload ++ post ++ "\x03" ++ fields, 2);
        const ev = pump.pollEvent().?.http_request;
        try t.expect(ev.body_streaming and ev.stream_id == 1);
        try t.expect(pump.slots[0].findH2Stream(3) != null);
        if (drain) pump.beginUploadDrain() else pump.stopAccepting();
        _ = try pump.feedRaw(cid, post ++ "\x05" ++ fields ++ post ++ "\x07" ++ fields, 3);
        _ = try pump.feedRaw(cid, cancel ++ "\x05" ++ code ++ cancel ++ "\x07" ++ code, 4);
        if (!drain) {
            try t.expectEqual(CloseReason.request_timeout, pump.pollEvent().?.closed.reason);
            continue;
        }
        try t.expect(pump.isRequestLive(ev));
        try t.expectEqual(0, pump.slots[0].h2_stream_timeouts);
        try t.expect(pump.slots[0].findH2Stream(3) == null);
        const get = "\x00\x00\x06\x01\x05\x00\x00\x00\x09\x82\x87\x84\x01\x01x";
        _ = try pump.feedRaw(cid, get ++ h.end, 5);
        try t.expect(pump.pollEvent() == null);
        const resets = buf[0..pump.drainRaw(cid, &buf)];
        for ([_]u8{ 3, 5, 7, 9 }) |id| {
            var refused = "\x00\x00\x04\x03\x00\x00\x00\x00\x00\x00\x00\x00\x07".*;
            refused[8] = id;
            try t.expect(std.mem.indexOf(u8, resets, &refused) != null);
        }
        try t.expectEqualStrings("x", buf[0..pump.readRequestBody(cid, 1, &buf).bytes]);
        try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cid, 1, &buf));
        try pump.respondStream(cid, 1, &.{ .status = 200, .body = .{ .slice = "done" } });
        pump.beginDrain();
        const data = "\x00\x00\x04\x00\x01\x00\x00\x00\x01done";
        try t.expect(std.mem.endsWith(u8, buf[0..pump.drainRaw(cid, &buf)], data));
        try t.expectEqual(0, pump.activeCount());
    }
}

test "upload drain closes idle HTTP/2 sessions beside a parked upload" {
    if (comptime !build_options.enable_h2) return;
    const t = std.testing;
    const h = ApplicationH2;
    const window = "\x00\x00\x06\x04\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x02";
    const get = "\x00\x00\x06\x01\x05\x00\x00\x00\x01\x82\x87\x84\x01\x01x";
    const sibling = "\x00\x00\x06\x01\x05\x00\x00\x00\x03\x82\x87\x84\x01\x01x";
    const partial = "\x00\x00\x06\x01\x04\x00\x00\x00\x03\x83\x87\x84\x01\x01x";
    const refused = "\x00\x00\x04\x03\x00\x00\x00\x00\x03\x00\x00\x00\x07";
    const Case = enum { idle, refused, active };
    for ([_]Case{ .idle, .refused, .active }) |case| {
        var pump: h.PairPump = undefined;
        const cids = try h.openPair(&pump);
        defer pump.deinit();
        var buf: [512]u8 = undefined;
        _ = try pump.feedRaw(cids[0], h.ack ++ h.upload, 2);
        const upload = pump.pollEvent().?.http_request;
        try t.expect(upload.body_streaming and upload.conn_id == cids[0]);
        _ = try pump.feedRaw(cids[1], h.ack ++ window ++ get, 2);
        try t.expectEqual(cids[1], pump.pollEvent().?.http_request.conn_id);
        _ = h.flush(&pump, cids[1], &buf);
        if (case != .active) {
            try pump.respondStream(cids[1], 1, &.{ .status = 204 });
            _ = h.flush(&pump, cids[1], &buf);
            try t.expect(!pump.slots[1].hasAnyActiveH2Stream());
        }
        if (case == .refused) {
            _ = try pump.feedRaw(cids[1], partial, 3);
            try t.expect(pump.slots[1].findH2Stream(3) != null);
        }
        pump.beginUploadDrain();
        switch (case) {
            .idle => {},
            .refused => {
                try t.expectEqual(2, pump.activeCount());
                try t.expect(std.mem.indexOf(u8, h.flush(&pump, cids[1], &buf), refused) != null);
            },
            .active => {
                try t.expectEqual(2, pump.activeCount());
                try t.expect(!pump.slots[1].close_after_flush);
                try pump.respondStream(cids[1], 1, &.{ .status = 200, .body = .{ .slice = "done" } });
                try t.expect(std.mem.endsWith(u8, h.flush(&pump, cids[1], &buf), "\x00\x00\x02\x00\x00\x00\x00\x00\x01do"));
                pump.beginUploadDrain();
                try t.expectEqual(2, pump.activeCount());
                _ = try pump.feedRaw(cids[1], sibling, 3);
                try t.expect(std.mem.indexOf(u8, h.flush(&pump, cids[1], &buf), refused) != null);
                const credit = "\x00\x00\x04\x08\x00\x00\x00\x00\x01\x00\x00\x00\x02";
                _ = try pump.feedRaw(cids[1], credit, 4);
                try t.expect(std.mem.endsWith(u8, h.flush(&pump, cids[1], &buf), "\x00\x00\x02\x00\x01\x00\x00\x00\x01ne"));
                try t.expectEqual(2, pump.activeCount());
                pump.beginUploadDrain();
            },
        }
        try t.expectEqual(1, pump.activeCount());
        const closed = pump.pollEvent().?.closed;
        try t.expect(closed.conn_id == cids[1] and closed.reason == .app_closed);
        try t.expect(pump.isRequestLive(upload));
        _ = try pump.feedRaw(cids[0], h.end, 5);
        try t.expectEqualStrings("x", buf[0..pump.readRequestBody(cids[0], 1, &buf).bytes]);
        try t.expectEqual(RequestBodyRead.eof, pump.readRequestBody(cids[0], 1, &buf));
    }
}
