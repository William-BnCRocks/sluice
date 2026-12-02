//! stream_pump: Single-threaded, pull-based, transport-agnostic event pump (`StreamPump`) supporting `SimNet` replay and live non-blocking `poll()`.

const std = @import("std");
const builtin = @import("builtin");
const assert = std.debug.assert;
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_wire = @import("http_wire");
const realtime = @import("realtime");
const tls = @import("tls");
const http_server = @import("root.zig");
const sp_wire = @import("stream_pump_wire.zig");

const c = sp_wire.c;

pub const ConnId = sp_wire.ConnId;
pub const conns_max_cap = sp_wire.conns_max_cap;
pub const events_max_cap = sp_wire.events_max_cap;
pub const req_buf_bytes = sp_wire.req_buf_bytes;
pub const tx_buf_bytes = sp_wire.tx_buf_bytes;
pub const ws_payload_bytes_max = sp_wire.ws_payload_bytes_max;
pub const h2_streams_max = sp_wire.h2_streams_max;
const h2_method_bytes = sp_wire.h2_method_bytes;
const h2_path_bytes = sp_wire.h2_path_bytes;
const h2_authority_bytes = sp_wire.h2_authority_bytes;
const h2_extra_header_bytes = sp_wire.h2_extra_header_bytes;
const h2_auth_line_bytes = sp_wire.h2_auth_line_bytes;
const h2_body_bytes = sp_wire.h2_body_bytes;
pub const h2_raw_req_bytes = sp_wire.h2_raw_req_bytes;
pub const h2_resp_buf_bytes = sp_wire.h2_resp_buf_bytes;

pub const HandshakeResult = sp_wire.HandshakeResult;
pub const ReadResult = sp_wire.ReadResult;
pub const ConnMode = sp_wire.ConnMode;
pub const CloseReason = sp_wire.CloseReason;
pub const HttpRequestEvent = sp_wire.HttpRequestEvent;
pub const WsFrameEvent = sp_wire.WsFrameEvent;
pub const StreamPumpEvent = sp_wire.StreamPumpEvent;
pub const PassThroughFilter = sp_wire.PassThroughFilter;
pub const normalizeDechunkedRequest = sp_wire.normalizeDechunkedRequest;

const BodyStreamState = sp_wire.BodyStreamState;
const H2StreamSlot = sp_wire.H2StreamSlot;
const isBodylessStatus = sp_wire.isBodylessStatus;
const forbidsContentLengthHeader = sp_wire.forbidsContentLengthHeader;
const releaseResponseBodyIfStream = sp_wire.releaseResponseBodyIfStream;
const isHeadRequestBytes = sp_wire.isHeadRequestBytes;
const formatResponseHead = sp_wire.formatResponseHead;
const proxyClientAddress = sp_wire.proxyClientAddress;
const sameAuthority = sp_wire.sameAuthority;
const makeNv = sp_wire.makeNv;
const h2DataReadCb = sp_wire.h2DataReadCb;

pub fn StreamPump(comptime ByteFilter: type, comptime max_conns: u32, comptime max_events: u32) type {
    comptime {
        assert(max_conns > 0 and max_conns <= conns_max_cap);
        assert(max_events > 0 and max_events <= events_max_cap);
    }

    const use_h2 = build_options.enable_h2 and (ByteFilter != PassThroughFilter);

    return struct {
        const Self = @This();

        const H2CbCtx = struct {
            pump: ?*Self = null,
            slot_idx: u16 = 0,
            now_ns: i64 = 0,
            last_refused_stream_id: i32 = 0,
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
            backpressure_paused: bool = false,
            req_chunked: bool = false,
            retained_for_drain: bool = false,
            close_after_flush: bool = false,
            peer_read_eof: bool = false,
            close_reason: CloseReason = .response_sent,
            last_activity_ns: i64 = 0,
            body_stream: BodyStreamState = .none,
            req_buf: [req_buf_bytes]u8 = @splat(0),
            req_len: u32 = 0,
            expected_req_len: ?u32 = null,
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

            pub fn applyProxyIdentity(self: *ConnSlot, command: core_io.proxy_v2.Command, endpoint: core_io.proxy_v2.Endpoint) void {
                const client = proxyClientAddress(endpoint);
                self.client_is_loopback = command == .proxy and client.ip_v4[0] == 127;
                // LOCAL describes the transport connection and reports no original client.
                if (command == .proxy) self.peer_addr = client;
                self.proxy_v2_done = true;
            }

            fn findH2Stream(self: *ConnSlot, stream_id: i32) ?*H2StreamSlot {
                if (comptime !use_h2) return null;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.stream_id == stream_id) return st;
                }
                return null;
            }

            fn findH2StreamConst(self: *const ConnSlot, stream_id: i32) ?*const H2StreamSlot {
                if (comptime !use_h2) return null;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.stream_id == stream_id) return st;
                }
                return null;
            }

            fn getOrAllocH2Stream(self: *ConnSlot, stream_id: i32) ?*H2StreamSlot {
                if (comptime !use_h2) return null;
                if (self.findH2Stream(stream_id)) |st| return st;
                for (&self.h2_streams) |*st| {
                    if (!st.active) {
                        st.reset();
                        st.active = true;
                        st.stream_id = stream_id;
                        return st;
                    }
                }
                return null;
            }

            fn hasPendingH1Request(self: *const ConnSlot) bool {
                return self.request_ready or self.request_dispatched;
            }

            fn hasDispatchedH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and (st.request_ready or st.request_dispatched)) return true;
                }
                return false;
            }

            fn hasReadyH2Stream(self: *const ConnSlot) bool {
                if (comptime !use_h2) return false;
                for (&self.h2_streams) |*st| {
                    if (st.active and st.request_ready and !st.request_dispatched) return true;
                }
                return false;
            }

            fn hasPendingTx(self: *const ConnSlot) bool {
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

            fn wantsSocketWrite(self: *const ConnSlot) bool {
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
        active_conns: u32 = 0,
        accept_enabled: bool = true,
        draining: bool = false,
        next_conn_id: ConnId = 1,
        rr_cursor: u32 = 0,
        in_flush: bool = false,

        events: [max_events]StreamPumpEvent = undefined,
        ev_head: u32 = 0,
        ev_count: u32 = 0,
        events_dropped: u64 = 0,
        body_stream_errors: u64 = 0,

        pub fn initInPlace(self: *Self, io: std.Io, cfg: ByteFilter.Config) !void {
            assert(cfg.idle_timeout_ns > 0);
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
                    c.nghttp2_session_callbacks_set_on_header_callback(h2_cbs, h2OnHeader);
                    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(h2_cbs, h2OnDataChunk);
                    c.nghttp2_session_callbacks_set_on_frame_recv_callback(h2_cbs, h2OnFrameRecv);
                    c.nghttp2_session_callbacks_set_on_stream_close_callback(h2_cbs, h2OnStreamClose);
                    c.nghttp2_session_callbacks_set_send_callback2(h2_cbs, h2SendCb);
                }
            }

            self.cfg = cfg;
            self.filter_ctx = filter_ctx;
            self.h2_opts = h2_opts;
            self.h2_cbs = h2_cbs;
            self.proxy_v2_mode = .off;
            self.trusted_proxies.clear();
            for (&self.slots) |*slot| {
                slot.active = false;
                slot.mode = .http1;
                slot.conn_id = 0;
                slot.fd = core_io.poller.invalid_socket;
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
                slot.ws_frag_opcode = null;
                slot.ws_frag_len = 0;
                slot.ws_tx_frag_open = false;
                slot.request_dispatched = false;
                slot.backpressure_paused = false;
                slot.req_chunked = false;
                slot.retained_for_drain = false;
                slot.tx_off = 0;
                slot.tx_len = 0;
                slot.body_stream = .none;
                slot.close_after_flush = false;
                slot.close_reason = .app_closed;
                slot.last_activity_ns = 0;
                if (comptime use_h2) {
                    slot.h2_sess = null;
                    slot.h2_cb_ctx = .{};
                    for (&slot.h2_streams) |*st| st.active = false;
                }
            }
            self.next_conn_id = 1;
            self.rr_cursor = 0;
            self.in_flush = false;
            self.active_conns = 0;
            self.accept_enabled = true;
            self.draining = false;
            self.ev_head = 0;
            self.ev_count = 0;
            self.events_dropped = 0;
            self.body_stream_errors = 0;
        }

        pub fn init(io: std.Io, cfg: ByteFilter.Config) !Self {
            assert(cfg.idle_timeout_ns > 0);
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
                    c.nghttp2_session_callbacks_set_on_header_callback(h2_cbs, h2OnHeader);
                    c.nghttp2_session_callbacks_set_on_data_chunk_recv_callback(h2_cbs, h2OnDataChunk);
                    c.nghttp2_session_callbacks_set_on_frame_recv_callback(h2_cbs, h2OnFrameRecv);
                    c.nghttp2_session_callbacks_set_on_stream_close_callback(h2_cbs, h2OnStreamClose);
                    c.nghttp2_session_callbacks_set_send_callback2(h2_cbs, h2SendCb);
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

        pub fn stopAccepting(self: *Self) void {
            self.accept_enabled = false;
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
                        var reset_any = false;
                        for (&slot.h2_streams) |*st| {
                            if (st.active and !st.request_dispatched and !st.request_ready) {
                                if (slot.h2_sess) |hs| {
                                    _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, st.stream_id, c.NGHTTP2_REFUSED_STREAM);
                                    reset_any = true;
                                }
                                st.reset();
                            }
                        }
                        if (reset_any) {
                            self.flushH2Tx(slot);
                            if (!slot.active) continue;
                        }
                    }
                }
                slot.retained_for_drain = (slot.mode == .http1 and !slot.peer_read_eof and !slot.hasPendingH1Request() and slot.req_len > 0);
                const has_in_flight = slot.hasPendingH1Request() or slot.retained_for_drain or slot.hasDispatchedH2Stream();
                if (!has_in_flight and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, if (slot.close_after_flush) slot.close_reason else .app_closed);
                } else if (!slot.close_after_flush) {
                    slot.close_after_flush = true;
                    slot.close_reason = .app_closed;
                }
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

        pub fn requestBytes(self: *const Self, ev: HttpRequestEvent) ?[]const u8 {
            if (ev.slot_idx >= max_conns) return null;
            const slot = &self.slots[ev.slot_idx];
            if (!slot.active or slot.conn_id != ev.conn_id) return null;
            if (ev.stream_id > 0) {
                const st = slot.findH2StreamConst(ev.stream_id) orelse return null;
                if (ev.raw_len > st.raw_req_buf.len) return null;
                return st.raw_req_buf[0..ev.raw_len];
            }
            if (ev.raw_len > slot.req_buf.len) return null;
            return slot.req_buf[0..ev.raw_len];
        }

        fn tryPushEvent(self: *Self, ev: StreamPumpEvent) bool {
            if (self.ev_count >= max_events) return false;
            const tail = (self.ev_head + self.ev_count) % max_events;
            self.events[tail] = ev;
            self.ev_count += 1;
            return true;
        }

        fn pushEvent(self: *Self, ev: StreamPumpEvent) void {
            if (!self.tryPushEvent(ev)) {
                self.events_dropped += 1;
            }
        }

        fn flushPendingEvents(self: *Self) void {
            if (self.in_flush) return;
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
                            .slot_idx = @intCast(idx),
                            .raw_len = slot.ready_raw_len,
                            .now_ns = slot.ready_now_ns,
                            .peer_addr = slot.peer_addr,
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
                    const before_ev = self.ev_count;
                    var any_slot_progressed = false;
                    for (0..max_conns) |offset| {
                        if (self.ev_count >= max_events) break;
                        const idx: usize = (start + offset) % max_conns;
                        const slot = &self.slots[idx];
                        if (!slot.active or !slot.proxy_v2_done or !slot.backpressure_paused) continue;
                        if (slot.mode == .http1 and slot.hasPendingH1Request()) continue;
                        if (comptime use_h2) {
                            if (slot.mode == .http2 and slot.hasReadyH2Stream()) continue;
                        }
                        slot.backpressure_paused = false;
                        const slot_before_ev = self.ev_count;
                        const slot_before_req_len = slot.req_len;
                        self.stepSlot(idx, slot.last_activity_ns);
                        if (self.ev_count > slot_before_ev) {
                            self.rr_cursor = @intCast((idx + 1) % max_conns);
                        } else if (slot.req_len != slot_before_req_len and slot.backpressure_paused) {
                            any_slot_progressed = true;
                        }
                    }
                    if (self.ev_count > before_ev or any_slot_progressed) {
                        made_progress = true;
                    }
                }
            }
        }

        fn findSlotIndex(self: *const Self, conn_id: ConnId) ?usize {
            for (&self.slots, 0..) |*slot, idx| {
                if (slot.active and slot.conn_id == conn_id) return idx;
            }
            return null;
        }

        fn releaseSlot(self: *Self, slot: *ConnSlot, emit_event: bool, reason: CloseReason) void {
            if (!slot.active) return;
            const cid = slot.conn_id;
            var bs = slot.body_stream;
            slot.body_stream = .none;
            slot.active = false;
            if (self.active_conns > 0) self.active_conns -= 1;
            if (comptime use_h2) {
                if (slot.h2_sess) |hs| {
                    c.nghttp2_session_del(hs);
                    slot.h2_sess = null;
                }
                for (&slot.h2_streams) |*st| {
                    if (st.active) st.reset();
                }
            }
            slot.filter.deinit();
            if (core_io.poller.isValid(slot.fd)) {
                core_io.poller.closeSocket(slot.fd);
                slot.fd = core_io.poller.invalid_socket;
            }
            std.crypto.secureZero(u8, &slot.req_buf);
            std.crypto.secureZero(u8, &slot.proxy_v2_buf);
            std.crypto.secureZero(u8, &slot.ws_frag_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.ws_frag_opcode = null;
            slot.ws_frag_len = 0;
            slot.ws_tx_frag_open = false;
            slot.req_chunked = false;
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
            slot.backpressure_paused = false;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.peer_read_eof = false;
            bs.clear();

            if (emit_event and !had_pending_connected) {
                if (!slot.pending_close and self.tryPushEvent(.{ .closed = .{ .conn_id = cid, .reason = reason } })) {
                    // Emitted immediately.
                } else if (!slot.pending_close) {
                    slot.pending_close = true;
                    slot.pending_close_conn_id = cid;
                    slot.pending_close_reason = reason;
                } else {
                    self.events_dropped += 1;
                }
            }
        }

        /// Opens a new sans-IO / `SimNet` connection slot (`fd = invalid_socket`).
        pub fn openConn(self: *Self, now_ns: i64) !ConnId {
            return self.openConnWithFdAndPeer(core_io.poller.invalid_socket, .{ .ip_v4 = .{ 127, 0, 0, 1 }, .port = 0 }, now_ns);
        }

        /// Opens a new sans-IO / `SimNet` connection slot with an explicit peer address.
        pub fn openConnWithPeer(self: *Self, peer_addr: core_io.Address, now_ns: i64) !ConnId {
            return self.openConnWithFdAndPeer(core_io.poller.invalid_socket, peer_addr, now_ns);
        }

        fn openConnWithFdAndPeer(self: *Self, fd: core_io.poller.SocketHandle, peer_addr: core_io.Address, now_ns: i64) !ConnId {
            const peer_trusted = self.isTrustedProxyPeer(peer_addr);
            if (self.proxy_v2_mode == .required and !peer_trusted) {
                return error.UntrustedProxyPeer;
            }
            self.flushPendingEvents();
            for (&self.slots) |*slot| {
                if (slot.active or slot.pending_close) continue;

                const filter_state = try ByteFilter.ConnState.init(&self.filter_ctx);

                const cid = self.next_conn_id;
                self.next_conn_id +%= 1;
                if (self.next_conn_id == 0) self.next_conn_id = 1;
                slot.* = .{
                    .active = true,
                    .mode = .http1,
                    .conn_id = cid,
                    .fd = fd,
                    .transport_is_loopback = peer_addr.ip_v4[0] == 127,
                    .client_is_loopback = peer_addr.ip_v4[0] == 127,
                    .peer_addr = peer_addr,
                    .proxy_v2_done = (self.proxy_v2_mode == .off) or (self.proxy_v2_mode == .optional and !peer_trusted),
                    .proxy_v2_len = 0,
                    .filter = filter_state,
                    .pending_connected = true,
                    .connected_now_ns = now_ns,
                    .last_activity_ns = now_ns,
                };
                self.active_conns += 1;
                self.flushPendingEvents();
                return cid;
            }
            return error.ConnectionPoolFull;
        }

        pub fn closeConn(self: *Self, conn_id: ConnId) void {
            const idx = self.findSlotIndex(conn_id) orelse return;
            self.releaseSlot(&self.slots[idx], true, .app_closed);
        }

        /// Feeds raw wire bytes (plaintext for `PassThroughFilter`, TLS ciphertext for `Tls13BioFilter`,
        /// preceded by optional/required PROXY v2 header when `proxy_v2_mode != .off`).
        pub fn feedRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8, now_ns: i64) !usize {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (wire_bytes.len == 0) return 0;

            var payload = wire_bytes;
            var consumed_total: usize = 0;

            if (!slot.proxy_v2_done) {
                if (!self.isTrustedProxyPeer(slot.peer_addr)) {
                    if (self.proxy_v2_mode == .required) {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                    slot.proxy_v2_done = true;
                }
            }

            if (!slot.proxy_v2_done) {
                if (slot.proxy_v2_len < core_io.proxy_v2.header_fixed_bytes and payload.len > 0) {
                    const need_fixed = @as(usize, core_io.proxy_v2.header_fixed_bytes) - slot.proxy_v2_len;
                    const take_fixed = @min(need_fixed, payload.len);
                    @memcpy(
                        slot.proxy_v2_buf[slot.proxy_v2_len .. slot.proxy_v2_len + take_fixed],
                        payload[0..take_fixed],
                    );
                    slot.proxy_v2_len += @intCast(take_fixed);
                    consumed_total += take_fixed;
                    payload = payload[take_fixed..];
                }

                const fixed_slice = slot.proxy_v2_buf[0..slot.proxy_v2_len];
                const cmp_len = @min(fixed_slice.len, core_io.proxy_v2.signature.len);
                if (!std.mem.eql(u8, fixed_slice[0..cmp_len], core_io.proxy_v2.signature[0..cmp_len])) {
                    if (self.proxy_v2_mode == .optional) {
                        slot.proxy_v2_done = true;
                        const pushed = slot.filter.feedRaw(fixed_slice);
                        slot.last_activity_ns = now_ns;
                        slot.proxy_v2_len = 0;
                        if (pushed < fixed_slice.len) {
                            self.stepSlot(idx, now_ns);
                            return consumed_total;
                        }
                    } else {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                }

                if (!slot.proxy_v2_done) {
                    if (slot.proxy_v2_len < core_io.proxy_v2.header_fixed_bytes) {
                        return consumed_total;
                    }
                    const declared_payload_len: usize = std.mem.readInt(u16, slot.proxy_v2_buf[14..16], .big);
                    if (declared_payload_len > core_io.proxy_v2.payload_bytes_max) {
                        self.releaseSlot(slot, true, .bad_request);
                        return consumed_total;
                    }
                    const target_len: usize = @as(usize, core_io.proxy_v2.header_fixed_bytes) + declared_payload_len;
                    if (slot.proxy_v2_len < target_len and payload.len > 0) {
                        const need_body = target_len - slot.proxy_v2_len;
                        const take_body = @min(need_body, payload.len);
                        @memcpy(
                            slot.proxy_v2_buf[slot.proxy_v2_len .. slot.proxy_v2_len + take_body],
                            payload[0..take_body],
                        );
                        slot.proxy_v2_len += @intCast(take_body);
                        consumed_total += take_body;
                        payload = payload[take_body..];
                    }
                    const hdr = core_io.proxy_v2.parse(slot.proxy_v2_buf[0..slot.proxy_v2_len]) catch |err| switch (err) {
                        error.Incomplete => return consumed_total,
                        else => {
                            self.releaseSlot(slot, true, .bad_request);
                            return consumed_total;
                        },
                    };
                    assert(hdr.consumed_bytes == target_len);
                    slot.applyProxyIdentity(hdr.command, hdr.endpoint);
                    slot.last_activity_ns = now_ns;
                }
            }

            if (payload.len > 0) {
                const written = slot.filter.feedRaw(payload);
                consumed_total += written;
                if (written > 0) {
                    slot.last_activity_ns = now_ns;
                }
            }

            if (consumed_total > 0) {
                self.stepSlot(idx, now_ns);
            }
            return consumed_total;
        }

        /// Alias for `feedRaw` preserving `TlsPump` ergonomics.
        pub fn feedCiphertext(self: *Self, conn_id: ConnId, ciphertext: []const u8, now_ns: i64) !usize {
            return self.feedRaw(conn_id, ciphertext, now_ns);
        }

        /// Drains outbound wire bytes into caller-owned `out_buf` (for sans-IO / `SimNet`).
        pub fn drainRaw(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            const idx = self.findSlotIndex(conn_id) orelse return 0;
            const slot = &self.slots[idx];
            if (slot.mode == .http2) self.flushH2Tx(slot);
            if (!slot.active) return 0;
            self.pumpBodyStream(slot);
            if (!slot.active) return 0;
            self.drainFilterIntoTx(slot);
            if (slot.tx_off >= slot.tx_len) {
                if (slot.close_after_flush and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, slot.close_reason);
                }
                return 0;
            }
            const avail = slot.tx_len - slot.tx_off;
            const n = @min(avail, out_buf.len);
            @memcpy(out_buf[0..n], slot.tx_buf[slot.tx_off .. slot.tx_off + n]);
            slot.tx_off += @intCast(n);
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
                if (slot.mode == .http2) self.flushH2Tx(slot);
                if (!slot.active) return n;
                self.pumpBodyStream(slot);
                if (!slot.active) return n;
                self.drainFilterIntoTx(slot);
                if (slot.close_after_flush and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    self.releaseSlot(slot, true, slot.close_reason);
                }
            }
            return n;
        }

        /// Alias for `drainRaw` preserving `TlsPump` ergonomics.
        pub fn drainCiphertext(self: *Self, conn_id: ConnId, out_buf: []u8) usize {
            return self.drainRaw(conn_id, out_buf);
        }

        pub fn respond(self: *Self, conn_id: ConnId, resp: *const http_server.Response) !void {
            _ = try self.respondHttp1WithStatus(conn_id, resp);
        }

        fn respondHttp1WithStatus(self: *Self, conn_id: ConnId, resp: *const http_server.Response) !u16 {
            const status = resp.status;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            const is_head_req = isHeadRequestBytes(slot.req_buf[0..slot.req_len]);
            var head_buf: [12 * 1024]u8 = undefined;
            const head = formatResponseHead(resp, &head_buf) catch {
                releaseResponseBodyIfStream(resp);
                const err_500_wire = if (is_head_req)
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
                try self.respondRaw(conn_id, err_500_wire);
                return 500;
            };

            slot.body_stream.clear();
            if (resp.status >= 100 and resp.status < 200) {
                releaseResponseBodyIfStream(resp);
                const err_500_wire = if (is_head_req)
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\n"
                else
                    "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 14\r\nConnection: close\r\n\r\ninternal error";
                try self.respondRaw(conn_id, err_500_wire);
                return 500;
            }
            if (is_head_req or isBodylessStatus(resp.status)) {
                releaseResponseBodyIfStream(resp);
                slot.filter.writePlain(head);
                slot.filter.shutdown();
                slot.close_after_flush = true;
                slot.close_reason = .response_sent;
            } else switch (resp.body) {
                .empty => {
                    slot.filter.writePlain(head);
                    slot.filter.shutdown();
                    slot.close_after_flush = true;
                    slot.close_reason = .response_sent;
                },
                .slice => |s| {
                    if (s.len <= 8192 and head.len + s.len <= head_buf.len) {
                        @memcpy(head_buf[head.len .. head.len + s.len], s);
                        slot.filter.writePlain(head_buf[0 .. head.len + s.len]);
                        slot.filter.shutdown();
                        slot.close_after_flush = true;
                        slot.close_reason = .response_sent;
                    } else {
                        slot.filter.writePlain(head);
                        slot.body_stream = .{ .slice = .{ .data = s, .off = 0 } };
                        slot.close_reason = .response_sent;
                    }
                },
                .file_region => |fr| {
                    if (comptime builtin.os.tag == .windows) {
                        if (fr.len > 0) {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 23\r\nConnection: close\r\n\r\nunsupported body source",
                                .body_stream_error,
                            );
                            return error.UnsupportedBodySource;
                        }
                    }
                    slot.filter.writePlain(head);
                    slot.body_stream = .{ .file_region = .{ .fd = fr.fd, .offset = fr.offset, .remaining = fr.len } };
                    slot.close_reason = .response_sent;
                },
                .stream => |st| {
                    slot.filter.writePlain(head);
                    slot.body_stream = .{ .stream = .{ .ctx = st.ctx, .nextFn = st.nextFn, .releaseFn = st.releaseFn } };
                    slot.close_reason = .response_sent;
                },
            }

            slot.retained_for_drain = false;
            if (slot.body_stream == .none) {
                std.crypto.secureZero(u8, &slot.req_buf);
                slot.req_len = 0;
                slot.expected_req_len = null;
                slot.req_chunked = false;
                slot.request_ready = false;
                slot.ready_raw_len = 0;
                slot.request_dispatched = false;
            }
            self.pumpBodyStream(slot);
            if (slot.active) {
                self.drainFilterIntoTx(slot);
                self.flushPendingEvents();
            }
            return status;
        }

        /// Transfers ownership on success and releases the buffer after the final write or disconnect.
        pub fn respondRawOwned(self: *Self, conn_id: ConnId, wire: []const u8, ctx: *anyopaque, releaseFn: *const fn (*anyopaque) void) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;
            slot.body_stream.clear();
            slot.body_stream = .{ .slice = .{ .data = wire, .off = 0, .owner = .{ .ctx = ctx, .releaseFn = releaseFn } } };
            slot.close_reason = .response_sent;
            slot.retained_for_drain = false;
            self.pumpBodyStream(slot);
            if (slot.active) self.drainFilterIntoTx(slot);
        }

        pub fn respondRaw(self: *Self, conn_id: ConnId, wire_bytes: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            slot.body_stream.clear();
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.filter.writePlain(wire_bytes);
            slot.filter.shutdown();
            slot.close_after_flush = true;
            slot.close_reason = .response_sent;
            self.drainFilterIntoTx(slot);
        }

        pub fn upgradeWebSocket(self: *Self, conn_id: ConnId, ws_key: []const u8) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            var accept_key: [28]u8 = undefined;
            realtime.computeAcceptKey(ws_key, &accept_key);
            var resp_buf: [256]u8 = undefined;
            const resp = std.fmt.bufPrint(
                &resp_buf,
                "HTTP/1.1 101 Switching Protocols\r\n" ++
                    "Upgrade: websocket\r\n" ++
                    "Connection: Upgrade\r\n" ++
                    "Sec-WebSocket-Accept: {s}\r\n\r\n",
                .{accept_key},
            ) catch return error.BufferTooSmall;

            slot.body_stream.clear();
            slot.filter.writePlain(resp);
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            std.crypto.secureZero(u8, &slot.ws_frag_buf);
            slot.ws_frag_opcode = null;
            slot.ws_frag_len = 0;
            slot.ws_tx_frag_open = false;
            slot.close_after_flush = false;
            slot.mode = .websocket;
            self.drainFilterIntoTx(slot);
        }

        pub fn sendWsFrame(self: *Self, conn_id: ConnId, opcode: realtime.WsOpcode, payload: []const u8) !void {
            return self.sendWsFrameFin(conn_id, opcode, true, payload);
        }

        pub fn sendWsFrameFin(
            self: *Self,
            conn_id: ConnId,
            opcode: realtime.WsOpcode,
            fin: bool,
            payload: []const u8,
        ) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .websocket) return error.InvalidConnMode;
            if (slot.close_after_flush) return error.ConnectionClosing;
            switch (opcode) {
                .continuation => {
                    if (!slot.ws_tx_frag_open) return error.UnexpectedContinuation;
                },
                .text, .binary => {
                    if (slot.ws_tx_frag_open) return error.FragmentedMessageInProgress;
                },
                .close, .ping, .pong => {
                    if (!fin) return error.FragmentedControlFrame;
                    if (payload.len > 125) return error.ControlFrameTooLarge;
                },
                _ => return error.InvalidOpcode,
            }
            if (payload.len > ws_payload_bytes_max) return error.PayloadTooLarge;

            var frame_buf: [ws_payload_bytes_max + 16]u8 = undefined;
            const enc = try realtime.encodeServerFrame(opcode, fin, payload, &frame_buf);
            slot.filter.writePlain(enc);
            switch (opcode) {
                .text, .binary => slot.ws_tx_frag_open = !fin,
                .continuation => if (fin) {
                    slot.ws_tx_frag_open = false;
                },
                .close => {
                    slot.ws_tx_frag_open = false;
                    slot.close_after_flush = true;
                    slot.close_reason = .ws_closed;
                    slot.filter.shutdown();
                },
                else => {},
            }
            self.drainFilterIntoTx(slot);
        }

        pub fn broadcastWs(self: *Self, opcode: realtime.WsOpcode, payload: []const u8, except_conn: ?ConnId) u32 {
            var sent: u32 = 0;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .websocket or slot.close_after_flush) continue;
                if (slot.ws_tx_frag_open and !opcode.isControl()) continue;
                if (except_conn) |ex| {
                    if (slot.conn_id == ex) continue;
                }
                self.sendWsFrame(slot.conn_id, opcode, payload) catch continue;
                sent += 1;
            }
            return sent;
        }

        pub fn beginSse(self: *Self, conn_id: ConnId) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (!slot.handshake_done) return error.HandshakeIncomplete;

            const hdr =
                "HTTP/1.1 200 OK\r\n" ++
                "Content-Type: text/event-stream\r\n" ++
                "Cache-Control: no-cache\r\n" ++
                "Connection: keep-alive\r\n\r\n";
            slot.body_stream.clear();
            slot.filter.writePlain(hdr);
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.mode = .sse;
            self.drainFilterIntoTx(slot);
        }

        pub fn sendSseEvent(
            self: *Self,
            conn_id: ConnId,
            id: ?[]const u8,
            event_name: ?[]const u8,
            data: []const u8,
            retry_ms: ?u32,
        ) !void {
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .sse) return error.InvalidConnMode;

            var ev_buf: [4096]u8 = undefined;
            const ev = try realtime.formatSseEvent(&ev_buf, id, event_name, data, retry_ms);
            slot.filter.writePlain(ev);
            self.drainFilterIntoTx(slot);
        }

        pub fn broadcastSse(
            self: *Self,
            id: ?[]const u8,
            event_name: ?[]const u8,
            data: []const u8,
            retry_ms: ?u32,
        ) u32 {
            var sent: u32 = 0;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .sse) continue;
                self.sendSseEvent(slot.conn_id, id, event_name, data, retry_ms) catch continue;
                sent += 1;
            }
            return sent;
        }

        pub fn respondStream(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) !void {
            _ = try self.respondStreamWithStatus(conn_id, stream_id, resp);
        }

        /// Returns the HTTP status handed to the transport, including an HTTP/1 formatting fallback.
        pub fn respondStreamWithStatus(self: *Self, conn_id: ConnId, stream_id: i32, resp: *const http_server.Response) !u16 {
            if (stream_id <= 0) return self.respondHttp1WithStatus(conn_id, resp);
            const status: u16 = if (resp.status >= 100 and resp.status < 200) 500 else resp.status;
            try self.submitH2Response(conn_id, stream_id, resp, true);
            return status;
        }

        fn submitH2Response(
            self: *Self,
            conn_id: ConnId,
            stream_id: i32,
            resp: *const http_server.Response,
            flush_now: bool,
        ) !void {
            assert(stream_id > 0);
            if (comptime !use_h2) return error.H2Disabled;
            const idx = self.findSlotIndex(conn_id) orelse return error.UnknownConn;
            const slot = &self.slots[idx];
            if (slot.mode != .http2) return error.InvalidConnMode;
            const h2_sess = slot.h2_sess orelse return error.InvalidConnMode;
            const st = slot.findH2Stream(stream_id) orelse return error.UnknownStream;

            if (resp.status >= 100 and resp.status < 200) {
                releaseResponseBodyIfStream(resp);
                const err_resp = http_server.Response{ .status = 500, .body = .{ .slice = "internal error" } };
                return self.submitH2Response(conn_id, stream_id, &err_resp, flush_now);
            }

            const is_head_req = std.ascii.eqlIgnoreCase(st.method[0..st.method_len], "HEAD");
            const suppress_body = is_head_req or isBodylessStatus(resp.status);

            var status_buf: [8]u8 = undefined;
            const status_str = std.fmt.bufPrint(&status_buf, "{d}", .{resp.status}) catch "500";

            var nvs: [http_server.response_headers_max + 4]c.nghttp2_nv = undefined;
            var nv_count: usize = 0;
            nvs[nv_count] = makeNv(":status", status_str);
            nv_count += 1;

            if (resp.content_type) |ct| {
                if (http_server.isCleanHeaderValue(ct)) {
                    nvs[nv_count] = makeNv("content-type", ct);
                    nv_count += 1;
                }
            }

            var ra_buf: [16]u8 = undefined;
            if (resp.retry_after_sec) |sec| {
                if (std.fmt.bufPrint(&ra_buf, "{d}", .{sec})) |ra_str| {
                    nvs[nv_count] = makeNv("retry-after", ra_str);
                    nv_count += 1;
                } else |_| {}
            }

            var lower_names: [http_server.response_headers_max][64]u8 = undefined;
            for (resp.headerSlice(), 0..) |hdr, hi| {
                if (!http_server.isCleanHeaderToken(hdr.name) or !http_server.isCleanHeaderValue(hdr.value)) continue;
                if (hdr.name.len > 64) continue;
                if (std.ascii.eqlIgnoreCase(hdr.name, "transfer-encoding") or
                    std.ascii.eqlIgnoreCase(hdr.name, "connection") or
                    std.ascii.eqlIgnoreCase(hdr.name, "keep-alive") or
                    std.ascii.eqlIgnoreCase(hdr.name, "upgrade") or
                    std.ascii.eqlIgnoreCase(hdr.name, "proxy-connection"))
                {
                    continue;
                }
                if (forbidsContentLengthHeader(resp.status) and std.ascii.eqlIgnoreCase(hdr.name, "content-length")) {
                    continue;
                }
                for (hdr.name, 0..) |ch, ci| {
                    lower_names[hi][ci] = std.ascii.toLower(ch);
                }
                nvs[nv_count] = makeNv(lower_names[hi][0..hdr.name.len], hdr.value);
                nv_count += 1;
            }

            st.resp_len = 0;
            st.resp_off = 0;
            st.body_stream.clear();
            if (suppress_body) {
                releaseResponseBodyIfStream(resp);
            } else switch (resp.body) {
                .empty => {},
                .slice => |s| {
                    if (s.len <= st.resp_buf.len) {
                        @memcpy(st.resp_buf[0..s.len], s);
                        st.resp_len = @intCast(s.len);
                    } else {
                        st.body_stream = .{ .slice = .{ .data = s, .off = 0 } };
                    }
                },
                .file_region => |fr| {
                    if (comptime builtin.os.tag == .windows) {
                        if (fr.len > 0) {
                            st.request_dispatched = false;
                            _ = c.nghttp2_submit_rst_stream(h2_sess, c.NGHTTP2_FLAG_NONE, stream_id, c.NGHTTP2_INTERNAL_ERROR);
                            if (flush_now) {
                                self.flushH2Tx(slot);
                                self.drainFilterIntoTx(slot);
                            }
                            return error.UnsupportedBodySource;
                        }
                    }
                    st.body_stream = .{ .file_region = .{ .fd = fr.fd, .offset = fr.offset, .remaining = fr.len } };
                },
                .stream => |bs| {
                    st.body_stream = .{ .stream = .{ .ctx = bs.ctx, .nextFn = bs.nextFn, .releaseFn = bs.releaseFn } };
                },
            }

            var provider = c.nghttp2_data_provider2{
                .source = .{ .ptr = st },
                .read_callback = h2DataReadCb,
            };
            const provider_ptr: [*c]const c.nghttp2_data_provider2 = if (suppress_body) null else &provider;
            const rc = c.nghttp2_submit_response2(h2_sess, stream_id, &nvs, nv_count, provider_ptr);
            if (rc != 0) {
                st.body_stream.clear();
                return error.H2SubmitFailed;
            }

            if (flush_now) {
                self.flushH2Tx(slot);
                self.drainFilterIntoTx(slot);
            }
            self.flushPendingEvents();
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
                if (now_ns - slot.last_activity_ns >= self.cfg.idle_timeout_ns) {
                    self.releaseSlot(slot, true, .idle_timeout);
                    self.rr_cursor = @intCast((idx + 1) % max_conns);
                    evicted += 1;
                }
            }
            return evicted;
        }

        fn finishBodyStream(slot: *ConnSlot) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.filter.shutdown();
            slot.close_after_flush = true;
            bs.clear();
        }

        fn abortBodyStream(self: *Self, slot: *ConnSlot) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            self.body_stream_errors +|= 1;
            slot.close_reason = .body_stream_error;
            slot.close_after_flush = true;
            slot.filter.shutdown();
            bs.clear();
        }

        fn pumpBodyStream(self: *Self, slot: *ConnSlot) void {
            if (slot.body_stream == .none) return;
            const pending_tx: usize = (slot.tx_len - slot.tx_off) + slot.filter.pendingRawBytes();
            if (pending_tx > (tx_buf_bytes / 2)) return;

            switch (slot.body_stream) {
                .none => {},
                .slice => |*sl| {
                    const rem = sl.data.len - sl.off;
                    if (rem == 0) {
                        finishBodyStream(slot);
                        return;
                    }
                    const n = @min(rem, 4096);
                    slot.filter.writePlain(sl.data[sl.off .. sl.off + n]);
                    sl.off += n;
                    if (sl.off >= sl.data.len) {
                        finishBodyStream(slot);
                    }
                },
                .file_region => |*fr| {
                    if (fr.remaining == 0) {
                        finishBodyStream(slot);
                        return;
                    }
                    if (comptime builtin.os.tag == .windows) {
                        self.abortBodyStream(slot);
                        return;
                    }
                    if (fr.offset > std.math.maxInt(i64)) {
                        self.abortBodyStream(slot);
                        return;
                    }
                    var chunk: [4096]u8 = undefined;
                    const want: usize = @intCast(@min(fr.remaining, chunk.len));
                    var r: isize = 0;
                    while (true) {
                        const rc = std.posix.system.pread(fr.fd, &chunk, want, @intCast(fr.offset));
                        r = @bitCast(rc);
                        if (r < 0 and std.posix.errno(rc) == .INTR) continue;
                        break;
                    }
                    if (r <= 0) {
                        self.abortBodyStream(slot);
                        return;
                    }
                    const got: usize = @intCast(r);
                    slot.filter.writePlain(chunk[0..got]);
                    fr.offset += got;
                    fr.remaining -= got;
                    if (fr.remaining == 0) {
                        finishBodyStream(slot);
                    }
                },
                .stream => |st| {
                    var payload: [4096]u8 = undefined;
                    const maybe_n = st.nextFn(st.ctx, &payload) catch {
                        self.abortBodyStream(slot);
                        return;
                    };
                    if (maybe_n) |n_u32| {
                        const n: usize = @intCast(n_u32);
                        if (n > payload.len) {
                            self.abortBodyStream(slot);
                            return;
                        }
                        if (n > 0) {
                            var hdr_buf: [24]u8 = undefined;
                            const ch_hdr = std.fmt.bufPrint(&hdr_buf, "{x}\r\n", .{n}) catch {
                                self.abortBodyStream(slot);
                                return;
                            };
                            slot.filter.writePlain(ch_hdr);
                            slot.filter.writePlain(payload[0..n]);
                            slot.filter.writePlain("\r\n");
                            return;
                        }
                    }
                    slot.filter.writePlain("0\r\n\r\n");
                    finishBodyStream(slot);
                },
            }
        }

        fn drainFilterIntoTx(self: *Self, slot: *ConnSlot) void {
            _ = self;
            if (slot.tx_off == slot.tx_len) {
                slot.tx_off = 0;
                slot.tx_len = 0;
            }
            if (slot.tx_len < slot.tx_buf.len) {
                const n = slot.filter.drainRaw(slot.tx_buf[slot.tx_len..]);
                slot.tx_len += @intCast(n);
            }
        }

        fn sendImmediateError(self: *Self, slot: *ConnSlot, wire: []const u8, reason: CloseReason) void {
            var bs = slot.body_stream;
            slot.body_stream = .none;
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.retained_for_drain = false;
            slot.filter.writePlain(wire);
            slot.filter.shutdown();
            slot.close_after_flush = true;
            slot.close_reason = reason;
            self.drainFilterIntoTx(slot);
            bs.clear();
        }

        fn stepSlotWebSocket(self: *Self, slot: *ConnSlot, now_ns: i64) void {
            var reads: u32 = 0;
            while (reads < 16 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                    .bytes => |n| {
                        slot.req_len += @intCast(n);
                        slot.last_activity_ns = now_ns;
                    },
                    .want_io => break,
                    .eof, .err => {
                        self.releaseSlot(slot, true, .peer_eof);
                        return;
                    },
                }
            }
            if (reads == 16 or slot.req_len == slot.req_buf.len) {
                slot.backpressure_paused = true;
            }

            var frames: u32 = 0;
            while (frames < 16 and slot.req_len >= 2) : (frames += 1) {
                const raw = slot.req_buf[0..slot.req_len];
                const hdr = realtime.parseFrameHeader(raw, true) catch |err| switch (err) {
                    error.Incomplete => break,
                    error.PayloadTooLarge => {
                        self.releaseSlot(slot, true, .payload_too_large);
                        return;
                    },
                    else => {
                        self.releaseSlot(slot, true, .ws_closed);
                        return;
                    },
                };
                if (hdr.payload_len > ws_payload_bytes_max) {
                    self.releaseSlot(slot, true, .payload_too_large);
                    return;
                }
                const plen: usize = @intCast(hdr.payload_len);
                const total_len: usize = @as(usize, hdr.header_len) + plen;
                if (slot.req_len < total_len) break;

                switch (hdr.opcode) {
                    .text, .binary => {
                        if (slot.ws_frag_opcode != null) {
                            self.releaseSlot(slot, true, .ws_closed);
                            return;
                        }
                        if (hdr.fin and self.ev_count >= max_events) {
                            slot.backpressure_paused = true;
                            break;
                        }
                    },
                    .continuation => {
                        if (slot.ws_frag_opcode == null) {
                            self.releaseSlot(slot, true, .ws_closed);
                            return;
                        }
                        if (@as(usize, slot.ws_frag_len) + plen > ws_payload_bytes_max) {
                            self.releaseSlot(slot, true, .payload_too_large);
                            return;
                        }
                        if (hdr.fin and self.ev_count >= max_events) {
                            slot.backpressure_paused = true;
                            break;
                        }
                    },
                    .ping, .pong, .close => {},
                    _ => {
                        self.releaseSlot(slot, true, .ws_closed);
                        return;
                    },
                }

                const payload = slot.req_buf[hdr.header_len..total_len];
                realtime.applyMask(payload, hdr.mask_key);

                switch (hdr.opcode) {
                    .text, .binary => {
                        if (hdr.fin) {
                            if (hdr.opcode == .text and !std.unicode.utf8ValidateSlice(payload)) {
                                self.releaseSlot(slot, true, .ws_closed);
                                return;
                            }
                            var ev = WsFrameEvent{
                                .conn_id = slot.conn_id,
                                .opcode = hdr.opcode,
                                .fin = true,
                                .len = @intCast(plen),
                                .data = undefined,
                            };
                            @memcpy(ev.data[0..plen], payload);
                            const pushed = self.tryPushEvent(.{ .ws_frame = ev });
                            assert(pushed);
                        } else {
                            slot.ws_frag_opcode = hdr.opcode;
                            @memcpy(slot.ws_frag_buf[0..plen], payload);
                            slot.ws_frag_len = @intCast(plen);
                        }
                    },
                    .continuation => {
                        const new_len: usize = @as(usize, slot.ws_frag_len) + plen;
                        @memcpy(slot.ws_frag_buf[slot.ws_frag_len..new_len], payload);
                        slot.ws_frag_len = @intCast(new_len);
                        if (hdr.fin) {
                            const frag_opcode = slot.ws_frag_opcode.?;
                            if (frag_opcode == .text and !std.unicode.utf8ValidateSlice(slot.ws_frag_buf[0..slot.ws_frag_len])) {
                                self.releaseSlot(slot, true, .ws_closed);
                                return;
                            }
                            var ev = WsFrameEvent{
                                .conn_id = slot.conn_id,
                                .opcode = frag_opcode,
                                .fin = true,
                                .len = slot.ws_frag_len,
                                .data = undefined,
                            };
                            @memcpy(ev.data[0..slot.ws_frag_len], slot.ws_frag_buf[0..slot.ws_frag_len]);
                            std.crypto.secureZero(u8, slot.ws_frag_buf[0..slot.ws_frag_len]);
                            slot.ws_frag_opcode = null;
                            slot.ws_frag_len = 0;
                            const pushed = self.tryPushEvent(.{ .ws_frame = ev });
                            assert(pushed);
                        }
                    },
                    .ping => {
                        var pong_buf: [140]u8 = undefined;
                        if (realtime.encodeServerFrame(.pong, true, payload, &pong_buf)) |enc| {
                            slot.filter.writePlain(enc);
                        } else |_| {}
                    },
                    .pong => {},
                    .close => {
                        var close_buf: [8]u8 = undefined;
                        if (realtime.encodeServerFrame(.close, true, &.{}, &close_buf)) |enc| {
                            slot.filter.writePlain(enc);
                        } else |_| {}
                        slot.filter.shutdown();
                        slot.close_after_flush = true;
                        slot.close_reason = .ws_closed;
                        std.crypto.secureZero(u8, &slot.ws_frag_buf);
                        slot.ws_frag_opcode = null;
                        slot.ws_frag_len = 0;
                        std.crypto.secureZero(u8, slot.req_buf[0..slot.req_len]);
                        slot.req_len = 0;
                        return;
                    },
                    _ => unreachable,
                }

                const rem = slot.req_len - @as(u32, @intCast(total_len));
                if (rem > 0) {
                    std.mem.copyForwards(u8, slot.req_buf[0..rem], slot.req_buf[total_len..slot.req_len]);
                }
                slot.req_len = rem;
            }
            if (frames == 16 and slot.req_len >= 2) {
                slot.backpressure_paused = true;
            }
        }

        fn h2OnHeader(
            _: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            name: [*c]const u8,
            namelen: usize,
            value: [*c]const u8,
            valuelen: usize,
            _: u8,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            if (frame.*.hd.type != c.NGHTTP2_HEADERS or frame.*.headers.cat != c.NGHTTP2_HCAT_REQUEST) return 0;
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            if (self.draining) {
                if (slot.findH2Stream(frame.*.hd.stream_id)) |existing| {
                    if (!existing.request_dispatched and !existing.request_ready) {
                        existing.reset();
                        if (slot.h2_sess) |hs| {
                            _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                        }
                        return 0;
                    }
                } else {
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                    return 0;
                }
            }
            const st = slot.getOrAllocH2Stream(frame.*.hd.stream_id) orelse {
                if (cb_ctx.last_refused_stream_id != frame.*.hd.stream_id) {
                    cb_ctx.last_refused_stream_id = frame.*.hd.stream_id;
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                }
                return 0;
            };
            const k = name[0..namelen];
            const v = value[0..valuelen];
            if (std.mem.eql(u8, k, ":method")) {
                const n = @min(v.len, st.method.len);
                @memcpy(st.method[0..n], v[0..n]);
                st.method_len = @intCast(n);
            } else if (std.mem.eql(u8, k, ":path")) {
                const n = @min(v.len, st.path.len);
                @memcpy(st.path[0..n], v[0..n]);
                st.path_len = @intCast(n);
            } else if (std.mem.eql(u8, k, ":scheme")) {
                // All pseudo-headers precede Host on a valid request.
                st.default_port = if (std.ascii.eqlIgnoreCase(v, "https")) 443 else if (std.ascii.eqlIgnoreCase(v, "http")) 80 else null;
            } else if (std.mem.eql(u8, k, ":authority")) {
                st.recordAuthority(v, .pseudo);
            } else if (std.ascii.eqlIgnoreCase(k, "host")) {
                st.recordAuthority(v, .host);
            } else if (k.len > 0 and k[0] != ':') {
                if (std.ascii.eqlIgnoreCase(k, "content-length")) {
                    const trimmed = std.mem.trim(u8, v, " \t");
                    const parsed_cl = std.fmt.parseInt(u32, trimmed, 10) catch {
                        st.framing_error = true;
                        return 0;
                    };
                    if (st.content_length_hdr) |prev| {
                        if (prev != parsed_cl) st.framing_error = true;
                    } else {
                        st.content_length_hdr = parsed_cl;
                    }
                    if (parsed_cl > self.cfg.max_body_bytes or parsed_cl > st.body_buf.len) {
                        st.body_overflow = true;
                    }
                    return 0;
                }
                if (std.ascii.eqlIgnoreCase(k, "authorization")) {
                    if (st.authorization_len != null or v.len > st.authorization.len) {
                        st.framing_error = true;
                    } else {
                        @memcpy(st.authorization[0..v.len], v);
                        st.authorization_len = @intCast(v.len);
                    }
                    return 0;
                }
                const need = k.len + 2 + v.len + 2;
                if (st.extra_hdrs_len + need <= st.extra_hdrs.len) {
                    var pos: usize = st.extra_hdrs_len;
                    @memcpy(st.extra_hdrs[pos .. pos + k.len], k);
                    pos += k.len;
                    st.extra_hdrs[pos] = ':';
                    st.extra_hdrs[pos + 1] = ' ';
                    pos += 2;
                    @memcpy(st.extra_hdrs[pos .. pos + v.len], v);
                    pos += v.len;
                    st.extra_hdrs[pos] = '\r';
                    st.extra_hdrs[pos + 1] = '\n';
                    pos += 2;
                    st.extra_hdrs_len = @intCast(pos);
                } else {
                    st.framing_error = true;
                }
            }
            return 0;
        }

        fn h2OnDataChunk(
            _: ?*c.nghttp2_session,
            _: u8,
            stream_id: i32,
            data: [*c]const u8,
            len: usize,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            const st = slot.findH2Stream(stream_id) orelse return 0;
            if (self.draining and !st.request_dispatched and !st.request_ready) return 0;
            const avail = st.body_buf.len - st.body_len;
            if (len > avail or @as(u64, st.body_len) + len > self.cfg.max_body_bytes) {
                st.body_overflow = true;
                return 0;
            }
            if (len > 0) {
                @memcpy(st.body_buf[st.body_len .. st.body_len + len], data[0..len]);
                st.body_len += @intCast(len);
            }
            return 0;
        }

        fn h2OnFrameRecv(
            _: ?*c.nghttp2_session,
            frame: [*c]const c.nghttp2_frame,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const ftype = frame.*.hd.type;
            if ((ftype == c.NGHTTP2_HEADERS or ftype == c.NGHTTP2_DATA) and (frame.*.hd.flags & c.NGHTTP2_FLAG_END_STREAM) != 0) {
                const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
                const self = cb_ctx.pump orelse return 0;
                const slot = &self.slots[cb_ctx.slot_idx];
                if (self.draining) {
                    if (slot.findH2Stream(frame.*.hd.stream_id)) |st| {
                        if (!st.request_dispatched and !st.request_ready) st.reset();
                    }
                    if (slot.h2_sess) |hs| {
                        _ = c.nghttp2_submit_rst_stream(hs, c.NGHTTP2_FLAG_NONE, frame.*.hd.stream_id, c.NGHTTP2_REFUSED_STREAM);
                    }
                    return 0;
                }
                const st = slot.findH2Stream(frame.*.hd.stream_id) orelse return 0;
                if (st.body_overflow) {
                    const err_resp = http_server.Response{ .status = 413, .body = .{ .slice = "payload too large" } };
                    self.submitH2Response(slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                if (st.framing_error or (st.content_length_hdr != null and st.content_length_hdr.? != st.body_len)) {
                    const err_resp = http_server.Response{ .status = 400, .body = .{ .slice = "bad request" } };
                    self.submitH2Response(slot.conn_id, st.stream_id, &err_resp, false) catch {};
                    return 0;
                }
                const raw_len = st.buildRawHttp1();
                if (raw_len > 0) {
                    st.raw_req_len = @intCast(raw_len);
                    st.ready_now_ns = cb_ctx.now_ns;
                    if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                        .conn_id = slot.conn_id,
                        .slot_idx = cb_ctx.slot_idx,
                        .stream_id = st.stream_id,
                        .raw_len = raw_len,
                        .now_ns = cb_ctx.now_ns,
                        .peer_addr = slot.peer_addr,
                    } })) {
                        st.request_ready = false;
                        st.request_dispatched = true;
                    } else {
                        st.request_ready = true;
                    }
                } else {
                    const err_resp = http_server.Response{ .status = 431, .body = .{ .slice = "headers too large" } };
                    self.submitH2Response(slot.conn_id, st.stream_id, &err_resp, false) catch {};
                }
            }
            return 0;
        }

        fn h2OnStreamClose(
            _: ?*c.nghttp2_session,
            stream_id: i32,
            _: u32,
            user_data: ?*anyopaque,
        ) callconv(.c) c_int {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return 0));
            const self = cb_ctx.pump orelse return 0;
            const slot = &self.slots[cb_ctx.slot_idx];
            if (slot.findH2Stream(stream_id)) |st| {
                st.reset();
            }
            return 0;
        }

        fn h2SendCb(
            _: ?*c.nghttp2_session,
            data: [*c]const u8,
            length: usize,
            _: c_int,
            user_data: ?*anyopaque,
        ) callconv(.c) isize {
            const cb_ctx: *H2CbCtx = @ptrCast(@alignCast(user_data orelse return c.NGHTTP2_ERR_CALLBACK_FAILURE));
            const self = cb_ctx.pump orelse return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            const slot = &self.slots[cb_ctx.slot_idx];
            self.drainFilterIntoTx(slot);
            if ((slot.tx_len - slot.tx_off) > (tx_buf_bytes / 2)) {
                return c.NGHTTP2_ERR_WOULDBLOCK;
            }
            const written = slot.filter.writePlainPartial(data[0..length]) catch return c.NGHTTP2_ERR_CALLBACK_FAILURE;
            if (written == 0) return c.NGHTTP2_ERR_WOULDBLOCK;
            self.drainFilterIntoTx(slot);
            return @intCast(written);
        }

        fn flushH2Tx(self: *Self, slot: *ConnSlot) void {
            if (comptime !use_h2) return;
            const h2_sess = slot.h2_sess orelse return;
            slot.h2_cb_ctx.pump = self;
            const rc = c.nghttp2_session_send(h2_sess);
            self.drainFilterIntoTx(slot);
            if (rc < 0) {
                self.releaseSlot(slot, true, .tls_error);
            }
        }

        fn initSlotH2(self: *Self, idx: usize, now_ns: i64) bool {
            if (comptime !use_h2) return false;
            const slot = &self.slots[idx];
            const cbs = self.h2_cbs orelse return false;
            const opts = self.h2_opts orelse return false;
            slot.h2_cb_ctx = .{ .pump = self, .slot_idx = @intCast(idx), .now_ns = now_ns };
            var sess: ?*c.nghttp2_session = null;
            if (c.nghttp2_session_server_new2(&sess, cbs, &slot.h2_cb_ctx, opts) != 0) return false;
            slot.h2_sess = sess;
            slot.mode = .http2;
            const iv = [_]c.nghttp2_settings_entry{
                .{ .settings_id = c.NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, .value = h2_streams_max },
            };
            _ = c.nghttp2_submit_settings(sess, c.NGHTTP2_FLAG_NONE, &iv, iv.len);
            self.flushH2Tx(slot);
            return true;
        }

        fn stepSlotH2(self: *Self, idx: usize, now_ns: i64) void {
            if (comptime !use_h2) return;
            const slot = &self.slots[idx];
            const h2_sess = slot.h2_sess orelse return;
            slot.h2_cb_ctx.pump = self;
            slot.h2_cb_ctx.slot_idx = @intCast(idx);
            slot.h2_cb_ctx.now_ns = now_ns;

            var tmp: [8192]u8 = undefined;
            var reads: u32 = 0;
            while (reads < 16) : (reads += 1) {
                if (self.ev_count >= max_events or slot.hasReadyH2Stream()) {
                    slot.backpressure_paused = true;
                    break;
                }
                switch (slot.filter.readPlain(&tmp)) {
                    .bytes => |n| {
                        slot.last_activity_ns = now_ns;
                        const consumed = c.nghttp2_session_mem_recv2(h2_sess, &tmp, n);
                        if (consumed < 0) {
                            self.releaseSlot(slot, true, .tls_error);
                            return;
                        }
                    },
                    .want_io => break,
                    .eof, .err => {
                        self.releaseSlot(slot, true, .peer_eof);
                        return;
                    },
                }
            }
            self.flushH2Tx(slot);
        }

        fn stepSlot(self: *Self, idx: usize, now_ns: i64) void {
            const slot = &self.slots[idx];
            if (!slot.active or !slot.proxy_v2_done) return;

            if (!slot.handshake_done) {
                switch (slot.filter.stepHandshake()) {
                    .ready => {
                        slot.handshake_done = true;
                        slot.last_activity_ns = now_ns;
                        if (comptime use_h2) {
                            if (self.cfg.enable_h2 and std.mem.eql(u8, slot.filter.selectedAlpn(), "h2")) {
                                if (!self.initSlotH2(idx, now_ns)) {
                                    self.releaseSlot(slot, true, .tls_error);
                                    return;
                                }
                            }
                        }
                    },
                    .want_io => {},
                    .err => {
                        self.drainFilterIntoTx(slot);
                        self.releaseSlot(slot, true, .tls_error);
                        return;
                    },
                }
            }

            if (slot.handshake_done) {
                if (slot.mode == .http2) {
                    if (comptime use_h2) {
                        self.stepSlotH2(idx, now_ns);
                        if (!slot.active) return;
                    }
                } else if (slot.mode == .websocket and !slot.close_after_flush) {
                    self.stepSlotWebSocket(slot, now_ns);
                    if (!slot.active) return;
                } else if (slot.mode == .http1 and !slot.hasPendingH1Request() and (!slot.close_after_flush or slot.retained_for_drain)) {
                    var reads: u32 = 0;
                    while (reads < 16 and slot.req_len < slot.req_buf.len) : (reads += 1) {
                        switch (slot.filter.readPlain(slot.req_buf[slot.req_len..])) {
                            .bytes => |n| {
                                slot.req_len += @intCast(n);
                                slot.last_activity_ns = now_ns;
                            },
                            .want_io => break,
                            .eof, .err => {
                                if (slot.req_len == 0) {
                                    self.releaseSlot(slot, true, .peer_eof);
                                    return;
                                }
                                break;
                            },
                        }
                    }

                    if (self.draining and slot.req_len == 0) {
                        if (!slot.hasPendingTx()) {
                            self.releaseSlot(slot, true, .app_closed);
                        }
                        return;
                    }

                    if (slot.req_len > 0 and slot.expected_req_len == null) {
                        const head_slice = slot.req_buf[0..slot.req_len];
                        const parsed = http_wire.parseHttp1Head(head_slice) catch |err| switch (err) {
                            error.Incomplete => {
                                self.drainFilterIntoTx(slot);
                                return;
                            },
                            error.HeadersTooLarge, error.TooManyHeaders => {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\nheaders too large",
                                    .bad_request,
                                );
                                return;
                            },
                            else => {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            },
                        };

                        if (parsed.chunked) {
                            slot.req_chunked = true;
                            slot.expected_req_len = parsed.body_offset;
                        } else {
                            const cl = parsed.content_length orelse 0;
                            if (cl > self.cfg.max_body_bytes or @as(u64, parsed.body_offset) + cl > slot.req_buf.len) {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                    .payload_too_large,
                                );
                                return;
                            }
                            slot.expected_req_len = @intCast(@as(u64, parsed.body_offset) + cl);
                        }
                    }

                    if (slot.req_chunked) {
                        const body_off: usize = slot.expected_req_len orelse 0;
                        const encoded_body = slot.req_buf[body_off..slot.req_len];
                        var dec_buf: [req_buf_bytes]u8 = undefined;
                        var dec = http_wire.ChunkedDecoder{};
                        const res = dec.feed(encoded_body, &dec_buf) catch {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                .bad_request,
                            );
                            return;
                        };
                        if (res.written > self.cfg.max_body_bytes) {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                .payload_too_large,
                            );
                            return;
                        }
                        if (dec.isDone()) {
                            if (res.consumed != encoded_body.len) {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            }
                            const final_len: u32 = normalizeDechunkedRequest(
                                &slot.req_buf,
                                body_off,
                                dec_buf[0..res.written],
                            ) orelse {
                                self.sendImmediateError(
                                    slot,
                                    "HTTP/1.1 400 Bad Request\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad request",
                                    .bad_request,
                                );
                                return;
                            };
                            slot.req_len = final_len;
                            slot.expected_req_len = final_len;
                            slot.req_chunked = false;
                            slot.retained_for_drain = false;
                            slot.ready_raw_len = final_len;
                            slot.ready_now_ns = now_ns;
                            if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                                .conn_id = slot.conn_id,
                                .slot_idx = @intCast(idx),
                                .raw_len = final_len,
                                .now_ns = now_ns,
                                .peer_addr = slot.peer_addr,
                            } })) {
                                slot.request_ready = false;
                                slot.request_dispatched = true;
                            } else {
                                slot.request_ready = true;
                            }
                        } else if (slot.req_len >= slot.req_buf.len) {
                            self.sendImmediateError(
                                slot,
                                "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 17\r\nConnection: close\r\n\r\npayload too large",
                                .payload_too_large,
                            );
                            return;
                        }
                    } else if (slot.expected_req_len) |exp| {
                        if (slot.req_len >= exp) {
                            slot.retained_for_drain = false;
                            slot.ready_raw_len = exp;
                            slot.ready_now_ns = now_ns;
                            if (!slot.pending_close and !slot.pending_connected and self.tryPushEvent(.{ .http_request = .{
                                .conn_id = slot.conn_id,
                                .slot_idx = @intCast(idx),
                                .raw_len = exp,
                                .now_ns = now_ns,
                                .peer_addr = slot.peer_addr,
                            } })) {
                                slot.request_ready = false;
                                slot.request_dispatched = true;
                            } else {
                                slot.request_ready = true;
                            }
                        }
                    }
                }
            }

            self.pumpBodyStream(slot);
            if (!slot.active) return;
            self.drainFilterIntoTx(slot);
            self.flushPendingEvents();
        }

        pub fn stepPoll(
            self: *Self,
            io: std.Io,
            listener: *core_io.os_driver.TcpListener,
            poll_timeout_ms: i32,
            now_ns: i64,
        ) void {
            self.flushPendingEvents();

            const listener_token = std.math.maxInt(usize);
            var p = core_io.poller.Poller(max_conns + 1){};
            const can_accept = self.accept_enabled and self.active_conns < max_conns and self.ev_count < max_events and core_io.poller.isValid(listener.handle());
            if (can_accept) {
                _ = p.add(listener.handle(), listener_token, true, false);
            }

            const start_cursor: usize = self.rr_cursor;
            const want_read_all = self.ev_count < max_events;
            for (0..max_conns) |offset| {
                const idx: usize = (start_cursor + offset) % max_conns;
                const slot = &self.slots[idx];
                if (!slot.active or !core_io.poller.isValid(slot.fd)) continue;
                if (slot.mode == .http2) {
                    self.flushH2Tx(slot);
                    if (!slot.active) continue;
                }
                self.pumpBodyStream(slot);
                if (!slot.active) continue;
                self.drainFilterIntoTx(slot);
                if ((slot.close_after_flush or slot.peer_read_eof) and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                    const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                    self.releaseSlot(slot, true, reason);
                    continue;
                }
                const h1_busy = slot.mode == .http1 and slot.hasPendingH1Request();
                const h2_busy = if (comptime use_h2) (slot.mode == .http2 and slot.hasReadyH2Stream()) else false;
                const want_read = want_read_all and !slot.peer_read_eof and (!slot.close_after_flush or slot.retained_for_drain) and !h1_busy and !h2_busy;
                const want_write = slot.wantsSocketWrite();
                if (!want_read and !want_write) continue;
                _ = p.add(slot.fd, idx, want_read, want_write);
            }

            if (p.len > 0) {
                const ready = p.wait(poll_timeout_ms);
                if (ready > 0) {
                    var made_progress = false;
                    var rx_buf: [8192]u8 = undefined;
                    for (0..p.len) |fi| {
                        const ev = p.entry(fi);
                        if (ev.token == listener_token) {
                            if (ev.readable and self.accept_enabled and self.active_conns < max_conns and self.ev_count < max_events) {
                                switch (core_io.poller.acceptPeerNonBlocking(listener.handle())) {
                                    .accepted => |peer| {
                                        made_progress = true;
                                        _ = self.openConnWithFdAndPeer(peer.handle, .{ .ip_v4 = peer.ip_v4, .port = peer.port }, now_ns) catch {
                                            core_io.poller.closeSocket(peer.handle);
                                        };
                                    },
                                    .would_block, .err => {},
                                }
                            }
                            continue;
                        }
                        if (!ev.readable and !ev.writable and !ev.err) continue;
                        const slot = &self.slots[ev.token];
                        if (!slot.active or !core_io.poller.isValid(slot.fd)) continue;

                        if (ev.err) {
                            made_progress = true;
                            self.releaseSlot(slot, true, .peer_eof);
                            self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            continue;
                        }

                        if (ev.readable and self.ev_count < max_events) {
                            switch (core_io.poller.recvNonBlocking(slot.fd, &rx_buf)) {
                                .bytes => |n| {
                                    made_progress = true;
                                    _ = self.feedRaw(slot.conn_id, rx_buf[0..n], now_ns) catch {};
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                },
                                .eof => {
                                    made_progress = true;
                                    slot.peer_read_eof = true;
                                    slot.retained_for_drain = false;
                                    if (!slot.proxy_v2_done) {
                                        const reason: CloseReason = if (self.proxy_v2_mode == .required or slot.proxy_v2_len > 0) .bad_request else .peer_eof;
                                        self.releaseSlot(slot, true, reason);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                    if (!slot.hasPendingTx() and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream()) {
                                        const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                                        self.releaseSlot(slot, true, reason);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    }
                                },
                                .err => {
                                    made_progress = true;
                                    self.releaseSlot(slot, true, .peer_eof);
                                    self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                    continue;
                                },
                                .would_block => {},
                            }
                        }

                        if (slot.active) {
                            if (slot.mode == .http2) {
                                self.flushH2Tx(slot);
                                if (!slot.active) continue;
                            }
                            self.pumpBodyStream(slot);
                            if (!slot.active) continue;
                            self.drainFilterIntoTx(slot);
                            if (slot.tx_off < slot.tx_len) {
                                const rem = slot.tx_len - slot.tx_off;
                                switch (core_io.poller.sendNonBlocking(slot.fd, slot.tx_buf[slot.tx_off .. slot.tx_off + rem])) {
                                    .bytes => |wn| {
                                        made_progress = true;
                                        slot.tx_off += @intCast(wn);
                                        slot.last_activity_ns = now_ns;
                                        if (slot.tx_off == slot.tx_len) {
                                            slot.tx_off = 0;
                                            slot.tx_len = 0;
                                            self.pumpBodyStream(slot);
                                            if (!slot.active) continue;
                                            self.drainFilterIntoTx(slot);
                                        }
                                    },
                                    .would_block => {},
                                    .err => {
                                        made_progress = true;
                                        self.releaseSlot(slot, true, .peer_eof);
                                        self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                                        continue;
                                    },
                                }
                            }
                            if ((slot.close_after_flush or slot.peer_read_eof) and !slot.retained_for_drain and !slot.hasPendingH1Request() and !slot.hasDispatchedH2Stream() and !slot.hasPendingTx()) {
                                made_progress = true;
                                const reason: CloseReason = if (slot.close_after_flush) slot.close_reason else .peer_eof;
                                self.releaseSlot(slot, true, reason);
                                self.rr_cursor = @intCast((ev.token + 1) % max_conns);
                            }
                        }
                    }

                    if (!made_progress and poll_timeout_ms > 0) {
                        io.sleep(std.Io.Duration.fromMilliseconds(@intCast(@min(poll_timeout_ms, 5))), .awake) catch {};
                    }
                }
            } else if (poll_timeout_ms > 0) {
                io.sleep(std.Io.Duration.fromMilliseconds(@intCast(poll_timeout_ms)), .awake) catch {};
            }

            _ = self.tick(now_ns);
        }
    };
}

/// Pure-Zig non-blocking HTTP/1.1 + WebSocket (`ws://`) + SSE + streaming `BodySource` pump (0 C deps).
pub fn HttpPump(comptime max_conns: u32, comptime max_events: u32) type {
    return StreamPump(PassThroughFilter, max_conns, max_events);
}

test {
    _ = sp_wire;
    _ = @import("stream_pump_test.zig");
}
