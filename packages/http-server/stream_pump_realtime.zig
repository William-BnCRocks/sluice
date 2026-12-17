//! stream_pump_realtime: WebSocket upgrade/framing and Server-Sent Events (SSE) helpers for `StreamPump`.

const std = @import("std");
const assert = std.debug.assert;
const realtime = @import("realtime");
const wire = @import("stream_pump_wire.zig");

const ConnId = wire.ConnId;
const ConnMode = wire.ConnMode;
const CloseReason = wire.CloseReason;
const WsFrameEvent = wire.WsFrameEvent;
const ws_payload_bytes_max = wire.ws_payload_bytes_max;
const sse_event_bytes_max = wire.sse_event_bytes_max;

pub fn Ops(comptime Self: type) type {
    const ConnSlot = Self.ConnSlot;
    const max_events = Self.max_events_count;

    return struct {
        // Only an untouched record can be retried. A custom filter that
        // reports a short prefix cannot safely accept another message.
        fn tryRecord(slot: *ConnSlot, bytes: []const u8) !bool {
            const Filter = @TypeOf(slot.filter);
            if (comptime !@hasDecl(Filter, "tryWriteRecord") and !@hasDecl(Filter, "writePlainPartial"))
                @compileError("StreamPump realtime filters must implement tryWriteRecord or writePlainPartial to report complete record acceptance");
            if (comptime @hasDecl(Filter, "tryWriteRecord")) return slot.filter.tryWriteRecord(bytes);
            if (comptime @hasDecl(Filter, "writePlainPartial")) {
                const n = try slot.filter.writePlainPartial(bytes);
                if (n == 0) return false;
                if (n == bytes.len) return true;
            }
            return error.TlsWriteFailed;
        }

        fn queueRecord(self: *Self, slot: *ConnSlot, bytes: []const u8) !void {
            if (slot.close_after_flush) return error.ConnectionClosing;
            const accepted = tryRecord(slot, bytes) catch {
                self.releaseSlot(slot, true, .tls_error);
                return error.TlsWriteFailed;
            };
            if (!accepted) return error.WouldBlock;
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

            try queueRecord(self, slot, resp);
            slot.body_stream.clear();
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.head_scanner.reset();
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
            slot.request_started_ns = null;
            Self.io_ops.drainFilterIntoTx(self, slot);
        }

        pub fn sendWsFrame(self: *Self, conn_id: ConnId, opcode: realtime.WsOpcode, payload: []const u8) !void {
            return sendWsFrameFin(self, conn_id, opcode, true, payload);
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
            try queueRecord(self, slot, enc);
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
            Self.io_ops.drainFilterIntoTx(self, slot);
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
            try queueRecord(self, slot, hdr);
            slot.body_stream.clear();
            std.crypto.secureZero(u8, &slot.req_buf);
            slot.req_len = 0;
            slot.expected_req_len = null;
            slot.head_scanner.reset();
            slot.req_chunked = false;
            slot.request_ready = false;
            slot.ready_raw_len = 0;
            slot.request_dispatched = false;
            slot.request_started_ns = null;
            slot.retained_for_drain = false;
            slot.close_after_flush = false;
            slot.mode = .sse;
            slot.request_started_ns = null;
            Self.io_ops.drainFilterIntoTx(self, slot);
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

            var ev_buf: [sse_event_bytes_max]u8 = undefined;
            const ev = try realtime.formatSseEvent(&ev_buf, id, event_name, data, retry_ms);
            try writeSse(self, slot, ev);
        }

        /// Counts subscribers that queued the entire event.
        /// The event is formatted once up front, so an invalid or oversized event returns
        /// its formatting error (e.g. NoSpaceLeft) even with no subscribers, and never
        /// reaches only some of them.
        pub fn broadcastSse(
            self: *Self,
            id: ?[]const u8,
            event_name: ?[]const u8,
            data: []const u8,
            retry_ms: ?u32,
        ) !u32 {
            var ev_buf: [sse_event_bytes_max]u8 = undefined;
            const ev = try realtime.formatSseEvent(&ev_buf, id, event_name, data, retry_ms);
            var sent: u32 = 0;
            for (&self.slots) |*slot| {
                if (!slot.active or slot.mode != .sse) continue;
                writeSse(self, slot, ev) catch continue;
                sent += 1;
            }
            return sent;
        }

        fn writeSse(self: *Self, slot: *ConnSlot, ev: []const u8) !void {
            assert(slot.mode == .sse);
            try queueRecord(self, slot, ev);
            Self.io_ops.drainFilterIntoTx(self, slot);
        }

        pub fn stepSlotWebSocket(self: *Self, slot: *ConnSlot, now_ns: i64) void {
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
                self.markPending(&slot.backpressure_paused);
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
                            self.markPending(&slot.backpressure_paused);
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
                            self.markPending(&slot.backpressure_paused);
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
                        const enc = realtime.encodeServerFrame(.pong, true, payload, &pong_buf) catch unreachable;
                        queueRecord(self, slot, enc) catch {
                            if (slot.active) self.releaseSlot(slot, true, .ws_closed);
                            return;
                        };
                    },
                    .pong => {},
                    .close => {
                        var close_buf: [8]u8 = undefined;
                        const enc = realtime.encodeServerFrame(.close, true, &.{}, &close_buf) catch unreachable;
                        queueRecord(self, slot, enc) catch {
                            if (slot.active) self.releaseSlot(slot, true, .ws_closed);
                            return;
                        };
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
                self.markPending(&slot.backpressure_paused);
            }
        }
    };
}
