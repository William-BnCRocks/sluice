//! Streaming request-body contract between stream routes and the listener driver.
//!
//! A stream route's `open` callback sees only the request head and either rejects
//! it or returns a `Sink`. The driver then moves body bytes into sink-granted
//! buffers and finishes or aborts the sink exactly once.

const http = @import("root.zig");
const core_io = @import("core_io");
const telemetry = @import("telemetry");

/// What a sink waits on before the driver calls it again. The driver registers
/// no callback: once the wait fires, or the route deadline passes, it calls
/// `reserve`, `poll_finish` or `abort` and the sink rechecks its own state, so
/// a wake that arrives late or for an unrelated reason is harmless. Timers are
/// absolute `std.Io.Clock.awake` nanoseconds, not durations. A socket stays owned
/// by the sink, which keeps it open until that next call or `abort`. Interest is
/// level-triggered and the driver may poll the handle many times before then, so
/// an app-owned handle (such as a pipe or eventfd) must stay readable until the
/// sink consumes the signal. A sink wait pauses the ingress idle timeout but not
/// the request deadline.
pub const Wait = union(enum) {
    until_ns: i64,
    readable: core_io.poller.SocketHandle,
    writable: core_io.poller.SocketHandle,
};

pub const AbortReason = enum { disconnected, invalid_body, too_large, timeout, draining, destination };

/// `reserve` answers synchronously. A `granted` buffer is handed back exactly once
/// through `Sink.return_grant` in the same turn with the number of bytes written,
/// 0 included, whatever the read did. The driver writes at most the requested
/// size, even into a larger buffer, and keeps no reference after the return.
pub const Reservation = union(enum) { granted: []u8, wait: Wait, failed: http.Response };

/// Outcome of `finish` or `poll_finish`. `done` is success: the driver sends its
/// response and never calls the sink again, so the sink releases its state before
/// returning. `failed` is not success: the driver sends its response, then calls
/// `Sink.abort(.destination)` exactly once, so the sink keeps its state until then.
/// `done` is final even if its response is never delivered or the connection
/// closes later, so the driver cannot undo anything the sink has published.
/// `wait` keeps the upload pending. Only `poll_finish` resolves it, and a deadline
/// or disconnect while pending ends it through `abort` instead.
pub const Completion = union(enum) { done: http.Response, wait: Wait, failed: http.Response };

/// Application-owned body destination. `context` stays valid until `done` is
/// returned or `abort` returns. Every terminal response (`Reservation.failed`,
/// `Completion.failed`, `Completion.done`) is encoded synchronously into fixed
/// per-request buffers before the driver calls the sink again, and its headers
/// and body must stay valid until then. A `done` response must not borrow released
/// sink state. Use `.empty` or `.slice` bodies. A `.stream` body is released before
/// any `abort` and, like `.file_region`, replaced by a bare 500. So is a slice body
/// over 8 KiB on HTTP/1.1 (or whose head and body exceed
/// `stream_pump.h1_resp_head_bytes`) or over `stream_pump.h2_resp_buf_bytes` on HTTP/2.
pub const Sink = struct {
    context: *anyopaque,
    /// Requests space for up to `n` body bytes. Never called with a grant outstanding.
    reserve: *const fn (*anyopaque, usize) Reservation,
    /// Commits `n` bytes of the last grant, `n` no larger than the grant.
    return_grant: *const fn (*anyopaque, usize) void,
    /// Called once after the complete body has been validated.
    finish: *const fn (*anyopaque) Completion,
    /// Required when `finish` can return `wait`.
    poll_finish: ?*const fn (*anyopaque) Completion = null,
    /// Called once on any non-`done` termination. The sink releases its state.
    abort: *const fn (*anyopaque, AbortReason) void,
};

pub const OpenResult = union(enum) { accept: Sink, reject: http.Response };

/// Receives a head-only `RequestContext`: `body` is empty and `content_length`
/// carries the declared size when known. Every borrowed slice ends with the call.
/// A `reject` response may borrow `ctx.scratch` and has the same body limits as
/// a sink's terminal responses.
pub const OpenFn = *const fn (*const http.RequestContext) OpenResult;

/// Result of `Server.openUpload`. `buffered` leaves the request on the ordinary
/// dispatch path untouched. `reject` is sent before any `100 Continue`.
pub const Admission = union(enum) {
    buffered,
    reject: struct {
        response: http.Response,
        trace: ?telemetry.TraceContext = null,
    },
    accepted: struct {
        sink: Sink,
        /// Route limit enforced by the driver on bytes actually received.
        max_body_bytes: u64,
        /// The client sent `Expect: 100-continue`, and the driver answers it.
        expect_continue: bool,
        trace: ?telemetry.TraceContext = null,
    },
};
