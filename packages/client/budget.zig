//! Deadline, idle-timeout, and cooperative cancellation budget helpers
//! shared across TCP and TLS 1.3 client transports.

const std = @import("std");
const core_io = @import("core_io");
const root = @import("root.zig");

const CancelToken = core_io.CancelToken;

pub fn computeDeadlineFromTimeoutMs(io: std.Io, timeout_ms: u32) ?i96 {
    if (timeout_ms == 0) return null;
    const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
    return now_ns + (@as(i96, timeout_ms) * std.time.ns_per_ms);
}

pub fn combineDeadlines(a: ?i96, b: ?i96) ?i96 {
    if (a) |da| {
        if (b) |db| return @min(da, db);
        return da;
    }
    return b;
}

pub fn checkDeadline(io: std.Io, deadline: ?i96) error{ReadTimeout}!void {
    if (deadline) |dl| {
        if (std.Io.Clock.awake.now(io).nanoseconds >= dl) return error.ReadTimeout;
    }
}

pub fn computeWaitBudgetMs(io: std.Io, step_deadline_ns: ?i96) error{ReadTimeout}!i32 {
    if (step_deadline_ns) |dl| {
        const now_ns = std.Io.Clock.awake.now(io).nanoseconds;
        if (now_ns >= dl) return error.ReadTimeout;
        const max_wait_ns: i96 = @as(i96, std.math.maxInt(i32)) * std.time.ns_per_ms;
        const rem_ns = @min(dl - now_ns, max_wait_ns);
        const rem_ms_i96 = @max(@as(i96, 1), @divTrunc(rem_ns + (std.time.ns_per_ms - 1), std.time.ns_per_ms));
        return @intCast(@min(@as(i96, std.math.maxInt(i32)), rem_ms_i96));
    }
    return 60_000;
}

pub const TransferBudget = struct {
    io: std.Io,
    cancel: ?*const CancelToken = null,
    total_deadline_ns: ?i96 = null,
    idle_timeout_ms: u32 = 0,
    idle_deadline_ns: ?i96 = null,
    per_read_ms: u32 = 0,
    per_write_ms: u32 = 0,

    pub fn init(io: std.Io, opts: root.RequestOptions) TransferBudget {
        return .{
            .io = io,
            .cancel = opts.cancel_token,
            .total_deadline_ns = computeDeadlineFromTimeoutMs(io, opts.total_timeout_ms),
            .idle_timeout_ms = opts.idle_timeout_ms,
            .idle_deadline_ns = computeDeadlineFromTimeoutMs(io, opts.idle_timeout_ms),
            .per_read_ms = opts.read_timeout_ms,
            .per_write_ms = opts.write_timeout_ms,
        };
    }

    pub fn noteProgress(self: *TransferBudget) void {
        if (self.idle_timeout_ms > 0) {
            self.idle_deadline_ns = computeDeadlineFromTimeoutMs(self.io, self.idle_timeout_ms);
        }
    }

    pub fn checkActive(self: *const TransferBudget) error{ Canceled, ReadTimeout, IdleTimeout }!void {
        try core_io.poller.checkCanceled(self.io, self.cancel);
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.total_deadline_ns) |dl| {
            if (now_ns >= dl) return error.ReadTimeout;
        }
        if (self.idle_deadline_ns) |dl| {
            if (now_ns >= dl) return error.IdleTimeout;
        }
    }

    pub fn combinedBaseDeadline(self: *const TransferBudget) ?i96 {
        return combineDeadlines(self.total_deadline_ns, self.idle_deadline_ns);
    }

    pub fn effectiveReadDeadline(self: *const TransferBudget) ?i96 {
        return combineDeadlines(self.combinedBaseDeadline(), computeDeadlineFromTimeoutMs(self.io, self.per_read_ms));
    }

    pub fn effectiveWriteDeadline(self: *const TransferBudget) ?i96 {
        return combineDeadlines(self.combinedBaseDeadline(), computeDeadlineFromTimeoutMs(self.io, self.per_write_ms));
    }

    pub fn effectiveStepDeadline(self: *const TransferBudget, per_op_ms: u32) ?i96 {
        return combineDeadlines(self.combinedBaseDeadline(), computeDeadlineFromTimeoutMs(self.io, per_op_ms));
    }

    pub fn classifyTimeoutError(self: *const TransferBudget, is_write: bool, err: anyerror) anyerror {
        if (err != error.ReadTimeout) return err;
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.total_deadline_ns) |dl| {
            if (now_ns >= dl) return error.ReadTimeout;
        }
        if (self.idle_deadline_ns) |dl| {
            if (now_ns >= dl) return error.IdleTimeout;
        }
        return if (is_write) error.WriteTimeout else error.ReadTimeout;
    }

    pub fn classifyConnectError(self: *const TransferBudget, err: anyerror) anyerror {
        if (err != error.ConnectionTimedOut and err != error.Timeout) return err;
        const now_ns = std.Io.Clock.awake.now(self.io).nanoseconds;
        if (self.total_deadline_ns) |dl| {
            if (now_ns >= dl) return error.ReadTimeout;
        }
        if (self.idle_deadline_ns) |dl| {
            if (now_ns >= dl) return error.IdleTimeout;
        }
        return err;
    }
};
