//! systemd socket activation (LISTEN_PID / LISTEN_FDS) parser.
//! Enables non-root :80/:443 binding and zero-downtime in-place binary restarts.

const std = @import("std");
const assert = std.debug.assert;

pub const sd_listen_fds_start: i32 = 3;
pub const listen_fds_max: u32 = 64;

pub const ActivationRange = struct {
    first_fd: i32,
    count: u32,

    pub fn fdAt(self: ActivationRange, index: u32) i32 {
        assert(index < self.count);
        return self.first_fd + @as(i32, @intCast(index));
    }
};

pub const ActivationError = error{
    InvalidPid,
    InvalidCount,
    TooManyFds,
};

/// Pure parser for LISTEN_PID and LISTEN_FDS strings (testable without OS env mutation).
pub fn parseEnv(
    current_pid: i64,
    listen_pid_str: ?[]const u8,
    listen_fds_str: ?[]const u8,
) ActivationError!?ActivationRange {
    assert(current_pid > 0);
    const pid_raw = listen_pid_str orelse return null;
    const fds_raw = listen_fds_str orelse return null;

    const target_pid = std.fmt.parseInt(i64, pid_raw, 10) catch return error.InvalidPid;
    if (target_pid != current_pid) return null;

    const count = std.fmt.parseInt(u32, fds_raw, 10) catch return error.InvalidCount;
    if (count == 0) return null;
    if (count > listen_fds_max) return error.TooManyFds;

    return .{
        .first_fd = sd_listen_fds_start,
        .count = count,
    };
}

test "LISTEN_FDS parses matching PID, ignores mismatched PID, and enforces cap" {
    const ok = (try parseEnv(1234, "1234", "3")) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(i32, 3), ok.first_fd);
    try std.testing.expectEqual(@as(u32, 3), ok.count);
    try std.testing.expectEqual(@as(i32, 5), ok.fdAt(2));

    try std.testing.expect((try parseEnv(1234, "9999", "2")) == null);
    try std.testing.expect((try parseEnv(1234, null, "2")) == null);
    try std.testing.expectError(error.TooManyFds, parseEnv(1234, "1234", "99"));
}
