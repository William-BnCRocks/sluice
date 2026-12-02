const std = @import("std");

pub const Upload = struct {
    reader: *std.Io.Reader,
    length: u64,
};

/// A streaming writer invokes this probe when the peer becomes readable.
/// Propagate its errors to stop the upload without sending the remaining bytes.
pub const ResponseProbe = struct {
    ctx: *anyopaque,
    checkFn: *const fn (*anyopaque) anyerror!void,

    pub fn check(self: ResponseProbe) !void {
        try self.checkFn(self.ctx);
    }
};
