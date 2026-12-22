//! Test binary whose first test stops the process, for the `-Dtest-filter` runner checks.

const std = @import("std");

test "stops the binary" {
    std.process.exit(3);
}

test "matches after the stop" {}
