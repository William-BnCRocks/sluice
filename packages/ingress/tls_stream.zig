//! tls_stream: Independent TLS stream listeners that terminate TLS for one
//! exact SNI name and relay the plaintext byte stream to one TCP upstream.
//!
//! Each `Listener` is one immutable generation: its name, endpoint, upstream,
//! SNI name, certificate chain, TLS policy and deadlines are fixed at
//! `initInPlace`. A generation always starts paused and accepts connections
//! only after `activate` confirms the caller-measured `Stamp`. Upgrades prepare
//! a new generation, activate it, and drain the previous one; nothing is
//! remapped while a generation runs.
//!
//! A single owner thread drives every method. Established sessions keep
//! running while paused; draining is irreversible and closes every remaining
//! session at the hard deadline.

const std = @import("std");
const builtin = @import("builtin");
const build_options = @import("build_options");
const core_io = @import("core_io");
const http_server = @import("http_server");
const pki = @import("pki");
const driver = @import("tls_stream_pump.zig");

const net = std.Io.net;
const tls_filter = http_server.tls_filter;
const Context = tls_filter.Tls13BioFilter.Context;
const TcpListener = core_io.os_driver.TcpListener;
const ActivationSet = core_io.listen_fds.ActivationSet;
const Sha256 = std.crypto.hash.sha2.Sha256;

const posix_activation = builtin.os.tag != .windows and builtin.os.tag != .freestanding;

pub const Timeouts = driver.Timeouts;
pub const Stats = driver.Stats;

/// Domain-separated SHA-256 over everything that decides what a generation serves.
pub const Stamp = [32]u8;

pub const Config = struct {
    /// Listener name; also the exact `LISTEN_FDNAMES` entry adopted on activation.
    name: []const u8,
    listen: net.IpAddress,
    upstream: net.IpAddress,
    /// The only name served. Wildcards are refused.
    sni_host: []const u8,
    tls_min_version: tls_filter.TlsMinVersion = .tls1_3,
    timeouts: Timeouts = .{},
    /// Hard deadline from `beginDrain` until every remaining session is closed.
    drain_timeout_ms: u32 = 30000,
};

/// Matches the systemd `LISTEN_FDNAMES` limit.
const name_bytes_max: usize = 255;
const timeout_ms_max: u32 = 24 * 60 * 60 * 1000;
const listen_backlog: u31 = 128;
const stamp_domain: []const u8 = "sluice.ingress.tls_stream.stamp.v1\x00";

const ConfigError = error{
    InvalidName,
    InvalidSniHost,
    InvalidUpstream,
    UpstreamIsListener,
    UpstreamOwnershipUnknown,
    InvalidTimeouts,
    InvalidDrainTimeout,
};

const AdoptError = error{
    ActivationUnsupported,
    InvalidFd,
    TooManyFds,
    MissingInheritedListener,
    DuplicateInheritedListener,
    InheritedListenerAdopted,
    InheritedSocketMismatch,
    InheritedSocketNotListening,
    InheritedAddressMismatch,
};

fn validateName(name: []const u8) ConfigError!void {
    if (name.len == 0 or name.len > name_bytes_max) return error.InvalidName;
    for (name) |ch| {
        if (ch < 0x20 or ch >= 0x7f or ch == ':') return error.InvalidName;
    }
}

fn validateTimeout(ms: u32) bool {
    return ms != 0 and ms <= timeout_ms_max;
}

fn isUnspecified(ip: net.IpAddress) bool {
    return switch (ip) {
        .ip4 => |v4| std.mem.allEqual(u8, &v4.bytes, 0),
        .ip6 => |v6| std.mem.allEqual(u8, &v6.bytes, 0),
    };
}

/// Family, address, port and IPv6 scope; flow labels are ignored.
fn endpointEql(a: net.IpAddress, b: net.IpAddress) bool {
    // IpAddress.eql compares family, bytes and port. Adoption also requires the exact interface.
    return a.eql(&b) and (a != .ip6 or a.ip6.interface.index == b.ip6.interface.index);
}

/// Whether `a` and `b` name the same TCP destination. Only link-local scope
/// tells otherwise-equal addresses apart (a ::1 listener with scope 0 accepts
/// ::1%N). An unspecified scope on a link-local address may match any
/// interface, so it is treated as the same destination.
fn sameDestination(a: net.IpAddress, b: net.IpAddress) bool {
    if (!a.eql(&b)) return false;
    if (a != .ip6 or !a.ip6.isLinkLocal()) return true;
    return a.ip6.interface.isNone() or b.ip6.interface.isNone() or
        a.ip6.interface.index == b.ip6.interface.index;
}

const Coverage = enum { no, yes, if_local };

/// A wildcard also owns loopback and every local address in each family the
/// socket accepts; whether a non-loopback address is local is left to the caller.
fn listenerCoverage(listen: net.IpAddress, upstream: net.IpAddress, dual_stack: bool) Coverage {
    if (listen.getPort() != upstream.getPort()) return .no;
    const local = core_io.poller.unwrapIpv4MappedIpAddress(listen);
    const target = core_io.poller.unwrapIpv4MappedIpAddress(upstream);
    if (sameDestination(local, target)) return .yes;
    if (!isUnspecified(local) or !(dual_stack or std.meta.activeTag(local) == std.meta.activeTag(target))) return .no;
    return if (core_io.Address.fromPeer(target).isLoopback()) .yes else .if_local;
}

fn coveredWhen(coverage: Coverage, owned: core_io.poller.AddressOwnership) ConfigError!bool {
    return switch (coverage) {
        .no => false,
        .yes => true,
        .if_local => switch (owned) {
            .local => true,
            .not_local => false,
            .unknown => error.UpstreamOwnershipUnknown,
        },
    };
}

/// Probes address ownership only for a same-port, non-loopback target under a wildcard.
fn targetsListener(listen: net.IpAddress, upstream: net.IpAddress, dual_stack: bool) ConfigError!bool {
    const coverage = listenerCoverage(listen, upstream, dual_stack);
    if (coverage != .if_local) return coveredWhen(coverage, .unknown);
    return coveredWhen(coverage, core_io.poller.probeLocalAddress(upstream));
}

/// Validates `config` and returns the canonical SNI name (no trailing dot).
fn validateConfig(config: Config) ConfigError![]const u8 {
    try validateName(config.name);
    const host = tls_filter.validateSniHost(config.sni_host) catch return error.InvalidSniHost;
    if (std.mem.startsWith(u8, host, "*.")) return error.InvalidSniHost;
    if (config.upstream.getPort() == 0 or isUnspecified(core_io.poller.unwrapIpv4MappedIpAddress(config.upstream)))
        return error.InvalidUpstream;
    // Cross-family coverage, the effective port and local ownership are checked on the bound socket.
    if (listenerCoverage(config.listen, config.upstream, false) == .yes) return error.UpstreamIsListener;
    const t = config.timeouts;
    if (!validateTimeout(t.handshake_ms) or !validateTimeout(t.connect_ms) or
        !validateTimeout(t.idle_ms) or !validateTimeout(t.shutdown_ms))
        return error.InvalidTimeouts;
    if (!validateTimeout(config.drain_timeout_ms)) return error.InvalidDrainTimeout;
    return host;
}

const Inherited = struct {
    index: u32,
    fd: i32,
    bound: net.IpAddress,
};

/// Finds the single descriptor named exactly `name` and checks that it is a
/// listening TCP socket bound to exactly `want`. Never adopts or closes.
fn findInherited(set: *const ActivationSet, name: []const u8, want: net.IpAddress) AdoptError!Inherited {
    if (comptime !posix_activation) return error.ActivationUnsupported;
    set.validateUniqueFds() catch |err| return switch (err) {
        error.TooManyFds => error.TooManyFds,
        else => error.InvalidFd,
    };
    var found: ?u32 = null;
    var similar: u32 = 0;
    for (set.slice(), 0..) |entry, i| {
        if (!std.ascii.eqlIgnoreCase(entry.name, name)) continue;
        similar += 1;
        if (std.mem.eql(u8, entry.name, name)) found = @intCast(i);
    }
    // Names that differ only in case are ambiguous for `takeByName`-style callers.
    if (similar > 1) return error.DuplicateInheritedListener;
    const index = found orelse return error.MissingInheritedListener;
    if (set.isAdopted(index)) return error.InheritedListenerAdopted;
    const fd = set.slice()[index].fd;
    const want_kind: core_io.listen_fds.SocketKind = switch (want) {
        .ip4 => .tcp_inet,
        .ip6 => .tcp_inet6,
    };
    if (core_io.listen_fds.classifySocketPosix(fd) != want_kind) return error.InheritedSocketMismatch;
    if (!core_io.listen_fds.isListeningSocketPosix(fd)) return error.InheritedSocketNotListening;
    const bound = core_io.listen_fds.queryBoundIpPosix(fd) orelse return error.InheritedSocketMismatch;
    if (!endpointEql(bound, want)) return error.InheritedAddressMismatch;
    return .{ .index = index, .fd = fd, .bound = bound };
}

fn hashU32(h: *Sha256, value: u32) void {
    var buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &buf, value, .big);
    h.update(&buf);
}

fn hashBytes(h: *Sha256, bytes: []const u8) void {
    hashU32(h, @intCast(bytes.len));
    h.update(bytes);
}

fn hashEndpoint(h: *Sha256, ip: net.IpAddress) void {
    switch (ip) {
        .ip4 => |v4| {
            h.update(&.{4});
            h.update(&v4.bytes);
            hashU32(h, v4.port);
        },
        .ip6 => |v6| {
            h.update(&.{6});
            h.update(&v6.bytes);
            hashU32(h, v6.port);
            hashU32(h, v6.interface.index);
        },
    }
}

fn monotonicNs(io: std.Io) i64 {
    return @intCast(std.Io.Clock.awake.now(io).nanoseconds);
}

pub fn Listener(comptime capacity: usize) type {
    comptime std.debug.assert(capacity > 0);

    return struct {
        const Self = @This();
        const Phase = enum { paused, active, draining };

        ctx: Context,
        pump: driver.Pump(capacity),
        listener: TcpListener,
        listener_open: bool,
        dual_stack: bool,
        bound_ip: net.IpAddress,
        upstream: net.IpAddress,
        tls_min_version: tls_filter.TlsMinVersion,
        timeouts: Timeouts,
        drain_timeout_ms: u32,
        phase: Phase,
        drain_deadline_ns: i64,
        name_buf: [name_bytes_max]u8,
        name_len: u16,
        sni_buf: [tls_filter.sni_name_bytes_max]u8,
        sni_len: u16,
        /// Test-only wall clock in epoch seconds for `activate`; absent outside tests.
        test_wall_epoch: if (builtin.is_test) ?i64 else void,

        /// Prepares a paused generation. With `activation` the descriptor named
        /// exactly `config.name` is adopted only once every check has passed;
        /// otherwise `config.listen` is bound (port 0 picks a free port).
        /// `chain_pem` and `key_pem` are read here and never retained.
        pub fn initInPlace(
            self: *Self,
            io: std.Io,
            config: Config,
            activation: ?*ActivationSet,
            chain_pem: []const u8,
            key_pem: []const u8,
        ) !void {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const host = try validateConfig(config);
            self.name_len = @intCast(config.name.len);
            @memcpy(self.name_buf[0..config.name.len], config.name);
            self.sni_len = @intCast(host.len);
            for (host, 0..) |ch, i| self.sni_buf[i] = std.ascii.toLower(ch);
            self.upstream = config.upstream;
            self.tls_min_version = config.tls_min_version;
            self.timeouts = config.timeouts;
            self.drain_timeout_ms = config.drain_timeout_ms;
            self.phase = .paused;
            self.drain_deadline_ns = 0;
            self.test_wall_epoch = if (builtin.is_test) null else {};

            self.ctx = try Context.init(io, .{
                .enable_h2 = false,
                .alpn_protocol = null,
                .min_version = config.tls_min_version,
                .unknown_sni = .reject,
            });
            errdefer self.ctx.deinit();
            try self.installIdentity(io, chain_pem, key_pem);
            _ = try self.ctx.measurePublicIdentity();

            if (activation) |set| {
                if (comptime !posix_activation) return error.ActivationUnsupported;
                const inherited = try findInherited(set, config.name, config.listen);
                try self.checkBoundListener(inherited.fd, inherited.bound);
                // Finish fallible setup before fromInheritedFd changes descriptor flags.
                if (!core_io.poller.setNonBlocking(inherited.fd)) return error.ListenerSetupFailed;
                self.listener = TcpListener.fromInheritedFd(inherited.fd, core_io.os_driver.fromIpAddress(inherited.bound));
                self.listener.non_blocking = true;
                set.markAdopted(inherited.index);
            } else {
                self.listener = try TcpListener.bindIp(io, config.listen, listen_backlog);
                errdefer self.listener.close(io);
                try self.checkBoundListener(self.listener.handle(), self.listener.boundIp());
                if (!self.listener.setListenerNonBlocking()) return error.ListenerSetupFailed;
            }
            self.listener_open = true;
            self.bound_ip = self.listener.boundIp();
            self.pump.initInPlace();
        }

        fn checkBoundListener(self: *Self, sock: core_io.poller.SocketHandle, bound: net.IpAddress) !void {
            self.dual_stack = bound == .ip6 and isUnspecified(bound) and
                !(core_io.poller.socketIpv6Only(sock) orelse return error.ListenerSetupFailed);
            if (try targetsListener(bound, self.upstream, self.dual_stack)) return error.UpstreamIsListener;
        }

        /// Installs the configured chain as the only SNI entry and as the
        /// default, so the measured identity holds no ephemeral key. Unknown and
        /// absent SNI are refused, so the default is never served.
        fn installIdentity(self: *Self, io: std.Io, chain_pem: []const u8, key_pem: []const u8) !void {
            const host = self.sni_buf[0..self.sni_len];
            const now_epoch = std.Io.Clock.real.now(io).toSeconds();
            var identity = try pki.x509.initServerIdentity(chain_pem, key_pem, now_epoch);
            defer identity.deinit();
            if (!try pki.x509.serverIdentityCoversHost(identity.ctx, host)) return error.CertHostMismatch;
            const prepared = try self.ctx.prepareServerIdentity(&identity);
            _ = prepared.install(&self.ctx);
            _ = try self.ctx.setSniPem(host, chain_pem, key_pem, now_epoch);
            if (self.ctx.sniHostCount() != 1 or !self.ctx.hasSniHost(host)) return error.SniInstallFailed;
        }

        /// Closes every session, the listening descriptor and the TLS context.
        pub fn deinit(self: *Self, io: std.Io) void {
            self.pump.deinit();
            if (self.listener_open) self.listener.close(io);
            self.ctx.deinit();
            self.* = undefined;
        }

        /// The actual bound endpoint, including an assigned ephemeral port.
        pub fn boundIp(self: *const Self) net.IpAddress {
            return self.bound_ip;
        }

        /// Measures the live identity: name, bound endpoint and families, upstream, SNI name,
        /// public chain and TLS policy, deadlines and session capacity.
        pub fn stamp(self: *const Self) !Stamp {
            const identity = try self.ctx.measurePublicIdentity();
            var h = Sha256.init(.{});
            h.update(stamp_domain);
            h.update("name\x00");
            hashBytes(&h, self.name_buf[0..self.name_len]);
            h.update("listen\x00");
            hashEndpoint(&h, self.bound_ip);
            if (self.dual_stack) h.update("dual-stack\x00");
            h.update("upstream\x00");
            hashEndpoint(&h, self.upstream);
            h.update("sni\x00");
            hashBytes(&h, self.sni_buf[0..self.sni_len]);
            h.update("tls\x00");
            h.update(&identity);
            const min_version: u8 = switch (self.tls_min_version) {
                .tls1_2 => 2,
                .tls1_3 => 3,
            };
            h.update(&.{min_version});
            // No ALPN and no HTTP/2: the stream is opaque.
            h.update(&.{0});
            h.update("deadlines\x00");
            hashU32(&h, self.timeouts.handshake_ms);
            hashU32(&h, self.timeouts.connect_ms);
            hashU32(&h, self.timeouts.idle_ms);
            hashU32(&h, self.timeouts.shutdown_ms);
            hashU32(&h, self.drain_timeout_ms);
            h.update("capacity\x00");
            hashU32(&h, @intCast(capacity));
            return h.finalResult();
        }

        /// Starts accepting once the live stamp equals `expected` and every
        /// installed public certificate is valid at the current wall time.
        /// The stamp does not depend on time, so this is checked on each call,
        /// including when resuming. On any error the phase is unchanged.
        pub fn activate(self: *Self, io: std.Io, expected: Stamp) !void {
            if (self.phase == .draining) return error.Draining;
            const current = try self.stamp();
            if (!std.crypto.timing_safe.eql(Stamp, current, expected)) return error.StampMismatch;
            try self.checkIdentityCurrent(self.wallEpoch(io));
            self.phase = .active;
        }

        fn wallEpoch(self: *const Self, io: std.Io) i64 {
            if (comptime builtin.is_test) {
                if (self.test_wall_epoch) |epoch| return epoch;
            }
            return std.Io.Clock.real.now(io).toSeconds();
        }

        /// Applies the setup validity rule to the default context and the SNI
        /// entry, which the stamp has just confirmed.
        fn checkIdentityCurrent(self: *const Self, now_epoch: i64) !void {
            if (comptime !build_options.enable_tls) return error.TlsCoresDisabled;
            const default_ctx = self.ctx.ssl_ctx orelse return error.IdentityUnavailable;
            if (!try pki.x509.serverCredentialsValidAt(default_ctx, now_epoch)) return error.CertNotCurrentlyValid;
            for (&self.ctx.sni_entries) |*entry| {
                if (!entry.occupied) continue;
                const sni_ctx = entry.ssl_ctx orelse return error.IdentityUnavailable;
                if (!try pki.x509.serverCredentialsValidAt(sni_ctx, now_epoch)) return error.CertNotCurrentlyValid;
            }
        }

        /// Stops accepting; established sessions continue.
        pub fn pause(self: *Self) void {
            if (self.phase == .active) self.phase = .paused;
        }

        /// Stops accepting for good, closes the listening descriptor and starts
        /// the hard deadline for the remaining sessions.
        pub fn beginDrain(self: *Self, io: std.Io) void {
            if (self.phase == .draining) return;
            self.phase = .draining;
            const budget: i64 = @as(i64, self.drain_timeout_ms) * std.time.ns_per_ms;
            self.drain_deadline_ns = monotonicNs(io) +| budget;
            if (self.listener_open) {
                self.listener.close(io);
                self.listener_open = false;
            }
        }

        pub fn isDrained(self: *const Self) bool {
            return self.phase == .draining and self.pump.activeCount() == 0;
        }

        pub fn activeCount(self: *const Self) usize {
            return self.pump.activeCount();
        }

        /// Cumulative for this generation, including after the last session drains.
        pub fn stats(self: *const Self) Stats {
            return self.pump.stats();
        }

        /// Services sessions for up to `wait_ms`, accepting only while active.
        pub fn step(self: *Self, io: std.Io, wait_ms: i32) !void {
            const accepting: ?*TcpListener = if (self.phase == .active) &self.listener else null;
            try self.pump.step(io, accepting, &self.ctx, self.upstream, self.timeouts, .{
                .before_ns = monotonicNs(io),
                .drain_deadline_ns = if (self.phase == .draining) self.drain_deadline_ns else null,
            }, wait_ms);
        }
    };
}

test "IPv6 wildcard covers IPv4 loopback only when dual-stack" {
    const listen: net.IpAddress = .{ .ip6 = .unspecified(443) };
    const v4: net.IpAddress = .{ .ip4 = .loopback(443) };
    const mapped: net.IpAddress = .{ .ip6 = .fromIp4(v4.ip4) };
    for ([_]bool{ false, true }) |dual_stack| {
        const want: Coverage = if (dual_stack) .yes else .no;
        try std.testing.expectEqual(want, listenerCoverage(listen, v4, dual_stack));
        try std.testing.expectEqual(want, listenerCoverage(listen, mapped, dual_stack));
        try std.testing.expectEqual(Coverage.yes, listenerCoverage(listen, .{ .ip6 = .loopback(443) }, dual_stack));
        try std.testing.expectEqual(Coverage.no, listenerCoverage(listen, .{ .ip4 = .loopback(444) }, dual_stack));
        // Loopback answers without probing.
        try std.testing.expectEqual(dual_stack, try targetsListener(listen, v4, dual_stack));
        try std.testing.expect(try targetsListener(listen, .{ .ip6 = .loopback(443) }, dual_stack));
    }
}

test "same-port non-loopback targets under a wildcard depend on local ownership" {
    // Documentation ranges stand in for a local interface address and a remote host.
    const v4: net.IpAddress = .{ .ip4 = .{ .bytes = .{ 192, 0, 2, 1 }, .port = 443 } };
    const mapped: net.IpAddress = .{ .ip6 = .fromIp4(v4.ip4) };
    const v6: net.IpAddress = .{ .ip6 = .{ .bytes = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 }, .port = 443 } };
    const any4: net.IpAddress = .{ .ip4 = .unspecified(443) };
    const any6: net.IpAddress = .{ .ip6 = .unspecified(443) };
    const Case = struct { listen: net.IpAddress, target: net.IpAddress, dual_stack: bool, want: Coverage };
    const cases = [_]Case{
        .{ .listen = any4, .target = v4, .dual_stack = false, .want = .if_local },
        .{ .listen = any4, .target = mapped, .dual_stack = false, .want = .if_local },
        .{ .listen = any4, .target = v6, .dual_stack = false, .want = .no },
        .{ .listen = any6, .target = v6, .dual_stack = false, .want = .if_local },
        .{ .listen = any6, .target = v6, .dual_stack = true, .want = .if_local },
        // IPv4 endpoints are outside an IPv6-only wildcard.
        .{ .listen = any6, .target = v4, .dual_stack = false, .want = .no },
        .{ .listen = any6, .target = mapped, .dual_stack = false, .want = .no },
        .{ .listen = any6, .target = v4, .dual_stack = true, .want = .if_local },
        .{ .listen = any6, .target = mapped, .dual_stack = true, .want = .if_local },
        // Other ports and specific listen addresses never need a probe.
        .{ .listen = any4, .target = .{ .ip4 = .{ .bytes = v4.ip4.bytes, .port = 444 } }, .dual_stack = false, .want = .no },
        .{ .listen = any6, .target = .{ .ip6 = .{ .bytes = v6.ip6.bytes, .port = 444 } }, .dual_stack = true, .want = .no },
        .{ .listen = .{ .ip4 = .loopback(443) }, .target = v4, .dual_stack = false, .want = .no },
        .{ .listen = v4, .target = mapped, .dual_stack = false, .want = .yes },
    };
    for (cases) |case| {
        const coverage = listenerCoverage(case.listen, case.target, case.dual_stack);
        try std.testing.expectEqual(case.want, coverage);
        if (coverage != .if_local) continue;
        // Synthetic local address: refused. Synthetic remote host: allowed. Unknown: refused.
        try std.testing.expect(try coveredWhen(coverage, .local));
        try std.testing.expect(!try coveredWhen(coverage, .not_local));
        try std.testing.expectError(error.UpstreamOwnershipUnknown, coveredWhen(coverage, .unknown));
    }
    for ([_]core_io.poller.AddressOwnership{ .local, .not_local, .unknown }) |owned| {
        try std.testing.expect(!try coveredWhen(.no, owned));
        try std.testing.expect(try coveredWhen(.yes, owned));
    }
}

test "concrete IPv6 listeners compare scope only for link-local destinations" {
    const ll: [16]u8 = .{ 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    // Documentation prefix standing in for a global unicast address.
    const global: [16]u8 = .{ 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    const loop = net.Ip6Address.loopback(443).bytes;
    const At = struct {
        fn at(bytes: [16]u8, port: u16, scope: u32) net.IpAddress {
            return .{ .ip6 = .{ .bytes = bytes, .port = port, .interface = .{ .index = scope } } };
        }
    };
    const at = At.at;
    const Case = struct { listen: net.IpAddress, target: net.IpAddress, want: Coverage };
    const cases = [_]Case{
        // Scope never distinguishes loopback or global destinations.
        .{ .listen = at(loop, 443, 0), .target = at(loop, 443, 3), .want = .yes },
        .{ .listen = at(loop, 443, 3), .target = at(loop, 443, 0), .want = .yes },
        .{ .listen = at(loop, 443, 2), .target = at(loop, 443, 3), .want = .yes },
        .{ .listen = at(global, 443, 0), .target = at(global, 443, 7), .want = .yes },
        .{ .listen = at(global, 443, 5), .target = at(global, 443, 7), .want = .yes },
        // Link-local: distinct nonzero scopes are distinct links.
        .{ .listen = at(ll, 443, 2), .target = at(ll, 443, 3), .want = .no },
        .{ .listen = at(ll, 443, 2), .target = at(ll, 443, 2), .want = .yes },
        // Link-local with an unspecified scope may be any link: refuse.
        .{ .listen = at(ll, 443, 0), .target = at(ll, 443, 3), .want = .yes },
        .{ .listen = at(ll, 443, 3), .target = at(ll, 443, 0), .want = .yes },
        .{ .listen = at(ll, 443, 0), .target = at(ll, 443, 0), .want = .yes },
        // Other ports and other addresses stay remote whatever the scope.
        .{ .listen = at(loop, 443, 0), .target = at(loop, 444, 3), .want = .no },
        .{ .listen = at(global, 443, 0), .target = at(global, 444, 7), .want = .no },
        .{ .listen = at(ll, 443, 0), .target = at(ll, 444, 3), .want = .no },
        .{ .listen = at(global, 443, 0), .target = at(ll, 443, 0), .want = .no },
        .{ .listen = at(loop, 443, 0), .target = .{ .ip4 = .loopback(443) }, .want = .no },
    };
    for (cases) |case| {
        for ([_]bool{ false, true }) |dual_stack| {
            try std.testing.expectEqual(case.want, listenerCoverage(case.listen, case.target, dual_stack));
            // Concrete listeners never probe ownership.
            try std.testing.expectEqual(case.want == .yes, try targetsListener(case.listen, case.target, dual_stack));
        }
    }
    // Inherited descriptors still match exactly, scope included.
    try std.testing.expect(!endpointEql(at(loop, 443, 0), at(loop, 443, 3)));
    try std.testing.expect(!endpointEql(at(ll, 443, 0), at(ll, 443, 3)));
    try std.testing.expect(endpointEql(at(ll, 443, 3), at(ll, 443, 3)));
}

test {
    _ = @import("tls_stream_test.zig");
}
