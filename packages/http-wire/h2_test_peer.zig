//! h2_test_peer: an HTTP/2 client and a server for tests, without I/O. The
//! client records every response and uploads bodies from memory.

const std = @import("std");
const h2 = @import("h2_session.zig");

pub const TestClient = struct {
    gpa: std.mem.Allocator,
    session: *h2.Session,
    /// By stream, in the order of the requests.
    exchanges: [streams_max]Exchange = @splat(.{}),
    closed: u32 = 0,

    pub const streams_max = 64;

    pub const Exchange = struct {
        status: u16 = 0,
        /// Response fields and trailers as `name: value` lines.
        fields: std.ArrayList(u8) = .empty,
        body: std.ArrayList(u8) = .empty,
        ended: bool = false,
        /// Set when the stream is over; `no_error` after a normal end.
        closed: ?h2.ErrorCode = null,

        upload: []const u8 = "",
        uploaded: usize = 0,
        /// End the upload with an empty DATA frame.
        separate_end: bool = false,

        pub fn field(item: *const Exchange, name: []const u8) ?[]const u8 {
            var lines = std.mem.splitScalar(u8, item.fields.items, '\n');
            while (lines.next()) |line| {
                if (line.len > name.len and std.mem.startsWith(u8, line, name) and line[name.len] == ':') return line[name.len + 2 ..];
            }
            return null;
        }
    };

    pub const RequestOptions = struct {
        authority: []const u8 = "localhost",
        fields: []const h2.Field = &.{},
        upload: ?[]const u8 = null,
        separate_end: bool = false,
    };

    pub fn create(gpa: std.mem.Allocator, options: h2.Options) !*TestClient {
        const client = try gpa.create(TestClient);
        errdefer gpa.destroy(client);
        client.* = .{ .gpa = gpa, .session = try .create(gpa, .client, options) };
        return client;
    }

    pub fn destroy(client: *TestClient) void {
        for (&client.exchanges) |*item| {
            item.fields.deinit(client.gpa);
            item.body.deinit(client.gpa);
        }
        client.session.release();
        client.gpa.destroy(client);
    }

    pub fn exchange(client: *TestClient, id: i32) *Exchange {
        return &client.exchanges[@intCast(@divFloor(id - 1, 2))];
    }

    /// Returns the stream as the server's API numbers it.
    pub fn request(client: *TestClient, method: []const u8, path: []const u8, options: RequestOptions) !i32 {
        var fields: [16]h2.Field = undefined;
        fields[0..4].* = .{
            .{ .name = ":method", .value = method },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = options.authority },
            .{ .name = ":path", .value = path },
        };
        @memcpy(fields[4..][0..options.fields.len], options.fields);
        const id = try client.session.request(
            fields[0 .. 4 + options.fields.len],
            .{ .body = if (options.upload == null) .none else .source },
        );
        const item = client.exchange(id);
        item.upload = options.upload orelse "";
        item.separate_end = options.separate_end;
        return id;
    }

    /// Octets for the server. Report what it took with `sent`.
    pub fn output(client: *TestClient) ![]const u8 {
        return client.session.output(client);
    }

    pub fn sent(client: *TestClient, len: usize) !void {
        client.session.sent(len);
        while (client.session.takeEvent()) |event| try client.note(event);
    }

    pub fn receive(client: *TestClient, bytes: []const u8) !void {
        var rest = bytes;
        while (try client.session.receive(&rest)) |event| try client.note(event);
    }

    /// Provides upload octets to the session.
    pub fn read(client: *TestClient, id: h2.StreamId, out: []u8) h2.Read {
        const item = client.exchange(id);
        const rest = item.upload[item.uploaded..];
        const len = @min(rest.len, out.len);
        @memcpy(out[0..len], rest[0..len]);
        item.uploaded += len;
        const more = len < rest.len or (len > 0 and item.separate_end);
        return .{ .data = .{ .len = len, .end = if (more) .more else .stream } };
    }

    fn note(client: *TestClient, event: h2.Event) !void {
        switch (event) {
            .field => |field| {
                const item = client.exchange(field.stream);
                if (std.mem.eql(u8, field.name, ":status")) item.status = try std.fmt.parseInt(u16, field.value, 10);
                try item.fields.print(client.gpa, "{s}: {s}\n", .{ field.name, field.value });
            },
            .head_end => |head| if (head.end_stream) {
                client.exchange(head.stream).ended = true;
            },
            .data => |data| try client.exchange(data.stream).body.appendSlice(client.gpa, data.bytes),
            .data_end => |end| client.exchange(end.stream).ended = true,
            .closed => |closed| {
                client.exchange(closed.stream).closed = closed.code;
                client.closed += 1;
            },
            else => {},
        }
    }
};

/// Answers with an application that provides
/// `onRequest(*App, *h2.Session, StreamId)`, called once a request is complete,
/// `read` for response bodies, and optionally `onHead` (called instead at the
/// end of its head), `onField`, `onData` and `onClosed`.
pub fn TestServer(comptime App: type) type {
    return struct {
        session: *h2.Session,
        app: *App,

        const Self = @This();

        pub fn init(gpa: std.mem.Allocator, app: *App, options: h2.Options) !Self {
            return .{ .session = try .create(gpa, .server, options), .app = app };
        }

        pub fn deinit(server: *Self) void {
            server.session.release();
        }

        pub fn receive(server: *Self, bytes: []const u8) !void {
            var rest = bytes;
            while (try server.session.receive(&rest)) |event| try server.note(event);
        }

        pub fn output(server: *Self) ![]const u8 {
            return server.session.output(server.app);
        }

        pub fn sent(server: *Self, len: usize) !void {
            server.session.sent(len);
            while (server.session.takeEvent()) |event| try server.note(event);
        }

        fn note(server: *Self, event: h2.Event) !void {
            switch (event) {
                .field => |field| if (@hasDecl(App, "onField")) try server.app.onField(field.name, field.value),
                .data => |data| if (@hasDecl(App, "onData")) try server.app.onData(data.bytes),
                .head_end => |head| {
                    if (@hasDecl(App, "onHead")) try server.app.onHead(server.session, head.stream);
                    if (head.end_stream) try server.app.onRequest(server.session, head.stream);
                },
                .data_end => |end| try server.app.onRequest(server.session, end.stream),
                .closed => |closed| if (@hasDecl(App, "onClosed")) server.app.onClosed(closed.code),
                else => {},
            }
        }
    };
}

test "a test client gets a response from a test server" {
    const gpa = std.testing.allocator;
    const App = struct {
        path_seen: bool = false,

        pub fn onField(app: *@This(), name: []const u8, value: []const u8) !void {
            if (!std.mem.eql(u8, name, ":path")) return;
            try std.testing.expectEqualStrings("/healthz", value);
            app.path_seen = true;
        }

        pub fn onRequest(_: *@This(), session: *h2.Session, id: h2.StreamId) !void {
            try session.respond(id, &.{
                .{ .name = ":status", .value = "200" },
                .{ .name = "content-type", .value = "text/plain" },
            }, .source);
        }

        pub fn read(_: *@This(), _: h2.StreamId, out: []u8) h2.Read {
            out[0..5].* = "ok-h2".*;
            return .{ .data = .{ .len = 5, .end = .stream } };
        }
    };
    var app: App = .{};
    var server: TestServer(App) = try .init(gpa, &app, .{
        .settings = &.{.{ .id = .max_concurrent_streams, .value = 128 }},
        .streams_max = 128,
    });
    defer server.deinit();
    const client: *TestClient = try .create(gpa, .{});
    defer client.destroy();
    const id = try client.request("GET", "/healthz", .{});
    for (0..8) |_| {
        const request = try client.output();
        try server.receive(request);
        try client.sent(request.len);
        const response = try server.output();
        try client.receive(response);
        try server.sent(response.len);
        if (client.closed > 0) break;
    }
    const item = client.exchange(id);
    try std.testing.expect(app.path_seen);
    try std.testing.expectEqual(200, item.status);
    try std.testing.expectEqualStrings("text/plain", item.field("content-type").?);
    try std.testing.expectEqualStrings("ok-h2", item.body.items);
    try std.testing.expectEqual(.no_error, item.closed.?);
}
