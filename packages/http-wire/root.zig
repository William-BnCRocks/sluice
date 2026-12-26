//! http-wire: Zero-allocation, bounded sans-IO HTTP/1.1 request/response parser
//! and outbound request encoder with strict smuggling defense, offset-based
//! `ParsedRequestSpans` (immune to buffer reallocation), plus HTTP/2 Rapid Reset
//! & 0-RTT protocol guard configs.

pub const framing = @import("http_framing");
pub const c_cores = @import("c_cores.zig");
pub const multipart = framing.multipart;
pub const streaming = framing.streaming;
pub const huffman = framing.huffman;
pub const prefix_coding = framing.prefix_coding;
pub const hpack = framing.hpack;
pub const h2_frame = framing.h2_frame;
pub const field_rules = framing.field_rules;
pub const h2_session = framing.h2_session;
pub const h2_test_peer = framing.h2_test_peer;
pub const ChunkedDecoder = framing.ChunkedDecoder;
pub const SseDecoder = framing.SseDecoder;
pub const SseEvent = framing.SseEvent;

pub const headers_max = framing.headers_max;
pub const header_bytes_max = framing.header_bytes_max;
pub const method_token_bytes_max = framing.method_token_bytes_max;

pub const isValidMethodToken = framing.isValidMethodToken;
pub const Method = framing.Method;
pub const Header = framing.Header;
pub const ByteSpan = framing.ByteSpan;
pub const HeaderSpan = framing.HeaderSpan;
pub const ParsedRequestSpans = framing.ParsedRequestSpans;
pub const ParsedAuthority = framing.ParsedAuthority;
pub const AbsoluteRequestTarget = framing.AbsoluteRequestTarget;
pub const ParsedRequest = framing.ParsedRequest;
pub const ParseError = framing.ParseError;
pub const OutboundRequest = framing.OutboundRequest;
pub const EncodeError = framing.EncodeError;
pub const ResponseFraming = framing.ResponseFraming;
pub const OutboundResponse = framing.OutboundResponse;
pub const ResponseEncodeError = framing.ResponseEncodeError;
pub const parseAuthority = framing.parseAuthority;
pub const hostsMatch = framing.hostsMatch;
pub const authoritiesMatch = framing.authoritiesMatch;
pub const parseAbsoluteRequestTarget = framing.parseAbsoluteRequestTarget;
pub const encodeHttp1Request = framing.encodeHttp1Request;
pub const encodeHttp1RequestHead = framing.encodeHttp1RequestHead;
pub const encodeHttp1ResponseHead = framing.encodeHttp1ResponseHead;
pub const connectionPersists = framing.connectionPersists;
pub const statusReason = framing.statusReason;
pub const isBodylessStatus = framing.isBodylessStatus;
pub const ParsedResponse = framing.ParsedResponse;
pub const ResponseParseError = framing.ResponseParseError;
pub const parseHttp1ResponseHead = framing.parseHttp1ResponseHead;
pub const parseHttp1HeadSpans = framing.parseHttp1HeadSpans;
pub const parseHttp1Head = framing.parseHttp1Head;

pub const quic_h3 = @import("quic_h3.zig");

test {
    _ = framing;
    _ = c_cores;
    _ = quic_h3;
}
