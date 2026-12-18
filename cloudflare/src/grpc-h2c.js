// Minimal unary gRPC client over cleartext HTTP/2 (h2c).
//
// Why this exists: Hypersnap nodes expose SubmitMessage and reads as
// native gRPC on TCP :3383. Cloudflare Workers fetch() cannot speak
// native gRPC to an arbitrary h2c endpoint, but Workers can open an
// outbound TCP socket. This implements just enough HTTP/2 for one
// unary request per connection: client preface, SETTINGS, HEADERS,
// DATA, frame parsing, PING/SETTINGS acknowledgements, and trailers.
//
// It is not a general HTTP/2 client. No multiplexing, no streaming,
// no server push, no connection reuse. Those are not needed here.

import HPACK from "hpack";
import { concat } from "./proto.js";

const PREFACE = new TextEncoder().encode("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
const FRAME = { DATA: 0, HEADERS: 1, SETTINGS: 4, PING: 6, GOAWAY: 7, WINDOW_UPDATE: 8 };
const FLAG = { END_STREAM: 1, END_HEADERS: 4, ACK: 1 };

function frame(type, flags, streamId, payload = new Uint8Array()) {
  const out = new Uint8Array(9 + payload.length);
  out[0] = (payload.length >> 16) & 255;
  out[1] = (payload.length >> 8) & 255;
  out[2] = payload.length & 255;
  out[3] = type;
  out[4] = flags;
  out[5] = (streamId >> 24) & 127;
  out[6] = (streamId >> 16) & 255;
  out[7] = (streamId >> 8) & 255;
  out[8] = streamId & 255;
  out.set(payload, 9);
  return out;
}

function grpcFrame(message) {
  const out = new Uint8Array(5 + message.length);
  out[0] = 0; // uncompressed
  out[1] = (message.length >> 24) & 255;
  out[2] = (message.length >> 16) & 255;
  out[3] = (message.length >> 8) & 255;
  out[4] = message.length & 255;
  out.set(message, 5);
  return out;
}

function parseGrpcFrames(bytes) {
  const messages = [];
  let offset = 0;
  while (offset + 5 <= bytes.length) {
    const compressed = bytes[offset];
    const length =
      bytes[offset + 1] * 2 ** 24 +
      bytes[offset + 2] * 2 ** 16 +
      bytes[offset + 3] * 2 ** 8 +
      bytes[offset + 4];
    if (compressed) throw new Error("compressed gRPC response not supported");
    if (offset + 5 + length > bytes.length) break;
    messages.push(bytes.slice(offset + 5, offset + 5 + length));
    offset += 5 + length;
  }
  return messages;
}

export class GrpcError extends Error {
  constructor(status, message) {
    super(message || `gRPC status ${status}`);
    this.status = Number(status);
  }
}

// connectFn(address) must return { readable, writable, close? }.
// In Workers that is cloudflare:sockets connect(). Tests inject a
// Node net socket adapted to web streams.
export async function unaryGrpc({ connectFn, host, port, path, request, timeoutMs = 15000 }) {
  const socket = connectFn({ hostname: host, port });
  const writer = socket.writable.getWriter();
  const reader = socket.readable.getReader();
  const decoder = new HPACK();
  const encoder = new HPACK();

  const headers = encoder.encode([
    [":method", "POST"],
    [":scheme", "http"],
    [":path", path],
    [":authority", `${host}:${port}`],
    ["content-type", "application/grpc"],
    ["te", "trailers"],
    ["user-agent", "hyperpass-cloudflare/0.1"],
  ]);

  let buffer = new Uint8Array();
  let data = new Uint8Array();
  let trailers = {};
  let responseHeaders = {};
  let ended = false;

  const timer = setTimeout(() => {
    try { socket.close?.(); } catch {}
  }, timeoutMs);

  try {
    await writer.write(concat(
      PREFACE,
      frame(FRAME.SETTINGS, 0, 0),
      frame(FRAME.HEADERS, FLAG.END_HEADERS, 1, headers),
      frame(FRAME.DATA, FLAG.END_STREAM, 1, grpcFrame(request)),
    ));

    while (!ended) {
      const { value, done } = await reader.read();
      if (done) break;
      if (!value?.length) continue;
      buffer = concat(buffer, value);

      while (buffer.length >= 9) {
        const length = buffer[0] * 2 ** 16 + buffer[1] * 2 ** 8 + buffer[2];
        if (buffer.length < 9 + length) break;
        const type = buffer[3];
        const flags = buffer[4];
        const streamId =
          ((buffer[5] & 127) << 24) | (buffer[6] << 16) | (buffer[7] << 8) | buffer[8];
        const payload = buffer.slice(9, 9 + length);
        buffer = buffer.slice(9 + length);

        if (type === FRAME.SETTINGS && !(flags & FLAG.ACK)) {
          await writer.write(frame(FRAME.SETTINGS, FLAG.ACK, 0));
        } else if (type === FRAME.PING && !(flags & FLAG.ACK)) {
          await writer.write(frame(FRAME.PING, FLAG.ACK, 0, payload));
        } else if (type === FRAME.DATA && streamId === 1) {
          data = concat(data, payload);
          if (flags & FLAG.END_STREAM) ended = true;
        } else if (type === FRAME.HEADERS && streamId === 1) {
          const decoded = Object.fromEntries(decoder.decode(Buffer.from(payload)));
          if (decoded["grpc-status"] !== undefined) trailers = decoded;
          else responseHeaders = decoded;
          if (flags & FLAG.END_STREAM) ended = true;
        } else if (type === FRAME.GOAWAY) {
          ended = true;
        }
      }
    }
  } finally {
    clearTimeout(timer);
    try { writer.releaseLock(); } catch {}
    try { reader.releaseLock(); } catch {}
    try { socket.close?.(); } catch {}
  }

  const status = trailers["grpc-status"] ?? responseHeaders["grpc-status"];
  if (status !== undefined && Number(status) !== 0) {
    let message = trailers["grpc-message"] || responseHeaders["grpc-message"] || "";
    try { message = decodeURIComponent(message); } catch {}
    throw new GrpcError(status, message);
  }
  const messages = parseGrpcFrames(data);
  if (!messages.length) {
    throw new Error("empty gRPC response (connection closed or timed out)");
  }
  return messages[0];
}
