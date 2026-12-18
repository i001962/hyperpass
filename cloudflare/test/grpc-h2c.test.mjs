import assert from "node:assert/strict";
import http2 from "node:http2";
import net from "node:net";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { unaryGrpc } from "../src/grpc-h2c.js";
import { decode, first, pVar } from "../src/proto.js";

test("protobuf helpers round-trip field numbers", () => {
  const fields = decode(pVar(1, 4294967451n));
  assert.equal(first(fields, 1), 4294967451n);
});

test("unary h2c gRPC against a local HTTP/2 server", async () => {
  const server = http2.createServer();
  server.on("stream", (stream) => {
    stream.on("data", () => {});
    stream.on("end", () => {
      stream.respond(
        { ":status": 200, "content-type": "application/grpc" },
        { waitForTrailers: true },
      );
      stream.on("wantTrailers", () => stream.sendTrailers({ "grpc-status": "0" }));
      const message = Buffer.from([8, 1]);
      const framed = Buffer.alloc(5 + message.length);
      framed.writeUInt32BE(message.length, 1);
      message.copy(framed, 5);
      stream.end(framed);
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    const connectFn = ({ hostname, port }) => {
      const socket = net.connect(port, hostname);
      return {
        readable: Readable.toWeb(socket),
        writable: Writable.toWeb(socket),
        close: () => socket.destroy(),
      };
    };
    const response = await unaryGrpc({
      connectFn,
      host: "127.0.0.1",
      port: server.address().port,
      path: "/HubService/GetNativeRegistrationInfo",
      request: new Uint8Array(),
    });
    assert.deepEqual([...response], [8, 1]);
  } finally {
    server.close();
  }
});

// Live node check is opt-in: HYPERSNAP_LIVE=1 npm test
test("unary h2c gRPC against a Hypersnap node", { skip: !process.env.HYPERSNAP_LIVE }, async () => {
  const connectFn = ({ hostname, port }) => {
    const socket = net.connect(port, hostname);
    return {
      readable: Readable.toWeb(socket),
      writable: Writable.toWeb(socket),
      close: () => socket.destroy(),
    };
  };
  const response = await unaryGrpc({
    connectFn,
    host: process.env.HYPERSNAP_GRPC_HOST || "grpc.castrater.xyz",
    port: Number(process.env.HYPERSNAP_GRPC_PORT || 3383),
    path: "/HubService/GetNativeRegistrationInfo",
    request: new Uint8Array(),
  });
  const info = decode(response);
  assert.equal(typeof first(info, 1), "bigint");
  assert.ok(first(info, 4)?.length > 0);
});
