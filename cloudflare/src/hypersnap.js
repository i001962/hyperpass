import { connect } from "cloudflare:sockets";
import { unaryGrpc, GrpcError } from "./grpc-h2c.js";
import {
  all, asHex, asNumber, asString, concat, decode, first, fromHex,
  packedNumbers, pBool, pBytes, pString, pVar,
} from "./proto.js";

export { GrpcError };

export class Hypersnap {
  constructor(env) {
    this.host = env.HYPERSNAP_GRPC_HOST || "grpc.castrater.xyz";
    this.port = Number(env.HYPERSNAP_GRPC_PORT || 3383);
  }

  call(method, request = new Uint8Array()) {
    return unaryGrpc({
      connectFn: ({ hostname, port }) => connect({ hostname, port }),
      host: this.host,
      port: this.port,
      path: `/HubService/${method}`,
      request,
    });
  }

  async registrationInfo() {
    const r = decode(await this.call("GetNativeRegistrationInfo"));
    return {
      active: Boolean(first(r, 1)),
      nextBlock: asNumber(first(r, 2)),
      anchorBlockHeight: asNumber(first(r, 3)),
      anchorBlockHash: asHex(first(r, 4)),
      minDifficultyBits: asNumber(first(r, 5)),
      anchorWindow: asNumber(first(r, 6)),
    };
  }

  async nativeAccount(custodyHex) {
    const request = concat(pVar(1, 0), pBytes(2, fromHex(custodyHex)));
    const r = decode(await this.call("GetNativeAccount", request));
    return { fid: String(first(r, 1)) };
  }

  async signers(fid) {
    const r = decode(await this.call("GetSignersByFid", pVar(1, BigInt(fid))));
    return all(r, 1).map((raw) => {
      const s = decode(raw);
      const packed = first(s, 9);
      const scopes = packed instanceof Uint8Array
        ? packedNumbers(packed)
        : all(s, 9).map((x) => Number(x));
      return {
        key: asHex(first(s, 2)),
        scopes,
        expiresAt: asNumber(first(s, 8)),
      };
    });
  }

  async submit(rawMessage) {
    const parsed = decode(rawMessage);
    const dataRaw = first(parsed, 1);
    const hash = first(parsed, 2);
    const dataBytes = first(parsed, 7);
    if (!dataRaw || !hash || !dataBytes) throw new Error("bad message");
    const data = decode(dataRaw);
    await this.call("SubmitMessage", rawMessage);
    return { submitted: true, hash: asHex(hash), type: asNumber(first(data, 1)) };
  }
}
