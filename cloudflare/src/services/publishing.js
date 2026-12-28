import { verifyIpnsRecord, pushToRouting, decodeRecordBase64 }
  from "../ipns-record.js";
import { relayIpnsPush, relayIpnsKeys } from "../ipns-host.js";

export const publishing = {
  matches(path, method) {
    return (method === "GET" && (path.startsWith("/api/ipns-record/") ||
      path.startsWith("/api/ipns-host/keys/"))) ||
      (method === "POST" && (path === "/api/ipns-record" || path === "/api/ipns-host/push"));
  },
  async handle({ request, env, url, json, readJson }) {
    if (url.pathname.startsWith("/api/ipns-record/") && request.method === "GET") {
      const name = decodeURIComponent(url.pathname.slice("/api/ipns-record/".length));
      const rec = await env.BUNDLES.getByName("ipns:" + name).ipnsGet();
      // Unknown name is an expected state, not an error.
      return rec
        ? json(200, { name, published: true, value: rec.value, sequence: rec.sequence, validity: rec.validity })
        : json(200, { name, published: false, sequence: 0 });
    }
    if (url.pathname === "/api/ipns-record" && request.method === "POST") {
      const { name, record } = await readJson(request);
      if (typeof name !== "string" || typeof record !== "string" || record.length > 8192)
        return json(400, { error: "name and record required" });
      const decoded = decodeRecordBase64(record);
      if (!decoded)
        return json(400, { error: "record must be base64" });
      const envelope = decoded.bytes;
      const verified = await verifyIpnsRecord(name, envelope);
      if (verified.error) return json(400, { error: verified.error });
      const stored = await env.BUNDLES.getByName("ipns:" + name).ipnsPut({
        value: verified.value, sequence: verified.sequence,
        validity: verified.validity,
        record: decoded.normalized,
      });
      if (stored.status !== 200) return json(stored.status, stored);
      await env.BUNDLES.getByName("ipns:index").ipnsIndexAdd(name);
      const routed = await pushToRouting(name, envelope, env).catch(() => false);
      return json(200, { name, value: verified.value,
        sequence: verified.sequence, routed });
    }
    if (url.pathname === "/api/ipns-host/push" && request.method === "POST") {
      const pushed = await relayIpnsPush(request, env);
      return json(pushed.status, pushed.body);
    }
    if (url.pathname.startsWith("/api/ipns-host/keys/") && request.method === "GET") {
      const name = decodeURIComponent(url.pathname.slice("/api/ipns-host/keys/".length));
      const host = await relayIpnsKeys(name, env);
      return json(host.status, host.body);
    }
  },

  // IPNS records expire out of routing; re-push stored records daily
  // while they are still valid. Only the signed record is held, so
  // this cannot move anyone's pointer, only keep it alive.
  async scheduled(event, env) {
    const names = await env.BUNDLES.getByName("ipns:index").ipnsIndexList();
    for (const name of names) {
      const rec = await env.BUNDLES.getByName("ipns:" + name).ipnsGet();
      if (!rec || Date.parse(rec.validity) < Date.now() + 86400e3) continue;
      const envelope = Uint8Array.from(atob(rec.record), (c) => c.charCodeAt(0));
      await pushToRouting(name, envelope, env).catch(() => false);
    }
  },
};
