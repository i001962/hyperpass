#!/usr/bin/env python3
"""Hypersnap Auth relay (phase 2 prototype).

Serves the static card + signer popup, stores encrypted bundles
(ciphertext only), and forwards browser-signed Hypersnap messages to
a node's gRPC SubmitMessage. Trusted for liveness, not authenticity:
every message is signed in the browser, custody/signer keys never
reach this process.

Local:  pip install grpcio protobuf
        python3 relay.py            # http://localhost:8765
Env:    HS_GRPC=grpc.castrater.xyz:3383  PORT=8765
"""
import hashlib, json, os, re, sys, threading, urllib.request
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "proto_gen"))
import grpc
import message_pb2 as mp
import request_response_pb2 as rr
import rpc_pb2_grpc as rpc_grpc

GRPC = os.environ.get("HS_GRPC", "grpc.castrater.xyz:3383")
PORT = int(os.environ.get("PORT", "8765"))
BUNDLES = os.environ.get("BUNDLES_PATH", os.path.join(HERE, "bundles.json"))
lock = threading.Lock()
PAIRS = {}  # id -> {exp, requested, sealed}
stub = rpc_grpc.HubServiceStub(grpc.insecure_channel(GRPC))

def load_json(path):
    try:
        with open(path) as f: return json.load(f)
    except Exception:
        return {}

def load_bundles():
    try:
        with open(BUNDLES) as f: return json.load(f)
    except Exception:
        return {}


# --- Ed25519 verify (pure python, RFC 8032) for stateless X-link proofs ---
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)
def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = x * _I % _Q
    if x % 2 != 0:
        x = _Q - x
    return x
_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_B = (_xrecover(_BY), _BY)
def _edwards(P, Qp):
    x1, y1 = P; x2, y2 = Qp
    t = _D * x1 * x2 * y1 * y2 % _Q
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _Q - 2, _Q) % _Q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _Q - 2, _Q) % _Q)
def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Qp = _scalarmult(P, e // 2)
    Qp = _edwards(Qp, Qp)
    if e & 1:
        Qp = _edwards(Qp, P)
    return Qp
def _decode_point(b):
    y = int.from_bytes(b, "little") & ((1 << 255) - 1)
    sign = b[31] >> 7
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return (x, y)
def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        R = _decode_point(sig[:32]); A = _decode_point(pub)
        S = int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little")
        return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))
    except Exception:
        return False

class Handler(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.send_header("Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline' blob:; "
            "worker-src blob:; style-src 'self' 'unsafe-inline'; "
            "img-src 'self' data: https:; connect-src 'self' https: http://127.0.0.1:* http://localhost:*; frame-ancestors https: http:; "
            "base-uri 'none'; form-action 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        # Static files (hyperpass.js, auth.html) must revalidate every
        # load. Without this, browsers heuristic-cache the SDK from
        # Last-Modified and keep running the old version after a deploy.
        # API responses already send no-store in send_json.
        if not urlparse(self.path).path.startswith("/api/"):
            self.send_header("Cache-Control", "no-cache")
        super().end_headers()

    def __init__(self, *a, **kw):
        super().__init__(*a, directory=HERE, **kw)

    def log_message(self, fmt, *args):
        print(fmt % args, flush=True)

    def send_json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        self.end_headers()

    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        try:
            if u.path == "/api/registration-info":
                i = stub.GetNativeRegistrationInfo(rr.GetInfoRequest(), timeout=15)
                return self.send_json(200, {
                    "active": i.active, "nextBlock": i.next_block,
                    "anchorBlockHeight": i.anchor_block_height,
                    "anchorBlockHash": i.anchor_block_hash.hex(),
                    "minDifficultyBits": i.min_difficulty_bits,
                    "anchorWindow": i.anchor_window})
            if u.path == "/api/native-account":
                custody = bytes.fromhex(q["custody"][0].replace("0x", ""))
                try:
                    rec = stub.GetNativeAccount(
                        rr.NativeAccountRequest(fid=0, custody_address=custody), timeout=15)
                    return self.send_json(200, {"fid": str(rec.fid)})
                except grpc.RpcError as e:
                    if e.code() == grpc.StatusCode.NOT_FOUND:
                        return self.send_json(404, {"error": "no native account"})
                    raise
            if u.path == "/api/signers":
                fid = int(q["fid"][0])
                r = stub.GetSignersByFid(rr.SignersByFidRequest(fid=fid), timeout=15)
                return self.send_json(200, {"signers": [
                    {"key": s.key.hex(), "scopes": list(s.scopes),
                     "expiresAt": s.expires_at} for s in r.signers]})
            if u.path.startswith("/api/pair/"):
                pid = u.path[len("/api/pair/"):]
                import time as _t
                with lock:
                    pair = PAIRS.get(pid)
                    if not pair or pair["exp"] < _t.time():
                        PAIRS.pop(pid, None)
                        return self.send_json(404, {"error": "pairing expired"})
                    if pair.get("sealed"):
                        sealed = pair["sealed"]; PAIRS.pop(pid, None)
                        return self.send_json(200, {"sealed": sealed, "pub": pair.get("sealPub")})
                    return self.send_json(200, {"requested": bool(pair.get("requested")), "pub": pair.get("pub"), "desktopPub": pair.get("desktopPub")})
            if u.path.startswith("/api/directory/"):
                did = u.path[len("/api/directory/"):]
                with lock: bundles = load_bundles()
                rec = bundles.get("directory:" + did)
                if rec: return self.send_json(200, rec)
                return self.send_json(404, {"error": "no directory"})
            if u.path.startswith("/api/bundle/"):
                cid = u.path[len("/api/bundle/"):]
                with lock: bundles = load_bundles()
                if cid in bundles: return self.send_json(200, bundles[cid])
                return self.send_json(404, {"error": "no bundle"})
        except Exception as e:
            return self.send_json(502, {"error": str(e)})
        return super().do_GET()

    def do_PUT(self):
        u = urlparse(self.path)
        if u.path.startswith("/api/directory/"):
            did = u.path[len("/api/directory/"):]
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 262144))
            try:
                req = json.loads(body)
                signed = {"version": req["version"], "sealed": req["sealed"],
                          "writePub": req["writePub"]}
                digest = hashlib.sha256(json.dumps(
                    signed, separators=(",", ":")).encode()).hexdigest()
                statement = ("hyperpass-directory-v1 id=" + did +
                    " version=" + str(req["version"]) +
                    " sha256=" + digest).encode()
                assert ed25519_verify(bytes.fromhex(req["writePub"]),
                                      statement, bytes.fromhex(req["sig"]))
            except Exception:
                return self.send_json(403, {"error": "directory write not authorized"})
            with lock:
                bundles = load_bundles()
                old = bundles.get("directory:" + did)
                if old and old.get("writePub") != signed["writePub"]:
                    return self.send_json(403, {"error": "directory write not authorized"})
                if old and int(signed["version"]) <= int(old["version"]):
                    return self.send_json(409, {"error": "stale directory version"})
                bundles["directory:" + did] = signed
                tmp = BUNDLES + ".tmp"
                with open(tmp, "w") as f: json.dump(bundles, f)
                os.replace(tmp, BUNDLES)
            return self.send_json(200, {"stored": signed["version"]})
        if u.path.startswith("/api/bundle/"):
            cid = u.path[len("/api/bundle/"):]
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 262144))
            try:
                req = json.loads(body)
                rec_json = req["recJson"]; sig = bytes.fromhex(req["sig"])
                rec = json.loads(rec_json)
                assert rec["credentialId"] == cid
                assert rec.get("prfSealed") or rec.get("recoverySealed")
                digest = hashlib.sha256(rec_json.encode()).hexdigest()
                statement = ("hyperpass-bundle-v1 cid=" + cid +
                             " sha256=" + digest).encode()
                ok = ed25519_verify(bytes.fromhex(rec["signerPub"]), statement, sig)
                if not ok and rec.get("fid"):
                    signers = stub.GetSignersByFid(
                        rr.SignersByFidRequest(fid=int(rec["fid"])), timeout=15).signers
                    broad = {1,2,3,4,5,6,11,12}
                    ok = any(broad.issubset(set(s.scopes)) and
                             ed25519_verify(s.key, statement, sig) for s in signers)
                assert ok
            except Exception:
                return self.send_json(403, {"error": "bundle write not authorized"})
            with lock:
                bundles = load_bundles()
                old = bundles.get(cid)
                if old:
                    if old.get("signerPub") != rec.get("signerPub"):
                        return self.send_json(403, {"error": "signer mismatch"})
                    if int(rec.get("updatedAt", 0)) < int(old.get("updatedAt", 0)):
                        return self.send_json(409, {"error": "stale bundle version"})
                bundles[cid] = rec
                tmp = BUNDLES + ".tmp"
                with open(tmp, "w") as f: json.dump(bundles, f)
                os.replace(tmp, BUNDLES)
            return self.send_json(200, {"stored": cid})
        return self.send_json(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        if u.path in ("/api/pair-request", "/api/pair-seal"):
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 262144))
            try:
                req = json.loads(body); pid = str(req["id"])[:128]
            except Exception:
                return self.send_json(400, {"error": "bad request"})
            import time as _t
            with lock:
                pair = PAIRS.setdefault(pid, {"exp": _t.time() + 300})
                pair["exp"] = _t.time() + 300
                if u.path == "/api/pair-request":
                    if req.get("role") == "desktop":
                        pair["desktopPub"] = req.get("pub")
                    else:
                        pair["requested"] = True
                        pair["pub"] = req.get("pub")
                else:
                    pair["sealed"] = req.get("sealed")
                    pair["sealPub"] = req.get("pub")
            return self.send_json(200, {"ok": True})
        if u.path == "/api/x-verify":
            # Stateless: the X post is the proof. It carries an Ed25519
            # signature, by one of the FID's registered signers, over
            # "hypersnap-x-link-v1 fid=<fid> handle=<handle-lowercase>".
            # Nothing is stored here; anyone can re-verify from the post
            # URL plus the signer keys on Hypersnap.
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 262144))
            try:
                req = json.loads(body)
                fid = int(req["fid"]); url = str(req["url"])
            except Exception:
                return self.send_json(400, {"error": "bad request"})
            if not re.match(r"https://(x|twitter)\.com/[A-Za-z0-9_]+/status/\d+", url):
                return self.send_json(400, {"error": "paste the post URL, like https://x.com/you/status/123"})
            try:
                oembed = "https://publish.twitter.com/oembed?url=" + urllib.request.quote(url, safe="")
                with urllib.request.urlopen(oembed, timeout=15) as r:
                    post = json.loads(r.read())
            except Exception as e:
                return self.send_json(502, {"error": f"could not read that post: {e}"})
            handle = post.get("author_url", "").rstrip("/").split("/")[-1]
            m = re.search(r"\b([0-9a-fA-F]{128})\b", post.get("html", ""))
            if not handle or not m:
                return self.send_json(400, {"error": "no proof signature found in that post"})
            sig = bytes.fromhex(m.group(1))
            statement = f"hypersnap-x-link-v1 fid={fid} handle={handle.lower()}".encode()
            try:
                r = stub.GetSignersByFid(rr.SignersByFidRequest(fid=fid), timeout=15)
            except Exception as e:
                return self.send_json(502, {"error": f"could not read signers: {e}"})
            if not any(ed25519_verify(s.key, statement, sig) for s in r.signers):
                return self.send_json(400, {"error":
                    f"signature in that post does not match FID {fid} and @{handle}"})
            return self.send_json(200, {"verified": True, "fid": str(fid),
                                        "handle": handle, "postUrl": url})
        if u.path == "/api/submit":
            body = self.rfile.read(min(int(self.headers.get("Content-Length", 0)), 262144))
            try:
                raw = bytes.fromhex(json.loads(body)["message"])
                msg = mp.Message(); msg.ParseFromString(raw)
                assert msg.data_bytes and msg.hash
            except Exception as e:
                return self.send_json(400, {"error": f"bad message: {e}"})
            try:
                stub.SubmitMessage(msg, timeout=30)
            except grpc.RpcError as e:
                return self.send_json(502, {"error": f"submit rejected: {e.details()}"})
            return self.send_json(200, {"submitted": True, "hash": msg.hash.hex(),
                                        "type": msg.data.type})
        return self.send_json(404, {"error": "not found"})

if __name__ == "__main__":
    print(f"relay on http://localhost:{PORT}  grpc={GRPC}", flush=True)
    ThreadingHTTPServer((os.environ.get("HOST", "127.0.0.1"), PORT), Handler).serve_forever()
