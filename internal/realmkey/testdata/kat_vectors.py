# Independent known-answer generator for internal/realmkey (11 §4, §5.2,
# §8.1, §11.1). Written from the plan text, not from the Go code, using only
# the Python standard library: HKDF per RFC 5869, the DHKEM(X25519)
# DeriveKeyPair of RFC 9180 §7.1.3 and X25519 per RFC 7748. Run it with
# "python -I kat_vectors.py"; kat_test.go, delivery_test.go and token_test.go
# pin the values it prints.
import base64
import hashlib
import hmac
import json
import struct


def hkdf(ikm, salt, info, length=32):
    if salt is None:
        salt = b"\x00" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, counter = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        out += block
        counter += 1
    return out[:length]


def enc(field):
    return struct.pack(">H", len(field)) + field


def frame(label, *fields):
    return label.encode() + b"\x00" + b"".join(enc(f) for f in fields)


def derive(secret, label, *fields):
    return hkdf(secret, b"xtier/v3", frame(label, *fields))


def b32lower(raw):
    return base64.b32encode(raw).decode().rstrip("=").lower()


def realm_id(raw):
    return "realm-" + b32lower(raw)


def be64(n):
    return struct.pack(">Q", n)


def uuid_v8(c):
    raw = bytearray(c[:16])
    raw[6] = (raw[6] & 0x0F) | 0x80
    raw[8] = (raw[8] & 0x3F) | 0x80
    h = raw.hex()
    return f"{h[0:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def password(c):
    return base64.urlsafe_b64encode(c).decode().rstrip("=")


# --- X25519 (RFC 7748) ---
P = 2**255 - 19
A24 = 121665


def x25519(k, u):
    k = bytearray(k)
    k[0] &= 248
    k[31] &= 127
    k[31] |= 64
    k = int.from_bytes(k, "little")
    u = int.from_bytes(u, "little") & ((1 << 255) - 1)
    x1, x2, z2, x3, z3, swap = u, 1, 0, u, 1, 0
    for t in reversed(range(255)):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        a, b = (x2 + z2) % P, (x2 - z2) % P
        aa, bb = a * a % P, b * b % P
        e = (aa - bb) % P
        c, d = (x3 + z3) % P, (x3 - z3) % P
        da, cb = d * a % P, c * b % P
        x3 = (da + cb) ** 2 % P
        z3 = x1 * (da - cb) ** 2 % P
        x2 = aa * bb % P
        z2 = e * (aa + A24 * e) % P
    if swap:
        x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, P - 2, P) % P).to_bytes(32, "little")


def dhkem_x25519_derive_public(ikm):
    suite = b"KEM" + struct.pack(">H", 0x0020)
    prk = hmac.new(b"", b"HPKE-v1" + suite + b"dkp_prk" + ikm, hashlib.sha256).digest()
    info = struct.pack(">H", 32) + b"HPKE-v1" + suite + b"sk"
    sk = hmac.new(prk, info + b"\x01", hashlib.sha256).digest()
    return x25519(sk, (9).to_bytes(32, "little"))


# --- fixed inputs ---
K = bytes(range(32))
R_RAW = bytes(range(0x10, 0x20))
E = 7
KZ = bytes(range(0x40, 0x60))
Z_RAW = bytes(range(0x20, 0x30))
EZ = 3
T = "xtier-v2-ed25519-" + b32lower(hashlib.sha256(b"target node").digest())
I = "node-in"
SEED = b"\x41" * 32

out = {}
R = realm_id(R_RAW)
Z = realm_id(Z_RAW)
out["realm_id"] = R
out["grantee_id"] = Z
out["target"] = T
root = derive(K, "xtier/v3/realm-root", R_RAW, be64(E))
out["root"] = root.hex()
fp = derive(root, "xtier/v3/key-fingerprint")[:10]
out["fingerprint"] = fp.hex()
out["fingerprint_text"] = b32lower(fp)
dk = derive(root, "xtier/v3/directory-key")
out["directory_key"] = dk.hex()
out["directory_mac"] = hmac.new(dk, b"canonical record", hashlib.sha256).hexdigest()
for p in ["vless", "vmess", "trojan", "hysteria2"]:
    c = derive(root, "xtier/v3/cred/realm", T.encode(), I.encode(), p.encode())
    out["cred_realm_" + p] = c.hex()
    out["account_realm_" + p] = uuid_v8(c) if p in ("vless", "vmess") else password(c)
g = derive(root, "xtier/v3/forward-grant", Z_RAW, be64(EZ))
out["grant"] = g.hex()
for p in ["vless", "trojan"]:
    c = derive(g, "xtier/v3/cred/grant", T.encode(), I.encode(), p.encode())
    out["cred_grant_" + p] = c.hex()
    out["account_grant_" + p] = uuid_v8(c) if p == "vless" else password(c)
root_z = derive(KZ, "xtier/v3/realm-root", Z_RAW, be64(EZ))
out["root_grantee"] = root_z.hex()
out["grant_wrap"] = derive(root_z, "xtier/v3/grant-wrap", R_RAW, be64(E)).hex()
out["grant_wrap_aad"] = (enc(R_RAW) + enc(be64(E)) + enc(Z_RAW) + enc(be64(EZ))).hex()
ikm = hkdf(SEED, None, b"xtier/v2/identity-kem/x25519")
out["recipient_ikm"] = ikm.hex()
out["recipient_public"] = dhkem_x25519_derive_public(ikm).hex()

digest = bytes(range(0x80, 0xA0))
out["delivery_info"] = frame("xtier/v3/realm-key-delivery", R_RAW, be64(E + 1), T.encode(), digest).hex()

# --- join token (11 §11.1): canonical JSON, keys sorted, no whitespace ---
payload = {
    "epoch": E,
    "key": password(K),
    "realm_id": R,
    "realm_name": "Home lab",
    "seeds": [
        {
            "inbound": {
                "inbound_id": I,
                "locators": ["203.0.113.7:443", "[2001:db8::7]:443"],
                "protocol": "vless",
                "reality": {
                    "public_key": password(bytes(range(0x60, 0x80))),
                    "server_name": "www.example.com",
                    "short_id": "0123abcd",
                },
            },
            "node_id": T,
        },
        {
            "inbound": {
                "inbound_id": "tls-in",
                "locators": ["node-b.example.net:8443"],
                "protocol": "trojan",
                "tls_cert_sha256": hashlib.sha256(b"certificate").hexdigest(),
            },
            "node_id": "xtier-v2-ed25519-" + b32lower(hashlib.sha256(b"second node").digest()),
        },
    ],
    "v": 1,
}
body = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
check = hashlib.sha256(b"xtier/v3/join-token-check\x00" + body).digest()[:8]
out["token_payload"] = body.decode()
out["token_text"] = "XTJ1-" + base64.b32encode(body + check).decode().rstrip("=")

print(json.dumps(out, indent=1))
