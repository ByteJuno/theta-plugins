# Official Index Signing Public Keys

This directory holds **public keys only** (`*.pub.der` + optional matching `*.pub.pem`).
**Never commit any private key (`*.priv.pem`) to Git.**

## Format Required by Theta (`MarketIndex.kt`)

- `official-v1.pub.der`: exact **44-byte X.509 SubjectPublicKeyInfo (SPKI) DER** Ed25519 public key.
- `official-v1.pub.pem`: optional human-readable PEM copy (CI verifies byte-for-byte match with `.pub.der`).

## Bootstrap (One-Time Offline Generation by Owner)

```bash
# 1. Generate Ed25519 private key locally (keep offline backup; NEVER commit!)
openssl genpkey -algorithm ED25519 -out official-v1.priv.pem

# 2. Export 44-byte X.509 SPKI DER public key and PEM copy
openssl pkey -in official-v1.priv.pem -pubout -outform DER -out keys/official-v1.pub.der
openssl pkey -in official-v1.priv.pem -pubout -outform PEM -out keys/official-v1.pub.pem

# 3. Verify length is 44 bytes and print Base64 for embedding into Theta host
wc -c keys/official-v1.pub.der
base64 -w0 keys/official-v1.pub.der && echo

# 4. Upload private key to protected GitHub Environment 'index-signing'
gh secret set INDEX_SIGNING_KEY_PEM --repo ByteJuno/theta-plugins --env index-signing < official-v1.priv.pem

# 5. Remove local plaintext private key after encrypted backup, then commit keys/official-v1.pub.*
```

## Key Rotation (Zero Downtime)

Theta's `MarketEngine` accepts up to 16 trusted public keys simultaneously:
1. Add `keys/official-v2.pub.der` and embed `[v1, v2]` in a Theta release.
2. Once users upgrade, replace `INDEX_SIGNING_KEY_PEM` in `index-signing` with `v2`.
3. Remove `v1` in a subsequent Theta release (or immediately in an emergency release if compromised).
