# SentinelSecuritySetup.exe credential footer (v0.1.1+)

Layout appended AFTER the PE image (exe must stay unsigned):

```
[credential JSON UTF-8][32B HMAC-SHA256][uint32-LE jsonLen][8B "SNTLCFG1"]
```

- JSON: `{deviceId, token, localToken, apiBase, intelKey}`
- HMAC: `HMAC-SHA256(key, jsonBytes)` — key = `SENTINEL_SETUP_HMAC_KEY` env
  on the backend, embedded constant `le9-setup-footer-hmac-v1` in the exe.
  Integrity-grade obfuscation ONLY — not secrecy. The pairing-code dialog is
  the authenticated primary path; invalid/missing signature → pairing form.
- `jsonLen`: little-endian uint32 length of the JSON bytes
- magic: ASCII `SNTLCFG1` exactly 8 bytes (no pad)

Reader walks back 12 bytes: `[4B len][8B magic]`, validates magic, reads
32-byte signature, reads `len` JSON bytes, verifies HMAC before parsing.
Credentials on disk are DPAPI `LocalMachine`-protected (`config.dat`),
never plaintext. Signing the exe later invalidates footer trust anyway —
move credentials to a resource section or post-sign step.
