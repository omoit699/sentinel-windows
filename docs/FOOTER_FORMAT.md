# SentinelSecuritySetup.exe credential footer

Layout appended AFTER the PE image (exe must stay unsigned):

```
[credential JSON UTF-8][uint32-LE jsonLen][8B magic "SNTLCFG1\0"]
```

- JSON: `{deviceId, token, localToken, apiBase, intelKey}`
- `jsonLen`: little-endian uint32 length of the JSON bytes
- magic: ASCII `SNTLCFG1` + one NUL pad byte (8 bytes total)

Reader walks back 12 bytes: `[4B len][8B magic]`, validates magic, seeks
`-(12+len)`, parses JSON. Signing the exe later invalidates this scheme —
credentials must move to a resource section or post-sign step.
