# SentinelSecuritySetup.exe credential footer (legacy compatibility format)

Layout appended after the PE image:

\`\`\`
[credential JSON UTF-8][32B HMAC-SHA256][uint32-LE jsonLen][8B "SNTLCFG1"]
\`\`\`

- JSON: \`{deviceId, token, localToken, apiBase, intelKey}\`
- HMAC: HMAC-SHA256 over JSON bytes. The verification key is embedded in the
  installer, so it is extractable and **must not be treated as a publisher
  signature, secret, or authenticity boundary**.
- The reader validates the trailer for corruption and pre-fills enrollment
  data, but the installer now always requires an explicit local confirmation.
  Neither \`--quiet\` nor \`autoProvision:true\` can bypass that confirmation.
- Do not use this footer for unattended MDM deployment. That requires a
  separately designed asymmetric signature whose private key is held only by
  the release service and whose public key is pinned in the installer.
- Missing, invalid or tampered footer falls back to the interactive pairing
  flow.
- The API base entered in the pairing dialog is restricted to the official
  HTTPS Sentinel hosts.

The footer format is retained for backward compatibility only. Credentials
stored on disk use DPAPI \`CurrentUser\` protection. This protects against
other local users and offline disk reads, not malware executing as the same
user or an administrator.
