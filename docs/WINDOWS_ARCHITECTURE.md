# LE9 Sentinel Security — Windows architecture

- **Installer**: `SentinelSecuritySetup.exe` (single-file WinForms, .NET
  Framework compiler, `requireAdministrator` manifest → real UAC prompt).
- **Credential paths**: (a) legacy `SNTLCFG1` footer prefill with mandatory
  local confirmation; (b) interactive 6-digit pairing dialog →
  `POST /api/v1/sentinel/auth/session`. Missing/invalid footer falls back to
  pairing. The embedded HMAC key is extractable and is not a publisher trust
  anchor or authenticity guarantee.
- **API destination**: pairing and footer-provided API URLs are restricted to
  the approved HTTPS Sentinel API hosts. Arbitrary hosts, ports, paths,
  credentials, query strings and fragments are rejected before credentials
  are submitted or daemon code is generated.
- **Storage**: credentials DPAPI-encrypted with `DataProtectionScope.CurrentUser`
  in `config.dat` under the install directory; daemon decrypts at startup.
  This protects against other users and offline disk reads, not malware
  executing as the same user or an administrator.
- **Lifecycle**: Scheduled Task `LE9SentinelDaemon` at logon, highest
  privileges, hidden PowerShell running `daemon.ps1` (60s heartbeat loop,
  signed-intel verification, last-good `intel.json`, spool). Installer
  reports success only when Task Scheduler returns exit code 0.
- **Uninstall**: `SentinelSecuritySetup.exe --uninstall` or Add/Remove
  Programs (`HKLM\...\Uninstall\LE9SentinelSecurity`) — ends/deletes task,
  strips `# BEGIN/END LE9 SENTINEL ADSHIELD` hosts markers only, removes
  shortcuts + install dir, writes uninstall log.
- **Signing**: UNSIGNED — SmartScreen warning expected. Authenticode
  certificate and release signing remain blockers; do not claim publisher
  verification.

## Trust model and current restrictions

- **Footer confirmation**: every footer-prefilled install requires an
  explicit local user confirmation. Neither `--quiet` nor
  `autoProvision:true` bypasses it. Unattended MDM provisioning is disabled
  until an asymmetric signature scheme is implemented with a private key
  held only by the release service and a pinned public key in the installer.
- **Footer HMAC**: detects accidental corruption but cannot authenticate the
  publisher because its key is embedded in the executable. The footer is a
  legacy prefill mechanism only.
- **Pairing**: 6-digit code is submitted only to the approved HTTPS API hosts.
  User-supplied API URLs are not trusted.
- **DPAPI CurrentUser scope**: protects against other users and offline disk
  reads, NOT against code running as the same user or an administrator.
- **Task creation**: non-zero Task Scheduler exit code is an installation
  failure; do not treat files written to disk as proof that the daemon was
  successfully registered.

## Wave-125 (v0.1.2) — AdShield hosts enforcement

The embedded `daemon.ps1` performs DNS enforcement after verified intel sync:
it rewrites `%SystemRoot%\System32\drivers\etc\hosts` exclusively inside
`# BEGIN LE9 SENTINEL ADSHIELD` / `# END LE9 SENTINEL ADSHIELD` markers
(`0.0.0.0 <domain>`), preserves user entries outside the markers, removes
the block when the verified domain list is empty, and runs
`ipconfig /flushdns`. `hosts-write-fail` is spooled; last-good
`intel.json` is retained offline.

## Remaining release gates

- Authenticode signing and publisher identity verification.
- Physical Windows tests for UAC, scheduled-task creation/startup, DPAPI
  decryption under the scheduled-task identity, upgrade and uninstall.
- The current daemon still retains a legacy HMAC fallback when Ed25519
  verification is unavailable. Implement and test an Ed25519-only production
  policy, confirm the API reliably provisions the pinned public key, and
  reject HMAC-only or invalid bundles before claiming strong intel authenticity.
