# LE9 Sentinel Security — Windows architecture

- **Installer**: `SentinelSecuritySetup.exe` (single-file WinForms, csc.exe,
  `requireAdministrator` manifest → real UAC prompt).
- **Credential paths**: (a) HMAC-signed `SNTLCFG1` footer appended by the
  backend per-download; (b) interactive 6-digit pairing dialog →
  `POST /api/v1/sentinel/auth/session`. Footer failure → pairing fallback.
- **Storage**: credentials DPAPI-encrypted (`ProtectedData`, LocalMachine
  scope) in `config.dat` under `C:\Program Files\LE9 Sentinel Security\`;
  daemon decrypts at startup. No plaintext `agt_`/`localToken` on disk.
- **Lifecycle**: Scheduled Task `LE9SentinelDaemon` at logon, highest
  privileges, hidden PowerShell running `daemon.ps1` (60s heartbeat loop,
  `/adshield/intel` canonSig verify, last-good `intel.json`, spool).
- **Uninstall**: `SentinelSecuritySetup.exe --uninstall` or Add/Remove
  Programs (`HKLM\...\Uninstall\LE9SentinelSecurity`, Publisher "Ebakasi
  Industrial Uganda") — ends/deletes task, strips `# BEGIN/END LE9 SENTINEL
  ADSHIELD` hosts markers only, removes shortcuts + install dir, writes
  `%ProgramData%\LE9 Sentinel\uninstall.log`.
- **Signing**: UNSIGNED — SmartScreen warning expected. Authenticode cert
  procurement is the documented blocker; footer scheme is unsigned-exe-only.

## Wave-124b trust model

- **Pairing-primary**: even with a valid footer, the installer shows a
  user-visible "device ready — confirm" dialog; footer only pre-fills.
  `--quiet` arg or footer `"autoProvision":true` bypasses for MDM/trusted
  channels only.
- **DPAPI CurrentUser scope**: `config.dat` is `ProtectedData` CurrentUser —
  protects against other users and offline disk reads, NOT against code
  running as the same user or an admin. Documented limitation.
- **Uninstall**: `--uninstall`/`/uninstall` or Add/Remove Programs entry —
  deletes task, both install + ProgramData dirs, hosts markers, shortcuts,
  ARP key; logs to install.log.
