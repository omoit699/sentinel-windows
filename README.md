# LE9 Sentinel Security — Native Windows Defense Agent & Installer

**Publisher:** Ebakasi Industrial Uganda / BIASHIKA ecosystem
**Artifact:** `SentinelSecuritySetup.exe` — single-file WinForms installer + background daemon generator
**Latest release:** [v0.1.2](https://github.com/omoit699/sentinel-windows/releases/tag/v0.1.2) (unsigned — SmartScreen expected)

---

## 1. Overview & Mission

`sentinel-windows` is the native Windows endpoint of **LE9 Sentinel Security**, the endpoint-defense division of the BIASHIKA Business OS. It delivers a zero-dependency Windows installer that:

- Elevates via a real UAC prompt (`requireAdministrator` manifest).
- Acquires device credentials through a PE-footer prefill requiring explicit local confirmation, or an interactive 6-digit pairing dialog. The embedded HMAC key is not a trust anchor; unattended footer provisioning is not supported.
- Stores credentials under **DPAPI** protection — no plaintext secrets on disk.
- Registers a **Scheduled Task** that runs a 60-second heartbeat daemon.
- Enforces **AdShield DNS-level blocking** system-wide via the Windows `hosts` file.
- Verifies signed threat-intelligence bundles (`canonSig`) before applying them.
- Exposes a hardened **localhost bridge** (`127.0.0.1:48910`) for local status/commands.
- Supports clean **uninstall** via `--uninstall` or Add/Remove Programs.

Companion repos: `omoit699/mult` + `omoit699/esaete` (backend, byte-identical mirrors), `omoit699/stdio-front` (install UI), `omoit699/sentinel-android`, `omoit699/sentinel-ios`.

---

## 2. System Architecture

```mermaid
graph TD
    U["User / MDM"] -->|"download"| BE["Backend /agents/installer?os=windows"]
    BE -->|"PE + SNTLCFG1 footer"| EXE["SentinelSecuritySetup.exe"]
    EXE -->|"UAC requireAdministrator"| ELEV["Elevated Process"]
    ELEV -->|"footer prefill + mandatory user confirmation OR pairing dialog"| CREDS["Device Credentials"]
    CREDS -->|"DPAPI CurrentUser"| VAULT["config.dat (protected)"]
    ELEV -->|"schtasks ONLOGON /RL HIGHEST"| TASK["LE9SentinelDaemon Task"]
    TASK --> DAEMON["daemon.ps1 heartbeat loop"]
    DAEMON -->|"POST /devices/heartbeat"| CLOUD["Cloud SOC /api/v1/sentinel/*"]
    DAEMON -->|"GET /adshield/intel"| INTEL["Signed Intel Bundle"]
    INTEL -->|"canonSig HMAC verify"| CACHE["intel.json last-good"]
    CACHE --> HOSTS["hosts marked block"]
    HOSTS --> FLUSH["ipconfig /flushdns"]
    DAEMON --> BRIDGE["127.0.0.1:48910 localhost bridge"]
```

```mermaid
sequenceDiagram
    participant U as User
    participant EXE as SentinelSecuritySetup.exe
    participant DP as DPAPI Vault
    participant T as Scheduled Task
    participant D as daemon.ps1
    participant API as Sentinel Backend
    U->>EXE: run (double-click / MDM)
    EXE->>EXE: UAC elevation
    EXE->>EXE: validate footer prefill and require local confirmation, or show pairing dialog
    EXE->>DP: ProtectedData.Protect(config) → config.dat
    EXE->>T: register LE9SentinelDaemon (ONLOGON, HIGHEST)
    T->>D: start daemon.ps1
    loop every 60s
        D->>DP: Unprotect config.dat
        D->>API: POST /devices/heartbeat
        API-->>D: intelVersion, nextLocalBridgeToken
        D->>API: GET /adshield/intel (when version changes)
        API-->>D: entries + canon + canonSig
        D->>D: verify canonSig → update intel.json + hosts block
    end
```

---

## 3. Dual Enrollment & Zero-Secret Security Model

### Path A — Web Download (footer prefill; user confirmation required)

The backend appends a credential trailer to the unsigned PE:

```
[credential JSON UTF-8][32B HMAC-SHA256][uint32-LE jsonLen][8B "SNTLCFG1"]
```

- JSON fields: `deviceId`, `token` (`agt_…`), `localToken`, `apiBase`, `intelKey`.
- HMAC key: `SENTINEL_SETUP_HMAC_KEY` env on the backend; embedded constant `le9-setup-footer-hmac-v1` in the exe — **integrity-grade obfuscation, not secrecy**.
- The HMAC key is embedded in the installer and therefore **cannot authenticate the publisher or protect against a determined attacker**. The footer is treated only as a convenience prefill. A local user confirmation is mandatory for every install; `--quiet` and `autoProvision:true` cannot bypass it. Do not use this path for unattended MDM provisioning.
- See [`docs/FOOTER_FORMAT.md`](docs/FOOTER_FORMAT.md).

### Path B — Interactive Standalone (zero-secret)

6-digit pairing dialog → `POST /api/v1/sentinel/auth/session` with `{email, pairingCode}` (3 attempts). The API URL is restricted to the official HTTPS Sentinel hosts to prevent credential submission to an arbitrary endpoint. Codes are minted user-scoped via `POST /devices/pair` (5/hour rate limit). No secrets ever travel inside the exe.

---

## 4. DPAPI Credential Storage & Tamper Resistance

- `config.dat` = `ProtectedData.Protect(json, null, DataProtectionScope.CurrentUser)` → base64.
- The daemon `.ps1` calls `ProtectedData.Unprotect(..., 'CurrentUser')` at startup.
- **Threat model** (documented, not overstated): CurrentUser DPAPI protects against *other users* and *offline disk reads* — it does **not** protect against code running as the same user or an administrator. `LocalMachine` scope was deliberately not used: it would let any process on the box decrypt.
- No plaintext `agt_` token, `localToken`, or `intelKey` exists on disk.

---

## 5. AdShield System-Wide DNS Enforcement

Each verified intel sync:

1. `GET /api/v1/sentinel/adshield/intel?deviceId=…&agentToken=…`
2. Rebuild canonical `domain|category` lines (sorted, LF-joined), `HMACSHA256` with embedded `intelKey`, compare to `canonSig`.
3. On match: atomic `intel.json.tmp → intel.json`, extract domains, rewrite `hosts` **only inside** `# BEGIN LE9 SENTINEL ADSHIELD` … `# END LE9 SENTINEL ADSHIELD` markers (`0.0.0.0 <domain>`), preserving all user entries outside.
4. `ipconfig /flushdns`.
5. On mismatch/offline: keep last-good `intel.json`, log `intel-verify-fail` / `hosts-write-fail` to `spool.jsonl` — never wipe working state.

Honest limits: DNS-layer blocking only — does not stop DoH bypass, direct-IP, or in-content ads; requires admin (task runs `/RL HIGHEST`).

---

## 6. Localhost Bridge (`127.0.0.1:48910`)

- Loopback-only bind; `Host`/`Origin` header checks reject DNS-rebinding; `X-Sentinel-Local-Token` bearer auth; typed command allowlist (status/lock/pause — no arbitrary exec). Token rotates via `nextLocalBridgeToken` in each heartbeat response.

---

## 7. Build, Install, Uninstall

### Compile from source

```bat
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe ^
  -target:winexe -win32manifest:app.manifest ^
  -r:System.Security.dll -out:SentinelSecuritySetup.exe SentinelSetup.cs
```

### Install

- Interactive: run exe → UAC **Yes** → mandatory footer confirmation or pairing dialog. Installation is reported successful only if Task Scheduler confirms task creation.
- Unattended MDM provisioning is disabled until a publisher-verifiable asymmetric signing design is implemented.
- Registers `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LE9SentinelSecurity` (Add/Remove Programs, Publisher "Ebakasi Industrial Uganda").

### Logs & troubleshooting

- `%ProgramData%\LE9 Sentinel\install.log`, `uninstall.log`, `spool.jsonl`, `intel.json`, `status.json`.
- Task: `schtasks /Query /TN LE9SentinelDaemon /V`.

### Uninstall

```bat
"C:\Program Files\LE9 Sentinel Security\SentinelSecuritySetup.exe" --uninstall
```

(or `/uninstall`, or Add/Remove Programs). Removes the scheduled task, both install + ProgramData dirs, Sentinel `hosts` markers only, shortcuts, and the ARP key — never touches user entries.

---

## 8. Documents

- [`docs/FOOTER_FORMAT.md`](docs/FOOTER_FORMAT.md) — `SNTLCFG1` trailer spec + trust model.
- [`docs/WINDOWS_ARCHITECTURE.md`](docs/WINDOWS_ARCHITECTURE.md) — lifecycle decisions, DPAPI scope rationale, uninstall coverage.

## 9. Honest Status

- ✅ Compiles clean (csc.exe, .NET 4.x, zero deps).
- ✅ Legacy footer parsing/PE-preservation round-trip has backend Jest coverage; embedded HMAC is only corruption detection, not publisher authentication.
- ⚠️ **Unsigned** — SmartScreen warning; Authenticode cert procurement is the documented blocker. Do not claim publisher verification.
- ⚠️ Interactive install/UAC/service lifecycle verified by code review + compile only — physical acceptance pending.
