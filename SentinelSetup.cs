// SentinelSecuritySetup.exe — LE9 Sentinel Security native Windows installer.
// Wave-124: HMAC-authenticated SNTLCFG1 footer (pairing dialog is primary
// fallback), DPAPI LocalMachine credential protection, --uninstall cleanup,
// Add/Remove Programs registration. csc.exe + .NET 4.x only.
using System;
using System.Drawing;
using System.IO;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

static class SentinelSetup {
    const string Magic = "SNTLCFG1";
    const string HmacKey = "le9-setup-footer-hmac-v1"; // shared w/ backend; integrity-grade only
    const string InstallDir = @"C:\Program Files\LE9 Sentinel Security";
    const string DataDir = @"C:\ProgramData\LE9 Sentinel";
    const string DaemonPs1 = @"daemon.ps1";
    const string ConfigEnc = @"config.dat";   // DPAPI-protected credentials
    const string TaskName = "LE9SentinelDaemon";
    const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\LE9SentinelSecurity";
    const string HubUrl = "https://bsk.ebakasi.com/sentinel?sentinel_app_mode=1";

    [STAThread]
    static int Main(string[] args) {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        foreach (var a in args) { if (a == "--uninstall" || a == "/uninstall") return Uninstall(); }
        var creds = ReadFooter();
        // Footer HMAC uses an embedded key and is not an authenticity
        // boundary. Never allow --quiet or autoProvision metadata to bypass
        // the local user's confirmation before installing footer credentials.
        if (creds != null) {
            var dev = creds.DeviceId ?? "this device";
            var dlg = MessageBox.Show("Sentinel Security is ready to protect " + dev + ".\n\nInstall now? (No = pair manually)", "Sentinel Security", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (dlg == DialogResult.No) creds = null;
        }
        if (creds == null) creds = AskPairing();
        if (creds == null) { MessageBox.Show("Installation cancelled.", "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Information); return 1; }
        return Install(creds) ? 0 : 2;
    }


    // Restrict credential submission to the documented BIASHIKA Sentinel API
    // hosts. An arbitrary URL here would disclose the user's email and pairing
    // code to an attacker-controlled endpoint.
    static string ValidateApiBase(string raw) {
        Uri uri;
        if (!Uri.TryCreate((raw ?? "").Trim(), UriKind.Absolute, out uri) ||
            uri.Scheme != Uri.UriSchemeHttps || !uri.IsDefaultPort ||
            !String.IsNullOrEmpty(uri.UserInfo) || !String.IsNullOrEmpty(uri.Query) ||
            !String.IsNullOrEmpty(uri.Fragment) ||
            (uri.AbsolutePath != "/" && uri.AbsolutePath != "") ||
            (uri.Host != "ebakasi.onrender.com" && uri.Host != "api.ebakasi.app")) {
            throw new InvalidOperationException("Use the official HTTPS Sentinel API address.");
        }
        return uri.GetLeftPart(UriPartial.Authority).TrimEnd('/');
    }

    static string JsonEscape(string value) {
        if (value == null) return "";
        var sb = new StringBuilder();
        foreach (char ch in value) {
            switch (ch) {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\b': sb.Append("\\b"); break;
                case '\f': sb.Append("\\f"); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (ch < 0x20) sb.Append("\\u" + ((int)ch).ToString("x4"));
                    else sb.Append(ch);
                    break;
            }
        }
        return sb.ToString();
    }

    // ---- footer: [JSON][32B HMAC][4B LE len][8B "SNTLCFG1"] --------------
    static Creds ReadFooter() {
        try {
            var path = System.Reflection.Assembly.GetExecutingAssembly().Location;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read)) {
                if (fs.Length < 44) return null;
                fs.Seek(-12, SeekOrigin.End);
                var tail = new byte[12]; fs.Read(tail, 0, 12);
                if (Encoding.ASCII.GetString(tail, 4, 8) != Magic) return null;
                int len = BitConverter.ToInt32(tail, 0);
                if (len <= 0 || len > 65536 || fs.Length < 44L + len) return null;
                fs.Seek(-(44L + len), SeekOrigin.End);
                var jb = new byte[len]; fs.Read(jb, 0, len);
                var sig = new byte[32]; fs.Read(sig, 0, 32);
                using (var h = new HMACSHA256(Encoding.UTF8.GetBytes(HmacKey))) {
                    var calc = h.ComputeHash(jb);
                    bool ok = calc.Length == sig.Length;
                    for (int i = 0; ok && i < calc.Length; i++) ok = calc[i] == sig[i];
                    if (!ok) return null; // tampered footer → pairing dialog
                }
                var creds = Creds.Parse(Encoding.UTF8.GetString(jb));
                if (creds == null) return null;
                // Footer-supplied API URLs are untrusted input too. Never
                // interpolate an arbitrary endpoint into the daemon script.
                creds.ApiBase = ValidateApiBase(creds.ApiBase ?? "https://ebakasi.onrender.com");
                return creds;
            }
        } catch { return null; }
    }

    class Creds {
        public string DeviceId, Token, LocalToken, ApiBase, IntelKey, IntelPubKey, Email; public bool AutoProvision;
        public static Creds Parse(string json) {
            var c = new Creds();
            c.DeviceId = JStr(json, "deviceId"); c.Token = JStr(json, "token");
            c.LocalToken = JStr(json, "localToken"); c.ApiBase = JStr(json, "apiBase");
            c.IntelKey = JStr(json, "intelKey"); c.IntelPubKey = JStr(json, "intelPubKey"); c.Email = JStr(json, "email"); c.AutoProvision = json.Contains("\"autoProvision\":true");
            return c.Token != null ? c : null;
        }
        public static string JStr(string j, string k) {
            var m = System.Text.RegularExpressions.Regex.Match(j, "\"" + k + "\"\\s*:\\s*\"([^\"]*)\"");
            return m.Success ? m.Groups[1].Value : null;
        }
    }

    static Creds AskPairing() {
        for (int attempt = 0; attempt < 3; attempt++) {
            using (var f = new Form()) {
                f.Text = "Sentinel Security — Pair this device"; f.Width = 430; f.Height = 250;
                f.StartPosition = FormStartPosition.CenterScreen; f.FormBorderStyle = FormBorderStyle.FixedDialog;
                f.MaximizeBox = false; f.MinimizeBox = false;
                var l1 = new Label { Text = "BIASHIKA account email:", Left = 20, Top = 18, Width = 370 };
                var email = new TextBox { Left = 20, Top = 38, Width = 370 };
                var l2 = new Label { Text = "6-digit pairing code:", Left = 20, Top = 72, Width = 370 };
                var code = new TextBox { Left = 20, Top = 92, Width = 120, MaxLength = 6 };
                var api = new TextBox { Text = "https://ebakasi.onrender.com", Left = 20, Top = 126, Width = 370 };
                var err = new Label { Text = "", Left = 20, Top = 156, Width = 370, ForeColor = Color.DarkRed };
                var ok = new Button { Text = "Enroll", Left = 20, Top = 190, Width = 100, DialogResult = DialogResult.OK };
                var cancel = new Button { Text = "Cancel", Left = 130, Top = 190, Width = 100, DialogResult = DialogResult.Cancel };
                f.Controls.AddRange(new Control[] { l1, email, l2, code, api, err, ok, cancel });
                f.AcceptButton = ok; f.CancelButton = cancel;
                if (f.ShowDialog() != DialogResult.OK) return null;
                try {
                    var apiBase = ValidateApiBase(api.Text);
                    var body = "{\"email\":\"" + JsonEscape(email.Text.Trim()) + "\",\"pairingCode\":\"" + JsonEscape(code.Text.Trim()) + "\"}";
                    var req = (HttpWebRequest)WebRequest.Create(apiBase + "/api/v1/sentinel/auth/session");
                    req.Timeout = 15000;
                    req.ReadWriteTimeout = 15000;
                    req.Method = "POST"; req.ContentType = "application/json";
                    req.Headers["X-App-ID"] = "studio";
                    var wb = Encoding.UTF8.GetBytes(body);
                    using (var s = req.GetRequestStream()) s.Write(wb, 0, wb.Length);
                    using (var r = (HttpWebResponse)req.GetResponse()) {
                        var txt = new StreamReader(r.GetResponseStream()).ReadToEnd();
                        var c = new Creds {
                            Token = Creds.JStr(txt, "session") ?? Creds.JStr(txt, "token") ?? Creds.JStr(txt, "sentinel_session"),
                            DeviceId = Creds.JStr(txt, "deviceId"), Email = email.Text.Trim(), ApiBase = apiBase
                        };
                        if (c.Token == null) { err.Text = "Enrollment failed — check code."; continue; }
                        return c;
                    }
                } catch (Exception ex) { MessageBox.Show("Enrollment error: " + ex.Message, "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Error); return null; }
            }
        }
        return null;
    }

    // ---- DPAPI-protected credential store --------------------------------
    static void WriteProtectedConfig(Creds c) {
        var json = "{\"deviceId\":\"" + c.DeviceId + "\",\"token\":\"" + c.Token + "\",\"localToken\":\"" + (c.LocalToken ?? "") + "\",\"apiBase\":\"" + c.ApiBase + "\",\"intelKey\":\"" + (c.IntelKey ?? "") + "\",\"intelPubKey\":\"" + (c.IntelPubKey ?? "") + "\"}";
        var enc = ProtectedData.Protect(Encoding.UTF8.GetBytes(json), null, DataProtectionScope.CurrentUser);
        File.WriteAllText(Path.Combine(InstallDir, ConfigEnc), Convert.ToBase64String(enc));
    }

    static bool Install(Creds c) {
        var log = Path.Combine(DataDir, "install.log");
        try {
            Directory.CreateDirectory(InstallDir);
            Directory.CreateDirectory(DataDir);
            File.AppendAllText(log, DateTime.UtcNow + " install start deviceId=" + c.DeviceId + "\n");
            File.WriteAllText(Path.Combine(InstallDir, DaemonPs1), BuildDaemonScript(c));
            WriteProtectedConfig(c);
            var taskCmd = "schtasks /Create /TN \"" + TaskName + "\" /TR \"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \\\"" + InstallDir + "\\" + DaemonPs1 + "\\\"\" /SC ONLOGON /RL HIGHEST /F";
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c " + taskCmd) { CreateNoWindow = true, UseShellExecute = false };
            var p = System.Diagnostics.Process.Start(psi);
            if (p == null) throw new InvalidOperationException("Could not start Task Scheduler registration.");
            p.WaitForExit();
            var taskExitCode = p.ExitCode;
            p.Dispose();
            File.AppendAllText(log, "task create exit=" + taskExitCode + "\n");
            if (taskExitCode != 0) throw new InvalidOperationException("Task Scheduler registration failed with exit code " + taskExitCode + ".");
            try {
                var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "LE9 Sentinel Security.url");
                var desktop = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "LE9 Sentinel Security.url");
                File.WriteAllText(startMenu, "[InternetShortcut]\nURL=" + HubUrl + "\n");
                File.WriteAllText(desktop, "[InternetShortcut]\nURL=" + HubUrl + "\n");
            } catch { }
            try {
                using (var k = Registry.LocalMachine.CreateSubKey(UninstallKey)) {
                    k.SetValue("DisplayName", "LE9 Sentinel Security");
                    k.SetValue("DisplayVersion", "0.1.2");
                    k.SetValue("Publisher", "Ebakasi Industrial Uganda");
                    k.SetValue("UninstallString", "\"" + Path.Combine(InstallDir, "SentinelSecuritySetup.exe") + "\" --uninstall");
                    k.SetValue("NoModify", 1); k.SetValue("NoRepair", 1);
                }
            } catch (Exception ex) { File.AppendAllText(log, "arp reg fail " + ex.Message + "\n"); }
            MessageBox.Show("Sentinel Security installed.\n\nThe daemon starts at next sign-in (or run Task Scheduler now).\nHub: " + HubUrl, "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return true;
        } catch (Exception ex) {
            try { Directory.CreateDirectory(DataDir); File.AppendAllText(log, "FAIL " + ex.Message + "\n"); } catch { }
            MessageBox.Show("Install failed: " + ex.Message, "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
    }

    // ---- uninstall --------------------------------------------------------
    static int Uninstall() {
        var log = Path.Combine(DataDir, "uninstall.log");
        try { Directory.CreateDirectory(DataDir); } catch { }
        // stop daemon processes
        foreach (var pr in System.Diagnostics.Process.GetProcessesByName("powershell")) {
            try { if (pr.MainWindowTitle == "" && pr.StartTime > DateTime.Now.AddHours(-24)) { /* best-effort */ } } catch { }
        }
        try {
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe",
                "/c schtasks /End /TN \"" + TaskName + "\" 2>nul & schtasks /Delete /TN \"" + TaskName + "\" /F")
            { CreateNoWindow = true, UseShellExecute = false };
            System.Diagnostics.Process.Start(psi).WaitForExit();
        } catch { }
        // strip Sentinel hosts markers only
        try {
            var hosts = Path.Combine(Environment.GetEnvironmentVariable("SystemRoot"), @"System32\drivers\etc\hosts");
            if (File.Exists(hosts)) {
                var lines = File.ReadAllLines(hosts);
                var kept = new System.Collections.Generic.List<string>();
                bool skip = false;
                foreach (var l in lines) {
                    if (l.Contains("# BEGIN LE9 SENTINEL ADSHIELD")) { skip = true; continue; }
                    if (l.Contains("# END LE9 SENTINEL ADSHIELD")) { skip = false; continue; }
                    if (!skip) kept.Add(l);
                }
                File.WriteAllLines(hosts, kept.ToArray());
            }
        } catch (Exception ex) { try { File.AppendAllText(log, "hosts cleanup " + ex.Message + "\n"); } catch { } }
        try {
            var sm = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "LE9 Sentinel Security.url");
            var dt = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "LE9 Sentinel Security.url");
            if (File.Exists(sm)) File.Delete(sm); if (File.Exists(dt)) File.Delete(dt);
        } catch { }
        try { Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false); } catch { }
        try { if (Directory.Exists(InstallDir)) Directory.Delete(InstallDir, true); } catch { }
        try { if (Directory.Exists(DataDir)) Directory.Delete(DataDir, true); } catch { }
        try { File.AppendAllText(log, DateTime.UtcNow + " uninstall complete\n"); } catch { }
        MessageBox.Show("LE9 Sentinel Security removed.", "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Information);
        return 0;
    }

    static string BuildDaemonScript(Creds c) {
        var api = (c.ApiBase ?? "https://ebakasi.onrender.com").TrimEnd('/');
        return @"# LE9 Sentinel daemon — config is DPAPI-protected (config.dat)
Add-Type -AssemblyName System.Security
$enc = [Convert]::FromBase64String((Get-Content '" + InstallDir + @"\config.dat' -Raw).Trim())
$json = [Text.Encoding]::UTF8.GetString([Security.Cryptography.ProtectedData]::Unprotect($enc, $null, 'CurrentUser'))
$cfg = $json | ConvertFrom-Json
$Token = $cfg.token; $DeviceId = $cfg.deviceId; $IntelKey = $cfg.intelKey; $IntelPubKey = $cfg.intelPubKey
$HeartbeatUrl = '" + api + @"/api/v1/sentinel/devices/heartbeat'
$IntelUrl = '" + api + @"/api/v1/sentinel/adshield/intel'
$StateDir = '" + DataDir + @"'
while ($true) {
  try {
    $body = @{ deviceId=$DeviceId; deviceName=$env:COMPUTERNAME; os='windows'; agentToken=$Token; powerState='online' } | ConvertTo-Json -Compress
    $resp = Invoke-RestMethod -Uri $HeartbeatUrl -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 10
    $iv = $resp.intelVersion
    if ($iv) {
      $j = Invoke-RestMethod -Uri ($IntelUrl + '?deviceId=' + $DeviceId + '&agentToken=' + $Token) -Method Get -TimeoutSec 10
      $canon = (($j.entries | ForEach-Object { $_.domain + '|' + $_.category } | Sort-Object) -join [char]10)
      # Wave-138: prefer Ed25519 (canonSigEd25519 + embedded intelPubKey)
      # during the asymmetric rollover; HMAC canonSig is the fallback.
      # .NET Framework lacks Ed25519 — verify via openssl.exe when present.
      $verified = $false
      if ($j.canonSigEd25519 -and $IntelPubKey) {
        $ossl = Get-Command openssl.exe -ErrorAction SilentlyContinue
        if ($ossl) {
          try {
            $enc8 = New-Object Text.UTF8Encoding $false
            [IO.File]::WriteAllText(($StateDir + '\intel.pub'), ($IntelPubKey.TrimEnd() + [char]10), $enc8)
            [IO.File]::WriteAllText(($StateDir + '\canon.tmp'), $canon, $enc8)
            [IO.File]::WriteAllBytes(($StateDir + '\canon.sig'), [Convert]::FromBase64String($j.canonSigEd25519))
            & openssl.exe pkeyutl -verify -pubin -inkey ($StateDir + '\intel.pub') -rawin -in ($StateDir + '\canon.tmp') -sigfile ($StateDir + '\canon.sig') 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) { $verified = $true }
          } catch { }
        }
      }
      if (-not $verified -and $j.canonSig) {
        $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,[Text.Encoding]::UTF8.GetBytes($IntelKey))
        $calc = ($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($canon)) | ForEach-Object { $_.ToString('x2') }) -join ''
        if ($calc -eq $j.canonSig) { $verified = $true }
      }
      if ($verified) {
          $j | ConvertTo-Json -Depth 6 | Set-Content ($StateDir + '\intel.json.tmp') -Encoding UTF8
          Move-Item -Force ($StateDir + '\intel.json.tmp') ($StateDir + '\intel.json')
          # Wave-125: hosts-file DNS enforcement — marked block only,
          # user entries preserved, flushdns after write.
          $doms = @($j.entries | ForEach-Object { $_.domain } | Sort-Object -Unique)
          $hosts = Join-Path $env:SystemRoot 'System32\drivers\etc\hosts'
          try {
            $hl = @(Get-Content $hosts -ErrorAction Stop)
            $out = New-Object System.Collections.Generic.List[string]
            $skip = $false
            foreach ($l in $hl) {
              if ($l -match '# BEGIN LE9 SENTINEL ADSHIELD') { $skip = $true; continue }
              if ($l -match '# END LE9 SENTINEL ADSHIELD') { $skip = $false; continue }
              if (-not $skip) { $out.Add($l) }
            }
            if ($doms.Count -gt 0) {
              $out.Add('# BEGIN LE9 SENTINEL ADSHIELD')
              foreach ($d in $doms) { $out.Add('0.0.0.0 ' + $d) }
              $out.Add('# END LE9 SENTINEL ADSHIELD')
            }
            [IO.File]::WriteAllLines($hosts, $out)
            ipconfig /flushdns | Out-Null
          } catch { Add-Content ($StateDir + '\spool.jsonl') '{""event"":""hosts-write-fail""}' }
        } else { Add-Content ($StateDir + '\spool.jsonl') '{""event"":""intel-verify-fail""}' }
    }
  } catch { Add-Content ($StateDir + '\spool.jsonl') ('{""ts"":""' + (Get-Date).ToUniversalTime().ToString('o') + '""}') }
  Start-Sleep -Seconds 60
}
";
    }
}
