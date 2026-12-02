// SentinelSecuritySetup.exe — LE9 Sentinel Security native Windows installer.
// Single-file WinForms, csc.exe only, no external deps.
// Credential acquisition: (a) SNTLCFG1 footer block appended post-download
// (unsigned exe only — signing later requires resource-section move), or
// (b) pairing-code form → POST /devices/pair.
using System;
using System.Drawing;
using System.IO;
using System.Net;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

static class SentinelSetup {
    const string Magic = "SNTLCFG1";
    const string InstallDir = @"C:\Program Files\LE9 Sentinel Security";
    const string DataDir = @"C:\ProgramData\LE9 Sentinel";
    const string DaemonPs1 = @"daemon.ps1";
    const string ConfigFile = @"config.json";

    [STAThread]
    static int Main() {
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
        var creds = ReadFooter() ?? AskPairing();
        if (creds == null) { MessageBox.Show("Installation cancelled.", "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Information); return 1; }
        return Install(creds) ? 0 : 2;
    }

    // ---- footer: last 8 bytes = magic(7) + 1 pad? spec: magic SNTLCFG1 (7B)
    // + we use 8-byte magic 'SNTLCFG1' is 7 chars — use 'SNTLCFG1\0'? Keep
    // spec: last 8 bytes = magic "SNTLCFG1" is 7 bytes; store magic+len as
    // 8-byte field: 4-byte magic 'SNTL' + 4-byte len? Simpler: footer =
    // JSON + 4-byte LE length + 8-byte magic "SNTLCFG1\0"? Implement:
    // [JSON][4B LE jsonLen][8B magic "SNTLCFG1\x01"? ] — use exact spec:
    // last 8 bytes magic = "SNTLCFG1" padded to 8 with \0, preceding 4 bytes
    // LE length of JSON. Read backwards.
    static Creds ReadFooter() {
        try {
            var path = System.Reflection.Assembly.GetExecutingAssembly().Location;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read)) {
                if (fs.Length < 12) return null;
                fs.Seek(-12, SeekOrigin.End);
                var buf = new byte[12];
                fs.Read(buf, 0, 12);
                var magic = Encoding.ASCII.GetString(buf, 4, 8);
                if (magic.TrimEnd('\0') != "SNTLCFG1") return null;
                int len = BitConverter.ToInt32(buf, 0);
                if (len <= 0 || len > 65536 || fs.Length < 12L + len) return null;
                fs.Seek(-(12L + len), SeekOrigin.End);
                var jb = new byte[len]; fs.Read(jb, 0, len);
                return Creds.Parse(Encoding.UTF8.GetString(jb));
            }
        } catch { return null; }
    }

    class Creds {
        public string DeviceId, Token, LocalToken, ApiBase, IntelKey, PairingCode, Email;
        public static Creds Parse(string json) {
            // minimal JSON extraction — no deps
            var c = new Creds();
            c.DeviceId = JStr(json, "deviceId"); c.Token = JStr(json, "token");
            c.LocalToken = JStr(json, "localToken"); c.ApiBase = JStr(json, "apiBase");
            c.IntelKey = JStr(json, "intelKey"); c.PairingCode = JStr(json, "pairingCode");
            c.Email = JStr(json, "email");
            return c.Token != null ? c : null;
        }
        public static string JStr(string j, string k) {
            var m = System.Text.RegularExpressions.Regex.Match(j, "\"" + k + "\"\\s*:\\s*\"([^\"]*)\"");
            return m.Success ? m.Groups[1].Value : null;
        }
    }

    static Creds AskPairing() {
        using (var f = new Form()) {
            f.Text = "Sentinel Security — Pair this device"; f.Width = 420; f.Height = 240;
            f.StartPosition = FormStartPosition.CenterScreen; f.FormBorderStyle = FormBorderStyle.FixedDialog;
            f.MaximizeBox = false; f.MinimizeBox = false;
            var l1 = new Label { Text = "BIASHIKA account email:", Left = 20, Top = 20, Width = 360 };
            var email = new TextBox { Left = 20, Top = 40, Width = 360 };
            var l2 = new Label { Text = "6-digit pairing code:", Left = 20, Top = 75, Width = 360 };
            var code = new TextBox { Left = 20, Top = 95, Width = 120, MaxLength = 6 };
            var api = new TextBox { Text = "https://ebakasi.onrender.com", Left = 20, Top = 130, Width = 360 };
            var err = new Label { Text = "", Left = 20, Top = 160, Width = 360, ForeColor = Color.DarkRed };
            var ok = new Button { Text = "Enroll", Left = 20, Top = 185, Width = 100, DialogResult = DialogResult.OK };
            var cancel = new Button { Text = "Cancel", Left = 130, Top = 185, Width = 100, DialogResult = DialogResult.Cancel };
            f.Controls.AddRange(new Control[] { l1, email, l2, code, api, err, ok, cancel });
            f.AcceptButton = ok; f.CancelButton = cancel;
            if (f.ShowDialog() != DialogResult.OK) return null;
            try {
                var body = "{\"email\":\"" + email.Text.Trim() + "\",\"pairingCode\":\"" + code.Text.Trim() + "\"}";
                var req = (HttpWebRequest)WebRequest.Create(api.Text.Trim().TrimEnd('/') + "/api/v1/sentinel/auth/session");
                req.Method = "POST"; req.ContentType = "application/json";
                req.Headers["X-App-ID"] = "studio";
                var wb = Encoding.UTF8.GetBytes(body);
                using (var s = req.GetRequestStream()) s.Write(wb, 0, wb.Length);
                using (var r = (HttpWebResponse)req.GetResponse()) {
                    var txt = new StreamReader(r.GetResponseStream()).ReadToEnd();
                    var c = new Creds {
                        Token = JStrStatic(txt, "session") ?? JStrStatic(txt, "token") ?? JStrStatic(txt, "sentinel_session"),
                        DeviceId = JStrStatic(txt, "deviceId"), Email = email.Text.Trim(), ApiBase = api.Text.Trim()
                    };
                    if (c.Token == null) { err.Text = "Enrollment failed — check code."; return AskPairing(); }
                    return c;
                }
            } catch (Exception ex) { MessageBox.Show("Enrollment error: " + ex.Message, "Sentinel", MessageBoxButtons.OK, MessageBoxIcon.Error); return null; }
        }
    }
    static string JStrStatic(string j, string k) { return Creds.JStr(j, k); }

    static bool Install(Creds c) {
        var log = Path.Combine(DataDir, "install.log");
        try {
            Directory.CreateDirectory(InstallDir);
            Directory.CreateDirectory(DataDir);
            File.AppendAllText(log, DateTime.UtcNow + " install start\n");
            // daemon script: embedded minimal heartbeat loop honoring config.json
            var daemon = BuildDaemonScript(c);
            File.WriteAllText(Path.Combine(InstallDir, DaemonPs1), daemon);
            var cfg = "{\"deviceId\":\"" + c.DeviceId + "\",\"token\":\"" + c.Token + "\",\"localToken\":\"" + (c.LocalToken ?? "") + "\",\"apiBase\":\"" + c.ApiBase + "\",\"intelKey\":\"" + (c.IntelKey ?? "") + "\"}";
            File.WriteAllText(Path.Combine(InstallDir, ConfigFile), cfg);
            // scheduled task at logon, highest privileges
            var taskCmd = "schtasks /Create /TN \"LE9SentinelDaemon\" /TR \"powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File \\\"" + InstallDir + "\\" + DaemonPs1 + "\\\"\" /SC ONLOGON /RL HIGHEST /F";
            var psi = new System.Diagnostics.ProcessStartInfo("cmd.exe", "/c " + taskCmd) { CreateNoWindow = true, UseShellExecute = false };
            var p = System.Diagnostics.Process.Start(psi); p.WaitForExit();
            File.AppendAllText(log, "task create exit=" + p.ExitCode + "\n");
            // shortcuts
            try {
                var startMenu = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu), "Programs", "LE9 Sentinel Security.lnk");
                var desktop = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Desktop), "LE9 Sentinel Security.lnk");
                CreateShortcut(startMenu); CreateShortcut(desktop);
            } catch { }
            MessageBox.Show("Sentinel Security installed.\n\nThe daemon will start at next sign-in (or run now via Task Scheduler).\nHub: " + (c.ApiBase ?? "") + "/sentinel", "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Information);
            return true;
        } catch (Exception ex) {
            try { Directory.CreateDirectory(DataDir); File.AppendAllText(log, "FAIL " + ex.Message + "\n"); } catch { }
            MessageBox.Show("Install failed: " + ex.Message, "Sentinel Security", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return false;
        }
    }

    static void CreateShortcut(string path) {
        // .url shortcut — no WScript dependency needed? Use .url file instead.
        File.WriteAllText(path.Replace(".lnk", ".url"),
            "[InternetShortcut]\nURL=https://bsk.ebakasi.com/sentinel?sentinel_app_mode=1\n");
    }

    static string BuildDaemonScript(Creds c) {
        var api = (c.ApiBase ?? "https://ebakasi.onrender.com").TrimEnd('/');
        return @"# LE9 Sentinel daemon — generated by SentinelSecuritySetup.exe
$cfg = Get-Content '" + InstallDir + @"\config.json' -Raw | ConvertFrom-Json
$Token = $cfg.token; $DeviceId = $cfg.deviceId; $IntelKey = $cfg.intelKey
$HeartbeatUrl = '" + api + @"/api/v1/sentinel/devices/heartbeat'
$IntelUrl = '" + api + @"/api/v1/sentinel/adshield/intel'
$StateDir = '" + DataDir + @"'
while ($true) {
  try {
    $body = @{ deviceId=$DeviceId; deviceName=$env:COMPUTERNAME; os='windows'; agentToken=$Token; powerState='online' } | ConvertTo-Json -Compress
    $resp = Invoke-RestMethod -Uri $HeartbeatUrl -Method Post -ContentType 'application/json' -Body $body -TimeoutSec 10
    if ($resp.nextLocalBridgeToken) { $cfg.localToken = $resp.nextLocalBridgeToken }
    $iv = $resp.intelVersion
    if ($iv) {
      $j = Invoke-RestMethod -Uri ($IntelUrl + '?deviceId=' + $DeviceId + '&agentToken=' + $Token) -Method Get -TimeoutSec 10
      if ($j.canonSig) {
        $canon = (($j.entries | ForEach-Object { $_.domain + '|' + $_.category } | Sort-Object) -join [char]10)
        $hmac = New-Object System.Security.Cryptography.HMACSHA256 (,[Text.Encoding]::UTF8.GetBytes($IntelKey))
        $calc = ($hmac.ComputeHash([Text.Encoding]::UTF8.GetBytes($canon)) | ForEach-Object { $_.ToString('x2') }) -join ''
        if ($calc -eq $j.canonSig) {
          $j | ConvertTo-Json -Depth 6 | Set-Content ($StateDir + '\intel.json.tmp') -Encoding UTF8
          Move-Item -Force ($StateDir + '\intel.json.tmp') ($StateDir + '\intel.json')
        } else { Add-Content ($StateDir + '\spool.jsonl') '{""event"":""intel-verify-fail""}' }
      }
    }
  } catch { Add-Content ($StateDir + '\spool.jsonl') ('{""ts"":""' + (Get-Date).ToUniversalTime().ToString('o') + '""}') }
  Start-Sleep -Seconds 60
}
";
    }
}
