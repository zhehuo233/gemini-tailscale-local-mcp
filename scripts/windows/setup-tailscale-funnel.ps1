$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$WinScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $WinScriptDir)
$CfgPath = Join-Path $RepoRoot "config.json"

if (-not (Test-Path $CfgPath)) {
  Write-Host "[ERROR] config.json not found. Run install-autostart.ps1 or 'node server.mjs' once first to auto-generate it." -ForegroundColor Red
  exit 1
}

$cfg = Get-Content $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
$port = [int]$cfg.port
$token = $cfg.secretPathToken

$tsExe = "C:\Program Files\Tailscale\tailscale.exe"
if (-not (Test-Path $tsExe)) {
  $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
  if (-not $cmd) {
    Write-Host "[ERROR] tailscale.exe not found. Install via: winget install --id Tailscale.Tailscale -e" -ForegroundColor Red
    exit 1
  }
  $tsExe = $cmd.Source
}

$statusRaw = & $tsExe status --json 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) {
  Write-Host "[ERROR] Tailscale is not signed in. Click the Tailscale tray icon and sign in first." -ForegroundColor Red
  exit 1
}

$status = $statusRaw | ConvertFrom-Json
if ($status.BackendState -ne "Running") {
  Write-Host "[ERROR] Tailscale state is '$($status.BackendState)'. Please sign in and connect first." -ForegroundColor Red
  exit 1
}

$dnsName = ($status.Self.DNSName).TrimEnd(".")
if (-not $dnsName) {
  Write-Host "[ERROR] MagicDNS hostname unavailable. Enable MagicDNS and HTTPS Certificates in your Tailscale admin console." -ForegroundColor Red
  exit 1
}

Write-Host "[OK] Tailscale connected: $dnsName" -ForegroundColor Green
Write-Host "[..] Binding persistent Tailscale Funnel (https://$dnsName -> http://127.0.0.1:$port)..." -ForegroundColor Yellow

$outFile = Join-Path $env:TEMP "ts_funnel_bind.out.txt"
$errFile = Join-Path $env:TEMP "ts_funnel_bind.err.txt"
Remove-Item $outFile, $errFile -Force -ErrorAction SilentlyContinue

$proc = Start-Process -FilePath $tsExe `
  -ArgumentList "funnel", "--bg", "$port" `
  -RedirectStandardOutput $outFile `
  -RedirectStandardError $errFile `
  -WindowStyle Hidden `
  -PassThru

$finished = $proc.WaitForExit(10000)
$stdout = if (Test-Path $outFile) { Get-Content $outFile -Raw } else { "" }
$stderr = if (Test-Path $errFile) { Get-Content $errFile -Raw } else { "" }
Remove-Item $outFile, $errFile -Force -ErrorAction SilentlyContinue

if (-not $finished) {
  Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
  Write-Host $stdout
  Write-Host $stderr
  Write-Host "[ACTION REQUIRED] Open the Tailscale Funnel enable link printed above in your browser, click Enable Funnel, then re-run this script." -ForegroundColor Yellow
  exit 2
}

Write-Host $stdout
if ($stderr) { Write-Host $stderr }

$fullUrl = "https://$dnsName/mcp/$token"
Set-Content -Path (Join-Path $RepoRoot "permanent-url.txt") -Value $fullUrl -Encoding UTF8
try { Set-Clipboard -Value $fullUrl } catch {}

Write-Host "[..] Verifying public HTTPS MCP handshake via Node TLS 1.3..." -ForegroundColor Yellow
$verifyScript = @"
const url = process.argv[1];
const base = url.split('/mcp/')[0];
(async () => {
  for (let i = 1; i <= 8; i++) {
    try {
      const r1 = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'verify', version: '1.0' } } })
      });
      if (r1.status === 200) {
        const j1 = await r1.json();
        const r2 = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/list' })
        });
        const j2 = await r2.json();
        const r3 = await fetch(base + '/mcp', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' });
        console.log('E2E OK: server=' + j1.result?.serverInfo?.name + ' tools=' + j2.result?.tools?.length + ' unauth=' + r3.status);
        if (r2.status !== 200 || r3.status !== 404) process.exit(1);
        process.exit(0);
      }
    } catch (e) {
      console.log('Attempt ' + i + ' waiting for TLS cert issuance: ' + e.message);
    }
    await new Promise(r => setTimeout(r, 3000));
  }
  process.exit(1);
})();
"@

node -e $verifyScript $fullUrl
if ($LASTEXITCODE -ne 0) {
  Write-Host "[WARN] Funnel bound, but live TLS probe did not succeed yet. Wait 15 seconds for Let's Encrypt cert issuance and retry." -ForegroundColor Yellow
  exit 1
}

Write-Host ""
Write-Host "============================================================" -ForegroundColor Green
Write-Host "  Permanent HTTPS MCP URL copied to clipboard & saved to permanent-url.txt" -ForegroundColor Green
Write-Host "  Paste it into https://gemini.google.com/customize/connectors?hl=en (+ Custom)" -ForegroundColor Cyan
Write-Host "  NEVER share this URL publicly — it contains your 64-char secret token." -ForegroundColor Yellow
Write-Host "============================================================" -ForegroundColor Green
