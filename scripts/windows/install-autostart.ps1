$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$WinScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $WinScriptDir)
$VbsScript = Join-Path $WinScriptDir "run-hidden.vbs"
$CfgPath = Join-Path $RepoRoot "config.json"
$TaskName = "GeminiLocalMCP"

$Port = 18787
if (Test-Path $CfgPath) {
  try {
    $cfg = Get-Content $CfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($cfg.port) { $Port = [int]$cfg.port }
  } catch {}
}

# Stop stale instances holding the same script or port
$escapedRoot = [regex]::Escape($RepoRoot)
$stale = Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
  $_.Name -eq "node.exe" -and $_.CommandLine -match "$escapedRoot\\server\.mjs"
}
foreach ($p in $stale) {
  Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue
}
$conns = Get-NetTCPConnection -LocalAddress "127.0.0.1" -LocalPort $Port -State Listen -ErrorAction SilentlyContinue
foreach ($c in $conns) {
  if ($c.OwningProcess -gt 0) { Stop-Process -Id $c.OwningProcess -Force -ErrorAction SilentlyContinue }
}
Start-Sleep -Milliseconds 300

# Register a truly windowless per-user Scheduled Task via wscript.exe (GUI subsystem)
$action = New-ScheduledTaskAction -Execute "wscript.exe" -Argument "//B `"$VbsScript`"" -WorkingDirectory $RepoRoot
$trigger = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\$env:USERNAME"
$settings = New-ScheduledTaskSettingsSet `
  -AllowStartIfOnBatteries `
  -DontStopIfGoingOnBatteries `
  -ExecutionTimeLimit ([TimeSpan]::Zero) `
  -MultipleInstances IgnoreNew `
  -Hidden

Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Force | Out-Null
Start-ScheduledTask -TaskName $TaskName

$ok = $false
for ($i = 0; $i -lt 25; $i++) {
  Start-Sleep -Milliseconds 300
  try {
    $r = Invoke-RestMethod -Uri "http://127.0.0.1:$Port/health" -TimeoutSec 2
    if ($r.ok) { $ok = $true; break }
  } catch {}
}

if (-not $ok) {
  Write-Host "[ERROR] Failed to start local MCP service on 127.0.0.1:$Port." -ForegroundColor Red
  exit 1
}

Write-Host "[OK] Scheduled Task '$TaskName' registered and running windowlessly at logon." -ForegroundColor Green
Write-Host "[OK] Local health check passed: http://127.0.0.1:$Port/health" -ForegroundColor Green
