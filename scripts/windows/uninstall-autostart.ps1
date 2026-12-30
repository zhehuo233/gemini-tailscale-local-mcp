param(
  [switch]$TurnOffFunnel
)

$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$WinScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $WinScriptDir)
$TaskName = "GeminiLocalMCP"

Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false

$escapedRoot = [regex]::Escape($RepoRoot)
Get-CimInstance Win32_Process | Where-Object {
  $_.Name -eq "node.exe" -and $_.CommandLine -match "$escapedRoot\\server\.mjs"
} | ForEach-Object {
  Stop-Process -Id $_.ProcessId -Force
}

Write-Host "[OK] Removed Scheduled Task '$TaskName' and stopped local MCP server." -ForegroundColor Green

if ($TurnOffFunnel) {
  $tsExe = "C:\Program Files\Tailscale\tailscale.exe"
  if (-not (Test-Path $tsExe)) {
    $cmd = Get-Command tailscale -ErrorAction SilentlyContinue
    if ($cmd) { $tsExe = $cmd.Source }
  }
  if ($tsExe -and (Test-Path $tsExe)) {
    & $tsExe funnel --https=443 off
    Write-Host "[OK] Disabled Tailscale Funnel on HTTPS 443." -ForegroundColor Green
  }
}
