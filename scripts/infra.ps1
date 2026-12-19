<#
.SYNOPSIS
  Project Karna native infrastructure: start | stop | restart | status (WP-I1). No Docker.

.USAGE
  scripts\infra.ps1 start   [redis nats mosquitto qdrant caddy besu graphhopper]   (default: all except besu, graphhopper)
  scripts\infra.ps1 stop    [names]       (default: everything that is running)
  scripts\infra.ps1 status
  scripts\infra.ps1 restart mosquitto

  Everything binds to 127.0.0.1. Logs: store\run\logs\<name>.log. PIDs: store\run\infra.json.
  besu delegates to scripts\besu-4node.ps1 (4 QBFT validators, ~1.5 GB). graphhopper needs the graph built by
  scripts\graphhopper-import.ps1 first (~1.2 GB heap).
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)] [ValidateSet('start', 'stop', 'restart', 'status')] [string] $Action = 'status',
  [Parameter(Position = 1, ValueFromRemainingArguments = $true)] [string[]] $Names
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_common.ps1')
$Root = $KarnaRoot
$Infra = Join-Path $Root 'infra'
$PidFile = Join-Path $Root 'store\run\infra.json'
$Py = Join-Path $Root '.venv\Scripts\python.exe'
$GhPointer = Join-Path $Root 'store\graphhopper\LOCATION'
$GhDir = if (Test-Path $GhPointer) { (Get-Content $GhPointer -Raw).Trim() } else { Join-Path $Root 'store\graphhopper\graph-cache' }

$Components = [ordered]@{
  redis = @{ port = 6379; exe = "$Infra\redis\redis-server.exe"; ram = '0.3 GB'
             args = @('--bind', '127.0.0.1', '--port', '6379', '--protected-mode', 'yes', '--maxmemory', '256mb',
                      '--maxmemory-policy', 'allkeys-lru', '--save', '""', '--appendonly', 'no', '--dir', 'store/redis') }
  nats = @{ port = 4222; exe = "$Infra\nats\nats-server.exe"; ram = '0.15 GB'; args = @('-c', 'config/nats.conf') }
  mosquitto = @{ port = 8883; exe = "$Infra\mosquitto\mosquitto.exe"; ram = '0.05 GB'; args = @('-c', 'config/mosquitto.conf') }
  qdrant = @{ port = 6333; exe = "$Infra\qdrant\qdrant.exe"; ram = '0.4 GB'; args = @('--config-path', 'config/qdrant.yaml') }
  caddy = @{ port = 8443; exe = "$Infra\caddy\caddy.exe"; ram = '0.05 GB'; args = @('run', '--config', 'Caddyfile', '--adapter', 'caddyfile') }
  graphhopper = @{ port = 8989; exe = "$Infra\jdk25\bin\java.exe"; ram = '1.2 GB'
                   args = @('-Xmx1g', '-Xms256m', '-XX:+UseG1GC', "-Ddw.graphhopper.graph.location=$GhDir",
                            '-jar', "$Infra\graphhopper\graphhopper-web.jar", 'server', 'scripts/graphhopper.yml') }
}
$DefaultStart = @('redis', 'nats', 'mosquitto', 'qdrant', 'caddy')

function Get-Pids { $h = @{}; if (Test-Path $PidFile) { (Get-Content $PidFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = [int]$_.Value } }; $h }
function Save-Pids($h) { New-Item -ItemType Directory -Force (Split-Path $PidFile) | Out-Null; ($h | ConvertTo-Json) | Set-Content -Encoding ascii $PidFile }

function Prepare([string]$n) {
  switch ($n) {
    'mosquitto' {
      if (-not (Test-Path "$Root\store\certs\karna-local.pem")) { & "$PSScriptRoot\certs.ps1" }
      if (-not (Test-Path "$Root\store\mosquitto\passwd")) { & $Py -I "$PSScriptRoot\mqtt_users.py" }
    }
    'caddy' {
      if (-not (Test-Path "$Root\store\certs\karna-local.pem")) { & "$PSScriptRoot\certs.ps1" }
      & $Py "$PSScriptRoot\gen_caddyfile.py" --check | Out-Null
      if ($LASTEXITCODE) { & $Py "$PSScriptRoot\gen_caddyfile.py" }
    }
    'graphhopper' {
      if (-not (Test-Path (Join-Path $GhDir 'properties'))) { throw 'graphhopper: graph not built; run scripts\graphhopper-import.ps1' }
    }
  }
  foreach ($d in 'store\redis', 'store\nats', 'store\qdrant', 'store\run\logs') { New-Item -ItemType Directory -Force (Join-Path $Root $d) | Out-Null }
}

function Start-One([string]$n, $pids) {
  if ($n -eq 'besu') { & "$PSScriptRoot\besu-4node.ps1" start; return }
  $c = $Components[$n]
  if (Test-Port $c.port) { Write-Host ("{0,-11} already listening on :{1}" -f $n, $c.port); return }
  if (-not (Test-Path $c.exe)) { throw "$n not installed: run scripts\install-infra.ps1" }
  Prepare $n
  $pids[$n] = Start-Detached -Name $n -Exe $c.exe -ArgList $c.args
  $deadline = (Get-Date).AddSeconds($(if ($n -eq 'graphhopper') { 120 } else { 20 }))
  while (-not (Test-Port $c.port) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 300 }
  if (Test-Port $c.port) { Write-Host ("{0,-11} started  :{1}  pid {2}" -f $n, $c.port, $pids[$n]) }
  else { Write-Warning "$n did not open :$($c.port); see store\run\logs\$n.log" }
  if ($n -eq 'nats' -and (Test-Port 4222)) { & $Py -I "$PSScriptRoot\nats_streams.py" | Out-Null; Write-Host '            JetStream streams ensured' }
}

function Stop-One([string]$n, $pids) {
  if ($n -eq 'besu') { & "$PSScriptRoot\besu-4node.ps1" stop; return }
  if ($pids.ContainsKey($n)) { Stop-Tree $pids[$n]; $pids.Remove($n) }
  # also stop a stray instance started outside this script (matched by executable path)
  $exe = $Components[$n].exe
  Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath -eq $exe -and ($n -ne 'graphhopper' -or $_.CommandLine -match 'graphhopper') } |
    ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
  Write-Host ("{0,-11} stopped" -f $n)
}

function Show-Status($pids) {
  $bad = 0
  foreach ($n in $Components.Keys) {
    $c = $Components[$n]
    $up = Test-Port $c.port
    $rss = if ($pids.ContainsKey($n) -and $up) { "$(Get-TreeRssMB $pids[$n]) MB" } else { '-' }
    if (-not $up -and $DefaultStart -contains $n) { $bad++ }
    Write-Host ("{0,-11} :{1,-5} {2}  rss {3,-8} budget {4}" -f $n, $c.port, $(if ($up) { 'UP  ' } else { 'DOWN' }), $rss, $c.ram)
  }
  & "$PSScriptRoot\besu-4node.ps1" status
  return $bad
}

$pids = Get-Pids
switch ($Action) {
  'start'   { foreach ($n in $(if ($Names) { $Names } else { $DefaultStart })) { Start-One $n $pids }; Save-Pids $pids }
  'stop'    { foreach ($n in $(if ($Names) { $Names } else { @($Components.Keys) + 'besu' })) { Stop-One $n $pids }; Save-Pids $pids }
  'restart' { foreach ($n in $Names) { Stop-One $n $pids; Start-Sleep 1; Start-One $n $pids }; Save-Pids $pids }
  'status'  { $b = Show-Status $pids; exit $(if ($b) { 1 } else { 0 }) }
}
