<#
.SYNOPSIS
  Project Karna ledger: 4-validator Hyperledger Besu QBFT network on native Windows.

.USAGE
  scripts\besu-4node.ps1 init            # generate node keys + genesis into store\besu (once; -Force regenerates = new chain)
  scripts\besu-4node.ps1 start [-Heap 448m] [-Nodes NLDC,CERTIN]
  scripts\besu-4node.ps1 stop  [-Nodes RLDC-SR]     # fault test: stop 1 validator -> blocks continue; 2 -> halt
  scripts\besu-4node.ps1 status
  scripts\besu-4node.ps1 wipe -Nodes NLDC           # T3: delete one node's chain data; on start it re-syncs from peers

.NOTES
  chainId 202611, zero base fee + min gas price 0 (no coin), 2 s blocks, no pragueTime, RPC and P2P on 127.0.0.1
  only, discovery off (static peers). JDK: infra\jdk25 (Temurin 25) set only for these processes.
  Node keys are secrets and live in store\besu (git-ignored).
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)] [ValidateSet('init', 'start', 'stop', 'status', 'wipe')] [string] $Action = 'status',
  [string] $Heap = '448m',
  [string[]] $Nodes,
  [switch] $Force
)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_common.ps1')
$Root    = Split-Path -Parent $PSScriptRoot
$Besu    = Join-Path $Root 'infra\besu\bin\besu.bat'
$Jdk     = Join-Path $Root 'infra\jdk25'
$Store   = Join-Path $Root 'store\besu'
$Logs    = Join-Path $Root 'store\run\logs'
$PidFile = Join-Path $Root 'store\run\besu.json'
$Orgs = @(
  @{ org = 'NLDC';    rpc = 8545; p2p = 30303 },
  @{ org = 'RLDC-WR'; rpc = 8546; p2p = 30304 },
  @{ org = 'RLDC-SR'; rpc = 8547; p2p = 30305 },
  @{ org = 'CERT-IN'; rpc = 8548; p2p = 30306 }
)
function Selected {
  if (-not $Nodes) { return $Orgs }
  $want = @($Nodes | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpper() -replace '-', '' })
  $Orgs | Where-Object { $want -contains ($_.org -replace '-', '') }
}

function Invoke-Rpc([int]$port, [string]$method, $params = @()) {
  $body = @{ jsonrpc = '2.0'; id = 1; method = $method; params = $params } | ConvertTo-Json -Compress
  try { (Invoke-RestMethod -Uri "http://127.0.0.1:$port" -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 2).result }
  catch { $null }
}

function Init {
  if ((Test-Path (Join-Path $Store 'genesis.json')) -and -not $Force) { Write-Host 'besu: already initialised'; return }
  if (Test-Path $Store) { Remove-Item -Recurse -Force $Store }
  New-Item -ItemType Directory -Force $Store | Out-Null
  $env:JAVA_HOME = $Jdk
  $gen = Join-Path $Store '_generated'
  & $Besu operator generate-blockchain-config "--config-file=$(Join-Path $Root 'config\besu\qbft-config.json')" "--to=$gen" '--private-key-file-name=key' '--public-key-file-name=key.pub' | Out-Null
  if ($LASTEXITCODE) { throw 'generate-blockchain-config failed' }
  Copy-Item (Join-Path $gen 'genesis.json') (Join-Path $Store 'genesis.json')
  $keyDirs = Get-ChildItem (Join-Path $gen 'keys') -Directory | Sort-Object Name
  $map = @()
  $static = @()
  for ($i = 0; $i -lt 4; $i++) {
    $o = $Orgs[$i]
    $nd = Join-Path $Store $o.org
    New-Item -ItemType Directory -Force (Join-Path $nd 'data') | Out-Null
    Copy-Item (Join-Path $keyDirs[$i].FullName 'key') (Join-Path $nd 'data\key')
    $pub = (Get-Content (Join-Path $keyDirs[$i].FullName 'key.pub') -Raw).Trim() -replace '^0x', ''
    $static += "enode://$pub@127.0.0.1:$($o.p2p)"
    $map += [ordered]@{ org = $o.org; address = $keyDirs[$i].Name; rpc = $o.rpc; p2p = $o.p2p; enode = "enode://$pub@127.0.0.1:$($o.p2p)" }
  }
  ($static | ConvertTo-Json) | Set-Content -Encoding ascii (Join-Path $Store 'static-nodes.json')
  ($map | ConvertTo-Json) | Set-Content -Encoding ascii (Join-Path $Store 'nodes.json')
  Remove-Item -Recurse -Force $gen
  Write-Host "besu: genesis + 4 validator keys in $Store"
  $map | ForEach-Object { Write-Host ("  {0,-8} {1}  rpc :{2}  p2p :{3}" -f $_.org, $_.address, $_.rpc, $_.p2p) }
}

function Get-Pids { if (Test-Path $PidFile) { $h = @{}; (Get-Content $PidFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $h[$_.Name] = [int]$_.Value }; $h } else { @{} } }
function Save-Pids($h) { New-Item -ItemType Directory -Force (Split-Path $PidFile) | Out-Null; ($h | ConvertTo-Json) | Set-Content -Encoding ascii $PidFile }
function Find-Java([string]$org) {
  $dp = (Join-Path $Store "$org\data")
  Get-CimInstance Win32_Process -Filter "Name='java.exe'" | Where-Object { $_.CommandLine -and $_.CommandLine.Contains($dp) }
}

function Start-Nodes {
  if (-not (Test-Path (Join-Path $Store 'genesis.json'))) { Init }
  New-Item -ItemType Directory -Force $Logs | Out-Null
  $pids = Get-Pids
  foreach ($o in Selected) {
    $existing = Find-Java $o.org
    if ($existing) { Write-Host "besu $($o.org): already running (pid $($existing.ProcessId))"; $pids[$o.org] = $existing.ProcessId; continue }
    $nd = Join-Path $Store $o.org
    $nodeArgs = @(
      "--data-path=$nd\data", "--genesis-file=$Store\genesis.json", "--static-nodes-file=$Store\static-nodes.json",
      '--discovery-enabled=false', '--nat-method=NONE', '--p2p-host=127.0.0.1', "--p2p-port=$($o.p2p)",
      '--rpc-http-enabled', '--rpc-http-host=127.0.0.1', "--rpc-http-port=$($o.rpc)",
      '--rpc-http-api=ETH,NET,QBFT,WEB3,TXPOOL,ADMIN', '--host-allowlist=localhost,127.0.0.1',
      '--rpc-http-cors-origins=none', '--min-gas-price=0', '--tx-pool-min-gas-price=0', '--profile=ENTERPRISE',
      '--metrics-enabled=false', '--sync-mode=FULL', '--logging=INFO', '--revert-reason-enabled=true'
    )
    $envVars = @{ JAVA_HOME = $Jdk; BESU_OPTS = "-Xmx$Heap -XX:MaxMetaspaceSize=160m -XX:+UseG1GC -XX:MaxDirectMemorySize=128m" }
    $launcher = Start-Detached -Name "besu-$($o.org)" -Exe $Besu -ArgList $nodeArgs -EnvVars $envVars
    $pids[$o.org] = $launcher
    Write-Host "besu $($o.org): started (launcher pid $launcher) rpc 127.0.0.1:$($o.rpc) heap $Heap"
  }
  Save-Pids $pids
}

function Stop-Nodes {
  $pids = Get-Pids
  foreach ($o in Selected) {
    $procs = @(Find-Java $o.org)
    foreach ($j in $procs) { Stop-Process -Id $j.ProcessId -Force -ErrorAction SilentlyContinue }
    if ($pids.ContainsKey($o.org)) { Stop-Process -Id $pids[$o.org] -Force -ErrorAction SilentlyContinue; $pids.Remove($o.org) }
    Write-Host "besu $($o.org): stopped"
  }
  Save-Pids $pids
}

function Show-Status {
  $total = 0
  foreach ($o in $Orgs) {
    $h = Invoke-Rpc $o.rpc 'eth_blockNumber'
    $peers = Invoke-Rpc $o.rpc 'net_peerCount'
    $j = @(Find-Java $o.org)
    $mb = 0; foreach ($p in $j) { $mb += [math]::Round((Get-Process -Id $p.ProcessId).WorkingSet64 / 1MB) }
    $total += $mb
    if ($h) { Write-Host ("besu {0,-8} UP    block {1,7}  peers {2}  rss {3} MB" -f $o.org, [Convert]::ToInt64($h, 16), [Convert]::ToInt32($peers, 16), $mb) }
    else { Write-Host ("besu {0,-8} DOWN" -f $o.org) }
  }
  Write-Host "besu total RSS: $total MB"
}

switch ($Action) {
  'init'   { Init }
  'start'  { Start-Nodes }
  'stop'   { Stop-Nodes }
  'status' { Show-Status }
  'wipe'   {
    if (-not $Nodes) { throw 'wipe needs -Nodes <org>' }
    Stop-Nodes
    foreach ($o in Selected) { Get-ChildItem (Join-Path $Store "$($o.org)\data") -Exclude 'key' | Remove-Item -Recurse -Force; Write-Host "besu $($o.org): chain data wiped (key kept)" }
  }
}
