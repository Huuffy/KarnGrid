<#
.SYNOPSIS
  Project Karna: download and unpack the native infrastructure into infra\<name>\ (WP-I1).
  Idempotent: a component whose marker file exists is skipped. No Docker, no admin.

.USAGE
  powershell -ExecutionPolicy Bypass -File scripts\install-infra.ps1            # everything
  powershell -ExecutionPolicy Bypass -File scripts\install-infra.ps1 besu jdk25 # selected components
  powershell -ExecutionPolicy Bypass -File scripts\install-infra.ps1 -Force nats

.NOTES
  Versions are pinned below. Checksums: verified against the vendor-published file where one exists
  (Besu .sha256, Temurin .sha256.txt, Foundry .sha256, NATS SHA256SUMS, Caddy SHA-512 checksums.txt).
  Where the vendor publishes none (Qdrant, mkcert, Mosquitto, redis-windows, GraphHopper, 7-Zip) the SHA-256
  recorded on first install (31 Oct 2026) is pinned here, so later downloads are verified against it.

  Redis-compatible store: Memurai Developer ships only as an MSI that needs admin, and it shuts itself down
  every 10 days. We use the redis-windows/redis-windows MSYS2 build of Redis 8.10.3 (zip, no admin, no
  auto-shutdown; same RESP API, so switching to Memurai is only a URL change). The Memurai command for an
  admin user is printed at the end for completeness.
#>
[CmdletBinding()]
param(
  [Parameter(ValueFromRemainingArguments = $true)] [string[]] $Only,
  [switch] $Force
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'   # Invoke-WebRequest is ~10x slower with the progress bar in PS 5.1
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Root  = Split-Path -Parent $PSScriptRoot
$Infra = Join-Path $Root 'infra'
$Dl    = Join-Path $Infra '_dl'
New-Item -ItemType Directory -Force $Infra, $Dl | Out-Null
if (-not (Test-Path (Join-Path $Infra '.gitignore'))) { Set-Content -Encoding ascii (Join-Path $Infra '.gitignore') '*' }
$Tar = Join-Path $env:SystemRoot 'System32\tar.exe'   # bsdtar: unpacks zip and tar.gz quickly

# name, version, url, checksum source ('url:<sha url>' | 'sha256:<hex>' | 'sha512file:<url>' | 'sums:<url>'),
# kind (zip|exe|nsis|jar), strip (top-level folders to drop), marker (file that proves the install)
$Components = [ordered]@{
  '7zip'      = @{ ver='23.01'; url='https://www.7-zip.org/a/7zr.exe'; kind='exe'; file='7zr.exe'
                   sum='sha256:pin'; marker='7zr.exe' }
  'jdk25'     = @{ ver='25.0.5+8'; url='https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5%2B8/OpenJDK25U-jdk_x64_windows_hotspot_25.0.5_8.zip'
                   sum='url:https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5%2B8/OpenJDK25U-jdk_x64_windows_hotspot_25.0.5_8.zip.sha256.txt'
                   kind='zip'; strip=1; marker='bin\java.exe' }
  'besu'      = @{ ver='26.10.2'; url='https://github.com/besu-eth/besu/releases/download/26.10.2/besu-26.10.2.zip'
                   sum='url:https://github.com/besu-eth/besu/releases/download/26.10.2/besu-26.10.2.zip.sha256'
                   kind='zip'; strip=1; marker='bin\besu.bat' }
  'foundry'   = @{ ver='1.8.7'; url='https://github.com/foundry-rs/foundry/releases/download/v1.8.7/foundry_v1.8.7_win32_amd64.zip'
                   sum='url:https://github.com/foundry-rs/foundry/releases/download/v1.8.7/foundry_v1.8.7_win32_amd64.sha256'
                   kind='zip'; strip=0; marker='forge.exe' }
  'nats'      = @{ ver='2.15.2'; url='https://github.com/nats-io/nats-server/releases/download/v2.15.2/nats-server-v2.15.2-windows-amd64.zip'
                   sum='sums:https://github.com/nats-io/nats-server/releases/download/v2.15.2/SHA256SUMS'
                   kind='zip'; strip=1; marker='nats-server.exe' }
  'caddy'     = @{ ver='2.11.7'; url='https://github.com/caddyserver/caddy/releases/download/v2.11.7/caddy_2.11.7_windows_amd64.zip'
                   sum='sha512file:https://github.com/caddyserver/caddy/releases/download/v2.11.7/caddy_2.11.7_checksums.txt'
                   kind='zip'; strip=0; marker='caddy.exe' }
  'qdrant'    = @{ ver='1.20.0'; url='https://github.com/qdrant/qdrant/releases/download/v1.20.0/qdrant-x86_64-pc-windows-msvc.zip'
                   sum='sha256:pin'; kind='zip'; strip=0; marker='qdrant.exe' }
  'mkcert'    = @{ ver='1.4.4'; url='https://github.com/FiloSottile/mkcert/releases/download/v1.4.4/mkcert-v1.4.4-windows-amd64.exe'
                   sum='sha256:pin'; kind='exe'; file='mkcert.exe'; marker='mkcert.exe' }
  'redis'     = @{ ver='8.10.3'; url='https://github.com/redis-windows/redis-windows/releases/download/8.10.3/Redis-8.10.3-Windows-x64-msys2.zip'
                   sum='sha256:pin'; kind='zip'; strip=1; marker='redis-server.exe' }
  'mosquitto' = @{ ver='2.1.2'; url='https://mosquitto.org/files/binary/win64/mosquitto-2.1.2-install-windows-x64.exe'
                   sum='sha256:pin'; kind='nsis'; marker='mosquitto.exe' }
  'graphhopper' = @{ ver='11.1'; url='https://github.com/graphhopper/graphhopper/releases/download/11.1/graphhopper-web-11.1.jar'
                   sum='sha256:pin'; kind='exe'; file='graphhopper-web.jar'; marker='graphhopper-web.jar' }
}

# SHA-256 pins for downloads without a vendor checksum (trust-on-first-use, recorded 31 Oct 2026).
$Pins = @{}
$PinFile = Join-Path $PSScriptRoot 'infra-pins.json'
if (Test-Path $PinFile) { (Get-Content $PinFile -Raw | ConvertFrom-Json).PSObject.Properties | ForEach-Object { $Pins[$_.Name] = $_.Value } }

function Get-Text([string]$url) { $wc = New-Object Net.WebClient; try { return $wc.DownloadString($url) } finally { $wc.Dispose() } }

function Test-Checksum([string]$name, [hashtable]$c, [string]$file) {
  $leaf = Split-Path $c.url -Leaf
  $kind, $src = $c.sum -split ':', 2
  switch ($kind) {
    'url' {
      $want = ((Get-Text $src).Trim() -split '\s+')[0].ToLower()
      $got = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    }
    'sums' {
      $line = (Get-Text $src) -split "`n" | Where-Object { $_ -match [regex]::Escape($leaf) } | Select-Object -First 1
      $want = ($line.Trim() -split '\s+')[0].ToLower()
      $got = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
    }
    'sha512file' {
      $line = (Get-Text $src) -split "`n" | Where-Object { $_ -match [regex]::Escape($leaf) } | Select-Object -First 1
      $want = ($line.Trim() -split '\s+')[0].ToLower()
      $got = (Get-FileHash $file -Algorithm SHA512).Hash.ToLower()
    }
    'sha256' {
      $got = (Get-FileHash $file -Algorithm SHA256).Hash.ToLower()
      $key = "$name@$($c.ver)"
      if (-not $Pins.ContainsKey($key)) {
        Write-Host "  [pin] no vendor checksum; pinning $key = $got"
        $Pins[$key] = $got
        ($Pins | ConvertTo-Json) | Set-Content -Encoding utf8 $PinFile
        return
      }
      $want = $Pins[$key]
    }
  }
  if ($want -ne $got) { throw "$name checksum mismatch: want $want got $got" }
  Write-Host "  checksum ok ($kind)"
}

function Install-Component([string]$name, [hashtable]$c) {
  $dest = Join-Path $Infra $name
  if ((Test-Path (Join-Path $dest $c.marker)) -and -not $Force) { Write-Host "$name $($c.ver): present"; return }
  Write-Host "$name $($c.ver): downloading $($c.url)"
  $file = Join-Path $Dl (Split-Path $c.url -Leaf).Replace('%2B', '+')
  if (-not (Test-Path $file) -or $Force) {
    Invoke-WebRequest -UseBasicParsing -Uri $c.url -OutFile "$file.part"
    Move-Item -Force "$file.part" $file
  }
  Test-Checksum $name $c $file
  if (Test-Path $dest) { Remove-Item -Recurse -Force $dest }
  New-Item -ItemType Directory -Force $dest | Out-Null
  switch ($c.kind) {
    'zip' {
      $tarArgs = @('-xf', $file, '-C', $dest)
      if ($c.strip) { $tarArgs += "--strip-components=$($c.strip)" }
      & $Tar @tarArgs
      if ($LASTEXITCODE) { throw "$name unpack failed" }
    }
    'exe' { Copy-Item $file (Join-Path $dest $c.file) }
    'nsis' {
      # The Mosquitto installer is NSIS and asks for elevation; 7-Zip unpacks its payload without running it.
      $sevenZ = Ensure-7z
      & $sevenZ x -y "-o$dest" $file | Out-Null
      if ($LASTEXITCODE) { throw "$name unpack failed" }
      Remove-Item -Recurse -Force (Join-Path $dest '$PLUGINSDIR') -ErrorAction SilentlyContinue
      Remove-Item -Force (Join-Path $dest 'Uninstall.exe') -ErrorAction SilentlyContinue
    }
  }
  if (-not (Test-Path (Join-Path $dest $c.marker))) { throw "$name installed but $($c.marker) is missing" }
  Set-Content -Encoding ascii (Join-Path $dest 'KARNA_VERSION') $c.ver
  Write-Host "$name $($c.ver): installed in $dest"
}

function Ensure-7z {
  # 7zr.exe only reads .7z; the full 7z.exe (which reads NSIS) is unpacked from the official 7-Zip installer.
  $full = Join-Path $Infra '7zip\full\7z.exe'
  if (Test-Path $full) { return $full }
  Install-Component '7zip' $Components['7zip']
  $inst = Join-Path $Dl '7z2301-x64.exe'
  if (-not (Test-Path $inst)) { Invoke-WebRequest -UseBasicParsing -Uri 'https://www.7-zip.org/a/7z2301-x64.exe' -OutFile $inst }
  $c = @{ ver='23.01'; url='https://www.7-zip.org/a/7z2301-x64.exe'; sum='sha256:pin' }
  Test-Checksum '7zip-x64' $c $inst
  & (Join-Path $Infra '7zip\7zr.exe') x -y "-o$(Join-Path $Infra '7zip\full')" $inst | Out-Null
  return $full
}

$selected = if ($Only) { $Only } else { $Components.Keys | Where-Object { $_ -ne '7zip' } }
$failed = @()
foreach ($n in $selected) {
  if (-not $Components.Contains($n)) { Write-Warning "unknown component $n"; continue }
  try { Install-Component $n $Components[$n] } catch { Write-Warning "$n FAILED: $_"; $failed += $n }
}

# Runtime folders (git-ignored under store/)
foreach ($d in 'store\nats', 'store\qdrant', 'store\redis', 'store\mosquitto', 'store\besu', 'store\run\logs', 'store\certs', 'store\graphhopper') {
  New-Item -ItemType Directory -Force (Join-Path $Root $d) | Out-Null
}

Write-Host ''
Write-Host 'Admin-only alternative (not run): Memurai Developer 8.2.0 MSI'
Write-Host '  msiexec /i https://download.memurai.com/Memurai-Developer/8.2.0/Memurai-for-Redis-v8.2.0.msi /qn'
Write-Host 'Next: scripts\certs.ps1 (mkcert CA + leaf certs), scripts\graphhopper-import.ps1, scripts\infra.ps1 start'
if ($failed) { Write-Warning "failed: $($failed -join ', ')"; exit 1 }
exit 0
