<#
.SYNOPSIS
  Project Karna local TLS: a project-local mkcert CA in store\certs\ca and leaf certificates.
  - store\certs\karna-local.pem / karna-local-key.pem   server cert for localhost, 127.0.0.1, ::1 (Caddy :8443, Mosquitto :8883)
  - store\certs\gateway-client.pem / -key.pem           client cert for the gateway -> identity mTLS showcase
  - store\certs\ca\rootCA.pem                            CA certificate (clients pass it as cafile)

.USAGE
  scripts\certs.ps1            # create (idempotent)
  scripts\certs.ps1 -Force     # re-issue leaf certificates
  scripts\certs.ps1 -Trust     # also add the CA to the CURRENT USER's trust store (Windows shows a confirmation
                               # dialog; no admin needed). Needed only so browsers trust https://localhost:8443.
#>
[CmdletBinding()]
param([switch] $Force, [switch] $Trust)
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
$Mk = Join-Path $Root 'infra\mkcert\mkcert.exe'
if (-not (Test-Path $Mk)) { throw 'mkcert missing: run scripts\install-infra.ps1 mkcert' }
$Certs = Join-Path $Root 'store\certs'
$env:CAROOT = Join-Path $Certs 'ca'
New-Item -ItemType Directory -Force $env:CAROOT | Out-Null

function Issue([string]$name, [string[]]$extra, [string[]]$hosts) {
  $cert = Join-Path $Certs "$name.pem"
  if ((Test-Path $cert) -and -not $Force) { Write-Host "certs: $name present"; return }
  $ErrorActionPreference = 'Continue'      # mkcert reports progress on stderr; PS 5.1 would treat it as an error
  & $Mk @extra -cert-file $cert -key-file (Join-Path $Certs "$name-key.pem") @hosts 2>$null | Out-Null
  $code = $LASTEXITCODE
  $ErrorActionPreference = 'Stop'
  if ($code -or -not (Test-Path $cert)) { throw "mkcert failed for $name" }
  Write-Host "certs: issued $name ($($hosts -join ', '))"
}

# mkcert creates the CA on first use (rootCA.pem + rootCA-key.pem in CAROOT); the CA key never leaves store\.
Issue 'karna-local' @() @('localhost', '127.0.0.1', '::1')
Issue 'gateway-client' @('-client') @('karna-gateway')
if ($Trust) { & $Mk -install }
Write-Host "certs: CA $(Join-Path $env:CAROOT 'rootCA.pem')"
