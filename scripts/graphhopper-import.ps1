<#
.SYNOPSIS
  Build GraphHopper's India car graph from the kept OSM extract data\raw\osm\india-latest.osm.pbf (one-off).
  Uses Temurin JDK 25 from infra\jdk25 and GraphHopper 11.1 from infra\graphhopper.

.USAGE
  scripts\graphhopper-import.ps1 [-Heap 3g] [-GraphDir D:\t\karna_graphhopper] [-Pbf <file>] [-Force]

.NOTES
  - The graph is written to -GraphDir (default store\graphhopper\graph-cache). Its location is recorded in
    store\graphhopper\LOCATION, which scripts\infra.ps1 reads to serve it. Use a second drive when C: is short.
  - MMAP data access keeps the graph off the heap during import and serving; the heap is still needed for the
    OSM way/node maps and CH preparation. The JVM runs at BelowNormal priority so it does not starve other
    processes on the shared 12 GB machine.
  - Fallback (plan 00 I1): pass -Pbf with a state/city extract (car profile for a few states) if India does not fit.
#>
[CmdletBinding()]
param([string] $Heap = '3g', [string] $GraphDir, [string] $Pbf, [switch] $Force)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_common.ps1')
$Root = $KarnaRoot
$Java = Join-Path $Root 'infra\jdk25\bin\java.exe'
$Jar = Join-Path $Root 'infra\graphhopper\graphhopper-web.jar'
if (-not $GraphDir) { $GraphDir = Join-Path $Root 'store\graphhopper\graph-cache' }
if (-not $Pbf) { $Pbf = Join-Path $Root 'data\raw\osm\india-latest.osm.pbf' }
$Pointer = Join-Path $Root 'store\graphhopper\LOCATION'
if (-not (Test-Path $Pbf)) { throw "missing $Pbf (download the India OSM extract first)" }
if ((Test-Path (Join-Path $GraphDir 'properties')) -and -not $Force) { Write-Host "graphhopper: graph already built in $GraphDir"; exit 0 }
if (Test-Path $GraphDir) { Remove-Item -Recurse -Force $GraphDir }
New-Item -ItemType Directory -Force (Split-Path $GraphDir), (Split-Path $Pointer) | Out-Null
$log = Join-Path $KarnaLogs 'graphhopper-import.log'
Write-Host "graphhopper: importing $Pbf (heap $Heap) -> $GraphDir; log $log"
$t0 = Get-Date
$javaArgs = @("-Xmx$Heap", '-Xms512m', '-XX:+UseG1GC', '-XX:+ExitOnOutOfMemoryError',
              "-Ddw.graphhopper.datareader.file=$Pbf", "-Ddw.graphhopper.graph.location=$GraphDir",
              '-jar', $Jar, 'import', (Join-Path $PSScriptRoot 'graphhopper.yml'))
$p = Start-Process -FilePath $Java -ArgumentList $javaArgs -WorkingDirectory $Root -NoNewWindow -PassThru `
  -RedirectStandardOutput $log -RedirectStandardError "$log.err"
try { $p.PriorityClass = 'BelowNormal' } catch { }
$peak = 0
while (-not $p.HasExited) {
  try { $p.Refresh(); $peak = [math]::Max($peak, $p.WorkingSet64) } catch { }
  Start-Sleep -Seconds 5
}
$code = $p.ExitCode
$mins = [math]::Round(((Get-Date) - $t0).TotalMinutes, 1)
$peakMB = [math]::Round($peak / 1MB)
if ($code -or -not (Test-Path (Join-Path $GraphDir 'properties'))) {
  throw "graphhopper import failed after $mins min (exit $code, peak RSS $peakMB MB); see $log"
}
Set-Content -Encoding ascii $Pointer $GraphDir
$size = [math]::Round(((Get-ChildItem $GraphDir -Recurse | Measure-Object Length -Sum).Sum) / 1MB)
Write-Host "graphhopper: graph built in $mins min, peak RSS $peakMB MB, $size MB on disk at $GraphDir"
