# Shared helpers for Karna's native-process scripts (dot-sourced). Processes are created through WMI
# (Win32_Process.Create) so they are fully detached: they do not inherit the caller's console or pipes, keep
# running after the script exits, and log to store\run\logs\<name>.log.

$KarnaRoot = Split-Path -Parent $PSScriptRoot
$KarnaLogs = Join-Path $KarnaRoot 'store\run\logs'

function Start-Detached {
  param([string]$Name, [string]$Exe, [string[]]$ArgList = @(), [hashtable]$EnvVars = @{}, [string]$Cwd = $KarnaRoot)
  New-Item -ItemType Directory -Force $KarnaLogs | Out-Null
  $log = Join-Path $KarnaLogs "$Name.log"
  $quoted = ($ArgList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }) -join ' '
  $sets = ($EnvVars.GetEnumerator() | ForEach-Object { "set `"$($_.Key)=$($_.Value)`"&& " }) -join ''
  $cmd = "cmd.exe /d /c `"$sets`"$Exe`" $quoted >> `"$log`" 2>&1`""
  $r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{ CommandLine = $cmd; CurrentDirectory = $Cwd }
  if ($r.ReturnValue -ne 0) { throw "failed to start $Name (WMI code $($r.ReturnValue))" }
  return [int]$r.ProcessId
}

function Stop-Tree([int]$ProcessId) {
  if ($ProcessId -and (Get-Process -Id $ProcessId -ErrorAction SilentlyContinue)) {
    & taskkill.exe /PID $ProcessId /T /F 2>$null | Out-Null
  }
}

function Test-Port([int]$Port, [string]$HostName = '127.0.0.1') {
  $c = New-Object Net.Sockets.TcpClient
  try { $iar = $c.BeginConnect($HostName, $Port, $null, $null); return ($iar.AsyncWaitHandle.WaitOne(300) -and $c.Connected) }
  catch { return $false } finally { $c.Close() }
}

function Get-TreeRssMB([int]$ProcessId) {
  $all = Get-CimInstance Win32_Process
  $ids = @($ProcessId); $frontier = @($ProcessId)
  while ($frontier.Count) {
    $kids = @($all | Where-Object { $frontier -contains $_.ParentProcessId } | ForEach-Object { [int]$_.ProcessId })
    $ids += $kids; $frontier = $kids
  }
  $sum = 0
  foreach ($i in $ids) { $p = Get-Process -Id $i -ErrorAction SilentlyContinue; if ($p) { $sum += $p.WorkingSet64 } }
  return [math]::Round($sum / 1MB)
}
