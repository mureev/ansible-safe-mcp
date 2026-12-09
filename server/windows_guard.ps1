# ansible-safe-mcp guard for Windows (Windows PowerShell 5.1). Lives in C:\ProgramData\asm-guard (SYSTEM and
# administrators only). Commit-confirmed: snapshot what a change will touch, register a one-time scheduled task (as
# SYSTEM, StartWhenAvailable, so a reboot or sleep inside the window still runs it) that restores the snapshot unless
# the change is confirmed in time.
#   -Action arm -Id ID -Seconds N -PathsB64 <base64 of a JSON list: registry keys (HKLM:\...) and files or folders>
#   -Action confirm [-Id ID]      keep the change: remove the task, drop the snapshot
#   -Action revert [-Why WHY]     restore now (the task runs: -Action revert -Why timeout)
#   -Action status
# Output: key=value lines.
param(
  [string]$Action = 'status',
  [string]$Id = '',
  [int]$Seconds = 0,
  [string]$PathsB64 = '',
  [string]$Why = 'manual'
)
$ErrorActionPreference = 'Stop'
$D = Join-Path $env:ProgramData 'asm-guard'
$Snap = Join-Path $D 'snap'
$Armed = Join-Path $D 'armed'
$Reverting = Join-Path $D 'reverting'
$TaskPath = '\ansible-safe\'
$TaskName = 'asm-guard-revert'

function Stamp { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Note([string]$t) { Set-Content -LiteralPath (Join-Path $D 'last') -Value $t -Encoding UTF8 }
function Log([string]$t) { Add-Content -LiteralPath (Join-Path $D 'guard.log') -Value ((Stamp) + ' ' + $t) -Encoding UTF8 }
function Last { $f = Join-Path $D 'last'; if (Test-Path -LiteralPath $f) { 'last=' + (Get-Content -LiteralPath $f -Raw).Trim() } }
function RegPath([string]$p) { ($p -replace '^(HKLM|HKCU|HKCR|HKU|HKCC):', '$1').TrimEnd('\') }
function IsReg([string]$p) { $p -match '^(HKLM|HKCU|HKCR|HKU|HKCC):?\\' }
# reg.exe writes "key not found" to stderr, and Windows PowerShell 5.1 turns native stderr into a terminating error
# under $ErrorActionPreference = 'Stop': run it with Continue and judge it by its exit code only.
function Reg {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { & reg.exe @args 2>&1 | Out-Null; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $old }
  return $code
}
function Unregister { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue }

switch ($Action) {
  'arm' {
    # One arm at a time on the device: two routes to the same PC must not build snapshots over each other.
    $Lock = New-Object -TypeName System.Threading.Mutex -ArgumentList $false, 'Global\ansible-safe-guard-arm'
    $held = $false
    try {
      try { $held = $Lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $held = $true }
      if (-not $held) { 'error=another arm is already in progress'; exit 3 }
      if ((Test-Path -LiteralPath $Armed) -or (Test-Path -LiteralPath $Reverting)) {
        'error=another change is armed here; confirm or revert it first'; exit 3
      }
      if ($Id -notmatch '^[A-Za-z0-9_.-]{1,64}$') { 'error=bad id'; exit 2 }
      if ($Seconds -lt 5 -or $Seconds -gt 86400) { 'error=seconds must be 5..86400'; exit 2 }
      $paths = @()
      if ($PathsB64) { $paths = @([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PathsB64)) | ConvertFrom-Json) }
      # Build the snapshot beside the live one and rename it into place: the revert task never sees a
      # half-written snapshot, and a crash leaves snap.new, not a snapshot that looks complete.
      $SnapNew = Join-Path $D 'snap.new'
      if (Test-Path -LiteralPath $SnapNew) { Remove-Item -LiteralPath $SnapNew -Recurse -Force }
      New-Item -ItemType Directory -Force $SnapNew | Out-Null
      $manifest = @()
      $i = 0
      foreach ($p in $paths) {
        $i++
        if (IsReg $p) {
          $rp = RegPath $p
          $file = 'reg' + $i + '.reg'
          if ((Reg query $rp) -eq 0) {
            if ((Reg export $rp (Join-Path $SnapNew $file) /y) -ne 0) { Remove-Item -LiteralPath $SnapNew -Recurse -Force; "error=could not export $rp"; exit 4 }
            $manifest += New-Object PSObject -Property @{ type = 'reg'; path = $rp; file = $file; present = $true }
          } else {
            $manifest += New-Object PSObject -Property @{ type = 'reg'; path = $rp; file = ''; present = $false }
          }
        } else {
          $full = [IO.Path]::GetFullPath($p)
          if ($full -match '^[A-Za-z]:\\?$' -or $full.StartsWith($D, [StringComparison]::OrdinalIgnoreCase)) {
            Remove-Item -LiteralPath $SnapNew -Recurse -Force; "error=refusing to snapshot $full"; exit 2
          }
          if (Test-Path -LiteralPath $full) {
            $dst = 'file' + $i
            Copy-Item -LiteralPath $full -Destination (Join-Path $SnapNew $dst) -Recurse -Force
            $manifest += New-Object PSObject -Property @{ type = 'file'; path = $full; file = $dst; present = $true }
          } else {
            $manifest += New-Object PSObject -Property @{ type = 'file'; path = $full; file = ''; present = $false }
          }
        }
      }
      ConvertTo-Json -InputObject @($manifest) -Depth 4 | Set-Content -LiteralPath (Join-Path $SnapNew 'manifest.json') -Encoding UTF8
      if (Test-Path -LiteralPath $Snap) { Remove-Item -LiteralPath $Snap -Recurse -Force }
      Rename-Item -LiteralPath $SnapNew -NewName 'snap'
      $deadline = (Get-Date).AddSeconds($Seconds)
      Set-Content -LiteralPath (Join-Path $D 'armed.new') -Value ($Id + ' ' + $deadline.ToUniversalTime().ToString('o')) -Encoding UTF8
      Move-Item -LiteralPath (Join-Path $D 'armed.new') -Destination $Armed -Force
      $ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
      $act = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $D 'guard.ps1') + '" -Action revert -Why timeout')
      $trig = New-ScheduledTaskTrigger -Once -At $deadline
      $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
      $who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
      try {
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $act -Trigger $trig -Settings $set -Principal $who -Force | Out-Null
      } catch {
        Remove-Item -LiteralPath $Armed -Force; Remove-Item -LiteralPath $Snap -Recurse -Force
        'error=could not register the revert task: ' + $_.Exception.Message; exit 5
      }
      if (-not (Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $Armed -Force; Remove-Item -LiteralPath $Snap -Recurse -Force
        'error=the revert task is not there after registering it'; exit 5
      }
      Log "armed $Id for ${Seconds}s"
      'state=armed'; "id=$Id"; 'deadline_iso=' + $deadline.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); 'backend=scheduled-task'
    } finally {
      if ($held) { [void]$Lock.ReleaseMutex() }
      $Lock.Dispose()
    }
  }
  'confirm' {
    # The same mutex as arm: a new arm must not rename its snapshot between this confirm's removes.
    $Lock = New-Object -TypeName System.Threading.Mutex -ArgumentList $false, 'Global\ansible-safe-guard-arm'
    $held = $false
    try { $held = $Lock.WaitOne(5000) } catch [System.Threading.AbandonedMutexException] { $held = $true }
    if (-not $held) { $Lock.Dispose(); 'error=another arm is in progress'; exit 3 }
    try {
      if (-not (Test-Path -LiteralPath $Armed)) {
        if (Test-Path -LiteralPath $Reverting) { 'error=too late: the host is reverting this change'; exit 5 }
        'state=idle'; Last; exit 0
      }
      $cur = ((Get-Content -LiteralPath $Armed -Raw).Trim() -split ' ')[0]
      if ($Id -and $Id -ne $cur) { "error=the armed change is $cur, not $Id"; exit 3 }
      Unregister
      Remove-Item -LiteralPath $Armed -Force
      if (Test-Path -LiteralPath $Snap) { Remove-Item -LiteralPath $Snap -Recurse -Force }
      Log "confirmed $cur"; Note ("confirmed " + (Stamp) + " $cur ")
      'state=confirmed'; "id=$cur"; Last
    } finally {
      [void]$Lock.ReleaseMutex()
      $Lock.Dispose()
    }
  }
  'revert' {
    if (-not (Test-Path -LiteralPath $Armed)) { 'state=idle'; Last; exit 0 }
    try { Rename-Item -LiteralPath $Armed -NewName 'reverting' } catch { 'state=idle'; Last; exit 0 }
    $cur = ((Get-Content -LiteralPath $Reverting -Raw).Trim() -split ' ')[0]
    $fail = @()
    $manifest = @(Get-Content -LiteralPath (Join-Path $Snap 'manifest.json') -Raw | ConvertFrom-Json)
    foreach ($e in $manifest) {
      try {
        # New snapshots record a name beside the manifest; older snapshots recorded an absolute path.
        $saved = $e.file
        if ($saved -and -not [IO.Path]::IsPathRooted($saved)) { $saved = Join-Path $Snap $saved }
        if ($e.type -eq 'reg') {
          if ((Reg query $e.path) -eq 0) { Reg delete $e.path /f | Out-Null }
          if ($e.present -and (Reg import $saved) -ne 0) { $fail += $e.path }
        } else {
          if (Test-Path -LiteralPath $e.path) { Remove-Item -LiteralPath $e.path -Recurse -Force }
          if ($e.present) { Copy-Item -LiteralPath $saved -Destination $e.path -Recurse -Force }
        }
      } catch { $fail += ($e.path + ': ' + $_.Exception.Message) }
    }
    if ($Why -ne 'timeout') { Unregister }
    if ($fail.Count) {
      Log "revert of $cur ($Why) had errors: $($fail -join '; ')"
      Note ("revert-failed " + (Stamp) + " $cur ($Why): snapshot kept in $Snap ")
      'state=revert-failed'; "id=$cur"; Last; exit 7
    }
    Remove-Item -LiteralPath $Reverting -Force
    Remove-Item -LiteralPath $Snap -Recurse -Force
    Log "reverted $cur ($Why)"; Note ("reverted " + (Stamp) + " $cur ($Why) ")
    'state=reverted'; "id=$cur"; Last
  }
  default {
    if (Test-Path -LiteralPath $Armed) {
      $a = (Get-Content -LiteralPath $Armed -Raw).Trim() -split ' '
      'state=armed'; 'id=' + $a[0]; 'deadline_iso=' + ([datetime]::Parse($a[1]).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
      $t = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
      'timer_alive=' + $(if ($t) { 'yes' } else { 'no' })
    } elseif (Test-Path -LiteralPath $Reverting) { 'state=reverting' } else { 'state=idle' }
    Last
  }
}
# Reached only when an action finished without its own exit: don't let a native program's last exit code (reg.exe
# "key not found" while probing) become the script's.
exit 0
