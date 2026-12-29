# ansible-safe-mcp guard for Windows (Windows PowerShell 5.1). Lives in C:\ProgramData\asm-guard (SYSTEM and
# administrators only). Commit-confirmed: snapshot what a change will touch, register a one-time scheduled task (as
# SYSTEM, StartWhenAvailable, so a reboot or sleep inside the window still runs it) that restores the snapshot unless
# the change is confirmed in time.
#   -Action arm -Id ID -Seconds N -PathsB64 <base64 of a JSON list: registry keys (HKLM:\...) and files or folders>
#   -Action confirm -Id ID        keep the change: remove the task, drop the snapshot
#   -Action revert -Id ID [-Why WHY]   restore only this job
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
$Committed = Join-Path $D 'committed'
$TaskPath = '\ansible-safe\'
$TaskName = 'asm-guard-revert'

function Stamp { (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
function Note([string]$t) { Set-Content -LiteralPath (Join-Path $D 'last') -Value $t -Encoding UTF8 }
function Log([string]$t) { Add-Content -LiteralPath (Join-Path $D 'guard.log') -Value ((Stamp) + ' ' + $t) -Encoding UTF8 }
function Last { $f = Join-Path $D 'last'; if (Test-Path -LiteralPath $f) { 'last=' + (Get-Content -LiteralPath $f -Raw).Trim() } }
function RegPath([string]$p) { ($p -replace '^(HKLM|HKCU|HKCR|HKU|HKCC):', '$1').TrimEnd('\') }
function IsReg([string]$p) { $p -match '^(HKLM|HKCU|HKCR|HKU|HKCC):?\\' }
function RegExists([string]$path) {
  $root, $key = $path -split '\\', 2
  $hives = @{HKLM='HKEY_LOCAL_MACHINE'; HKU='HKEY_USERS'; HKCC='HKEY_CURRENT_CONFIG'}
  if (-not $hives[$root] -or -not $key) { throw 'invalid registry path' }
  Test-Path -LiteralPath ('Registry::' + $hives[$root] + '\' + $key) -ErrorAction Stop
}
# reg.exe writes "key not found" to stderr, and Windows PowerShell 5.1 turns native stderr into a terminating error
# under $ErrorActionPreference = 'Stop': run it with Continue and judge it by its exit code only.
function Reg {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { & reg.exe @args 2>&1 | Out-Null; $code = $LASTEXITCODE } finally { $ErrorActionPreference = $old }
  return $code
}
function Unregister { Unregister-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue }
function TimerReady($job, $deadline) {
  $task = Get-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
  $ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  if (-not $task -or $task.State -ne 'Ready' -or @($task.Actions).Count -ne 1 -or
      $task.Settings.StartWhenAvailable -ne $true -or
      $task.Actions[0].Execute -ne $ps -or $task.Actions[0].Arguments -cne (TimerArgs $job) -or
      @($task.Triggers).Count -ne 1 -or $task.Triggers[0].Enabled -ne $true) { return $false }
  # The scheduler can return a localized account name instead of the SYSTEM SID.
  if ($task.Principal.UserId -ne 'S-1-5-18') {
    $account = [Security.Principal.NTAccount]::new($task.Principal.UserId)
    if ($account.Translate([Security.Principal.SecurityIdentifier]).Value -ne 'S-1-5-18') { return $false }
  }
  $info = Get-ScheduledTaskInfo -TaskPath $TaskPath -TaskName $TaskName -ErrorAction SilentlyContinue
  if (-not $info -or -not $info.NextRunTime) { return $false }
  $next = $info.NextRunTime.ToUniversalTime()
  return ($next -gt [datetime]::UtcNow -and [math]::Abs(($next - $deadline.ToUniversalTime()).TotalSeconds) -le 1)
}
function TimerArgs($job) {
  return '-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + (Join-Path $D 'guard.ps1') + '" -Action revert -Why timeout -Id "' + $job + '"'
}

switch ($Action) {
  'arm' {
    # One arm at a time on the device: two routes to the same PC must not build snapshots over each other.
    $Lock = New-Object -TypeName System.Threading.Mutex -ArgumentList $false, 'Global\ansible-safe-guard-arm'
    $held = $false
    try {
      try { $held = $Lock.WaitOne(0) } catch [System.Threading.AbandonedMutexException] { $held = $true }
      if (-not $held) { 'error=another arm is already in progress'; exit 3 }
      if ((Test-Path -LiteralPath $Armed) -or (Test-Path -LiteralPath $Reverting) -or (Test-Path -LiteralPath $Committed)) {
        'error=another change is armed here; confirm or revert it first'; exit 3
      }
      if ($Id -notmatch '^[A-Za-z0-9_.-]{1,64}$') { 'error=bad id'; exit 2 }
      if ($Seconds -lt 5 -or $Seconds -gt 86400) { 'error=seconds must be 5..86400'; exit 2 }
      $paths = @()
      if ($PathsB64) {
        $decoded = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PathsB64)) | ConvertFrom-Json
        $paths = @($decoded)
      }
      # The timer runs under SYSTEM, not the interactive change account.
      foreach ($p in $paths) {
        if ($p -match '^(HKCU|HKCR):?\\') { 'error=registry hive depends on caller'; exit 2 }
      }
      # Build the snapshot beside the live one and rename it into place: the revert task never sees a
      # half-written snapshot, and a crash leaves snap.new, not a snapshot that looks complete.
      $SnapNew = Join-Path $D 'snap.new'
      if (Test-Path -LiteralPath $SnapNew) { Remove-Item -LiteralPath $SnapNew -Recurse -Force }
      New-Item -ItemType Directory -Force $SnapNew | Out-Null
      # The status reader can traverse the parent. Never inherit its read grant on snapshots.
      & icacls.exe $SnapNew /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
      if ($LASTEXITCODE -ne 0) { 'error=cannot protect snapshot'; exit 5 }
      $manifest = @()
      $i = 0
      foreach ($p in $paths) {
        $i++
        if (IsReg $p) {
          $rp = RegPath $p
          $file = 'reg' + $i + '.reg'
          if (RegExists $rp) {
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
      $ps = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
      $arguments = TimerArgs $Id
      $act = New-ScheduledTaskAction -Execute $ps -Argument $arguments
      $trig = New-ScheduledTaskTrigger -Once -At $deadline
      $set = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
      $who = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
      try {
        Register-ScheduledTask -TaskPath $TaskPath -TaskName $TaskName -Action $act -Trigger $trig -Settings $set -Principal $who -Force | Out-Null
        if (-not (TimerReady $Id $deadline)) { throw 'cannot verify scheduled rollback' }
        # A queued timeout waits for this mutex. Only a verified task may claim the snapshot.
        [IO.File]::Move((Join-Path $D 'armed.new'), $Armed)
      } catch {
        Unregister
        Remove-Item -LiteralPath (Join-Path $D 'armed.new') -Force
        Remove-Item -LiteralPath $Snap -Recurse -Force
        'error=' + $_.Exception.Message; exit 5
      }
      Log "armed $Id for ${Seconds}s"
      'state=armed'; "id=$Id"; 'deadline_iso=' + $deadline.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); 'backend=scheduled-task'; 'timer_alive=yes'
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
      $cleanup = Test-Path -LiteralPath $Committed
      if ($cleanup -and (Test-Path -LiteralPath $Armed)) { 'error=ambiguous guard state'; exit 3 }
      if (Test-Path -LiteralPath $Reverting) { 'error=too late: the host is reverting this change'; exit 5 }
      $marker = if ($cleanup) { $Committed } else { $Armed }
      if (-not (Test-Path -LiteralPath $marker)) { 'state=idle'; Last; exit 0 }
      $record = (Get-Content -LiteralPath $marker -Raw).Trim() -split ' '
      $cur = $record[0]
      if (-not $Id -or $Id -cne $cur) { 'error=wrong change id'; exit 3 }
      if (-not $cleanup) {
        $limit = [datetime]::Parse($record[1]).ToUniversalTime()
        if ([datetime]::UtcNow -ge $limit) { 'error=window expired'; exit 5 }
        if (-not (TimerReady $Id $limit)) { 'error=rollback task not ready'; exit 5 }
        if ([datetime]::UtcNow -ge $limit) { 'error=window expired'; exit 5 }
        # The decision under the mutex precedes any slow scheduler cleanup.
        [IO.File]::Move($Armed, $Committed)
      }
      Unregister
      $remaining = Get-ScheduledTask -ErrorAction Stop | Where-Object {
        $_.TaskPath -eq $TaskPath -and $_.TaskName -eq $TaskName
      }
      if ($remaining) { 'error=committed but timer cleanup incomplete'; exit 5 }
      Log "confirmed $cur"; Note ("confirmed " + (Stamp) + " $cur ")
      if (Test-Path -LiteralPath $Snap) { Remove-Item -LiteralPath $Snap -Recurse -Force }
      Remove-Item -LiteralPath $Committed -Force
      if ($cleanup) { 'state=already-committed'; "id=$cur"; Last; exit 0 }
      'state=confirmed'; "id=$cur"; Last
    } finally {
      [void]$Lock.ReleaseMutex()
      $Lock.Dispose()
    }
  }
  'revert' {
    # Keep the mutex throughout restoration so a retry cannot race the first copy.
    $Lock = New-Object -TypeName System.Threading.Mutex -ArgumentList $false, 'Global\ansible-safe-guard-arm'
    $held = $false
    try {
      try { $held = $Lock.WaitOne() } catch [System.Threading.AbandonedMutexException] { $held = $true }
      if (Test-Path -LiteralPath $Committed) { 'error=change already committed'; exit 5 }
      $record = $Armed
      if (Test-Path -LiteralPath $Reverting) {
        if (Test-Path -LiteralPath $Armed) { 'error=ambiguous guard state'; exit 3 }
        $record = $Reverting
      }
      if (-not (Test-Path -LiteralPath $record)) { 'state=idle'; Last; exit 0 }
      $cur = ((Get-Content -LiteralPath $record -Raw).Trim() -split ' ')[0]
      if (-not $Id -or $Id -cne $cur) { 'error=wrong change id'; exit 3 }
      if ($record -eq $Armed) { Rename-Item -LiteralPath $Armed -NewName 'reverting' }
      $fail = @()
      $entries = Get-Content -LiteralPath (Join-Path $Snap 'manifest.json') -Raw | ConvertFrom-Json
      $manifest = @($entries)
      if (-not $manifest.Count -or $null -eq $manifest[0]) { throw 'missing snapshot manifest' }
      foreach ($e in $manifest) {
        try {
          # New snapshots record a name beside the manifest; older snapshots recorded an absolute path.
          if ($e.type -notin @('file','reg') -or $e.present -isnot [bool] -or -not $e.path) { throw 'invalid snapshot entry' }
          $saved = $e.file
          if ($saved -and -not [IO.Path]::IsPathRooted($saved)) { $saved = Join-Path $Snap $saved }
          if ($e.present -and (-not $saved -or -not (Test-Path -LiteralPath $saved))) { throw 'missing snapshot entry' }
          if ($e.type -eq 'reg') {
            if (RegExists $e.path) {
              if ((Reg delete $e.path /f) -ne 0 -or (RegExists $e.path)) { throw 'registry delete failed' }
            }
            if ($e.present -and ((Reg import $saved) -ne 0 -or -not (RegExists $e.path))) { throw 'registry import failed' }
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
      if ($Why -eq 'timeout') {
        # The writer may outlive the timer. Block another arm until an operator verifies it stopped.
        Log "timeout restore $cur, snapshot retained"
        Note ("retry-required " + (Stamp) + " $cur ")
        'state=retry-required'; "id=$cur"; Last; exit 7
      }
      Log "reverted $cur ($Why)"; Note ("reverted " + (Stamp) + " $cur ($Why) ")
      Remove-Item -LiteralPath $Reverting -Force
      Remove-Item -LiteralPath $Snap -Recurse -Force
      'state=reverted'; "id=$cur"; Last
    } finally {
      if ($held) { [void]$Lock.ReleaseMutex() }
      $Lock.Dispose()
    }
  }
  default {
    if (Test-Path -LiteralPath $Armed) {
      $a = (Get-Content -LiteralPath $Armed -Raw).Trim() -split ' '
      'state=armed'; 'id=' + $a[0]; 'deadline_iso=' + ([datetime]::Parse($a[1]).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))
      'timer_alive=' + $(if (TimerReady $a[0] ([datetime]::Parse($a[1]))) { 'yes' } else { 'no' })
    } elseif (Test-Path -LiteralPath $Committed) {
      'state=committed'; 'id=' + ((Get-Content -LiteralPath $Committed -Raw).Trim() -split ' ')[0]
    } elseif (Test-Path -LiteralPath $Reverting) { 'state=reverting' } else { 'state=idle' }
    Last
  }
}
# Reached only when an action finished without its own exit: don't let a native program's last exit code (reg.exe
# "key not found" while probing) become the script's.
exit 0
