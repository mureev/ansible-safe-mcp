# Run only inside a disposable Linux PowerShell container. No Windows host access.
$ErrorActionPreference = 'Stop'
if (-not $IsLinux -or -not (Test-Path '/.dockerenv')) { throw 'requires a Linux test container' }
$env:ProgramData = '/tmp/fixture'
$env:WINDIR = '/tmp/windows'
$base = Join-Path $env:ProgramData 'asm-guard'
New-Item -ItemType Directory -Path $base | Out-Null
function icacls.exe { $global:LASTEXITCODE = 0 }
function New-ScheduledTaskAction { param($Execute, $Argument) $global:scheduled = $Argument; $global:program = $Execute }
function New-ScheduledTaskTrigger { param($At) $global:nextRun = $At }
function New-ScheduledTaskSettingsSet {}
function New-ScheduledTaskPrincipal {}
function Register-ScheduledTask { $global:registered = $true }
function Unregister-ScheduledTask {
    if ($scenario -eq 'retained') { return }
    $global:registered = $false
    if ($scenario -eq 'interrupt') { throw 'injected interruption' }
}
function Get-ScheduledTask {
    if (-not $global:registered) { return }
    $triggers = @(@{Enabled=($scenario -ne 'disabled')})
    if ($scenario -eq 'missing') { $triggers = @() }
    return @{Principal=@{UserId='S-1-5-18'}; Settings=@{StartWhenAvailable=$true}; TaskPath=$TaskPath; TaskName=$TaskName; State='Ready'; Actions=@(@{Execute=$program; Arguments=$scheduled}); Triggers=$triggers}
}
function Get-ScheduledTaskInfo {
    if ($scenario -eq 'late') { return @{NextRunTime=$nextRun.AddHours(1)} }
    return @{NextRunTime=$nextRun}
}
function RunGuard([string]$action, [string]$job, [string]$expected) {
    $result = & /tmp/guard.ps1 -Action $action -Id $job -Seconds 300 -PathsB64 $paths
    if ($result -notcontains $expected) { throw "unexpected $action result $result" }
}
$paths = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('["/tmp/data","/tmp/second"]'))
Set-Content /tmp/data original
foreach ($scenario in @('disabled','missing','late')) {
    RunGuard arm invalid 'error=cannot verify scheduled rollback'
    if ($global:registered -or (Test-Path "$base/armed")) { throw 'unverified guard still active' }
    Set-Content /tmp/data independent
    RunGuard revert invalid state=idle
    if ((Get-Content /tmp/data) -ne 'independent') { throw 'invalid timer replaced independent edit' }
    Set-Content /tmp/data original
}
$scenario = 'ok'
Set-Content /tmp/second original2
RunGuard arm current state=armed
Set-Content /tmp/second changed2
if (-not $scheduled.EndsWith('-Action revert -Why timeout -Id "current"')) { throw 'unbound timer' }
Set-Content /tmp/data candidate
RunGuard revert previous 'error=wrong change id'
RunGuard confirm CURRENT 'error=wrong change id'
if ((Get-Content /tmp/data) -ne 'candidate') { throw 'stale revert ran' }
Set-Content "$base/armed" 'current 2000-01-01T00:00:00Z'
RunGuard confirm current 'error=window expired'
Move-Item "$base/snap/file1" "$base/held"
RunGuard revert current state=revert-failed
if ((Get-Content /tmp/data) -ne 'candidate') { throw 'missing snapshot destroyed live data' }
RunGuard revert previous 'error=wrong change id'
Move-Item "$base/held" "$base/snap/file1"
RunGuard revert current state=reverted
if ((Get-Content /tmp/data) -ne 'original') { throw 'restore failed' }
if ((Get-Content /tmp/second) -ne 'original2') { throw 'second file not restored' }
RunGuard arm slow state=armed
foreach ($attempt in 1,2) {
    Set-Content /tmp/data "late-$attempt"
    $result = & /tmp/guard.ps1 -Action revert -Id slow -Why timeout
    if ($result -notcontains 'state=retry-required') { throw 'timer consumed the snapshot' }
    if ((Get-Content /tmp/data) -ne 'original') { throw 'timeout restore failed' }
    RunGuard arm other 'error=another change is armed here; confirm or revert it first'
    RunGuard revert other 'error=wrong change id'
}
Set-Content /tmp/data delayed
RunGuard revert slow state=reverted
if ((Get-Content /tmp/data) -ne 'original') { throw 'late write survived recovery' }

foreach ($name in 'guard.log','last') {
    RunGuard arm logging state=armed
    Set-Content /tmp/data changed
    Remove-Item -LiteralPath "$base/$name"
    New-Item -ItemType Directory -Path "$base/$name" | Out-Null
    $failed = $false
    try { & /tmp/guard.ps1 -Action revert -Id logging } catch { $failed = $true }
    if (-not $failed -or -not (Test-Path "$base/snap/manifest.json") -or
        -not (Test-Path "$base/reverting")) { throw 'lost snapshot after journal failure' }
    Remove-Item -LiteralPath "$base/$name" -Force
    RunGuard revert logging state=reverted
    if ((Get-Content /tmp/data) -ne 'original') { throw 'retry after journal failure failed' }
}
# Simulate interruption after the marker is retired, before snapshot cleanup.
New-Item -ItemType Directory -Path "$base/snap" | Out-Null
Set-Content "$base/snap/stale" stale
RunGuard arm next state=armed
if (Test-Path "$base/snap/stale") { throw 'orphan snapshot retained' }
RunGuard revert current 'error=wrong change id'
Set-Content /tmp/data confirmed
RunGuard confirm next state=confirmed
if ((Get-Content /tmp/data) -ne 'confirmed') { throw 'confirm failed' }
RunGuard arm retained state=armed
$scenario = 'retained'
RunGuard confirm retained 'error=committed but timer cleanup incomplete'
RunGuard status retained state=committed
$scenario = 'ok'
RunGuard confirm retained state=already-committed
RunGuard arm cleanup state=armed
Set-Content /tmp/data kept
$scenario = 'interrupt'
try {
    RunGuard confirm cleanup state=confirmed
    throw 'interruption was not injected'
} catch {
    if ($_.Exception.Message -ne 'injected interruption') { throw }
}
$scenario = 'ok'
if ($global:registered -or (Test-Path "$base/armed")) { throw 'lost decision' }
RunGuard status cleanup state=committed
RunGuard revert cleanup 'error=change already committed'
RunGuard arm other 'error=another change is armed here; confirm or revert it first'
RunGuard confirm other 'error=wrong change id'
RunGuard confirm cleanup state=already-committed
RunGuard status cleanup state=idle
if ((Get-Content /tmp/data) -ne 'kept') { throw 'late rollback after commit' }
function Test-Path {
    param($LiteralPath, $ErrorAction)
    if ($LiteralPath -eq 'Registry::HKEY_LOCAL_MACHINE\Fixture') { return $global:exists }
    return Microsoft.PowerShell.Management\Test-Path -LiteralPath $LiteralPath
}
function reg.exe {
    if ($args[0] -ne 'delete') { throw 'unexpected registry operation' }
    if ($scenario -eq 'deny') { $global:LASTEXITCODE = 1; return }
    $global:exists = $false
    $global:LASTEXITCODE = 0
}
foreach ($hive in @('HKCU', 'HKCR')) {
    $paths = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('["' + $hive + ':\\Fixture"]'))
    RunGuard arm ambiguous 'error=registry hive depends on caller'
}
$paths = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('["HKLM:\\Fixture"]'))
$global:exists = $false
RunGuard arm registry state=armed
$global:exists = $true
$scenario = 'deny'
RunGuard revert registry state=revert-failed
if (-not $global:exists -or -not (Test-Path "$base/snap/manifest.json")) { throw 'lost registry recovery' }
$scenario = 'ok'
RunGuard revert registry state=reverted
if ($global:exists) { throw 'registry entry survived retry' }
'job fencing and file recovery passed'
