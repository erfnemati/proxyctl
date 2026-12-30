# Remove proxyctl from Windows. In a terminal opened as administrator:
#
#     powershell -ExecutionPolicy Bypass -File "C:\Program Files\proxyctl\uninstall.ps1"
#
# With -KeepSettings your settings and connections stay in C:\ProgramData\proxyctl.
# It first turns the tools and guard off, which puts the system proxy, the environment variables,
# the firewall and DNS back as they were, and stops the services.
param([switch]$KeepSettings)
$ErrorActionPreference = 'Stop'
# Started from PowerShell 7, Windows PowerShell would look for its commands in the wrong place.
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')

function Fail($text) {
    [Console]::Error.WriteLine("uninstall: $text")
    exit 1
}
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'open the terminal as administrator'
}
Set-Location $env:SystemDrive\
$program = Join-Path $env:ProgramFiles 'proxyctl'
$data = Join-Path $env:ProgramData 'proxyctl'
$python = Join-Path $program 'python\python.exe'

# A program that writes to its error output is no reason to stop.
$ErrorActionPreference = 'Continue'
if (Test-Path -LiteralPath $python) { & $python -X utf8 -m proxyctl package-hook remove }
# The record holds what to put back, so stop while there is still something in it.
$record = Join-Path $data 'lib\tools.json'
if ((Test-Path -LiteralPath $record) -and (Select-String -LiteralPath $record -SimpleMatch '": {' -Quiet)) {
    Fail ("some settings were not put back (see above), so nothing was deleted. " +
          "Try: proxyctl tools off, then run this again.")
}
# Guard is off already; this is for when proxyctl itself does not run any more.
$shell = (Get-Process -Id $PID).Path
& $shell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'guard-off.ps1') | Out-Null
if ($LASTEXITCODE -ne 0) { Fail 'guard could not be turned off (see above), so nothing was deleted.' }

# The services are gone already; this is for one that proxyctl could not remove.
foreach ($s in Get-CimInstance Win32_Service -Filter "Name LIKE 'proxyctl-%'") {
    Stop-Service -Name $s.Name -Force
    & "$env:windir\System32\sc.exe" delete $s.Name | Out-Null
}
$ErrorActionPreference = 'Stop'

function Remove-Folder($path) {
    # A program that was just stopped can hold its files for a moment.
    foreach ($try in 1..20) {
        if (-not (Test-Path -LiteralPath $path)) { return }
        try { Remove-Item -LiteralPath $path -Recurse -Force; return } catch { Start-Sleep -Milliseconds 500 }
    }
    Fail "$path could not be deleted; restart Windows and delete it"
}
if ($KeepSettings) {
    foreach ($d in 'run', 'logs', 'services') { Remove-Folder (Join-Path $data $d) }
} else {
    Remove-Folder $data
}
$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
    'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
$path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$entry = ';' + (Join-Path $program 'bin')
if ($path.Contains($entry)) { $key.SetValue('Path', $path.Replace($entry, ''), $key.GetValueKind('Path')) }
$key.Close()
[Microsoft.Win32.Registry]::LocalMachine.DeleteSubKey('SOFTWARE\proxyctl-running', $false)
Remove-Folder $program
if ($KeepSettings) { Write-Output "proxyctl is removed; your settings are still in $data" }
else { Write-Output 'proxyctl is removed' }
exit 0
