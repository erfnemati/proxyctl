# Install or upgrade proxyctl on Windows, from a copy of the repository. In a terminal opened as
# administrator:
#
#     powershell -ExecutionPolicy Bypass -File .\install-windows.ps1
#
# It downloads Python's embeddable package from python.org, checks its SHA-256 and uses it only for
# proxyctl. -PythonZip FILE takes a copy you downloaded yourself.
#
# The program goes to C:\Program Files\proxyctl, settings to C:\ProgramData\proxyctl. Settings are
# kept on an upgrade. It turns nothing on.
# Remove it with: powershell -ExecutionPolicy Bypass -File "C:\Program Files\proxyctl\uninstall.ps1"
param([string]$PythonZip)
$ErrorActionPreference = 'Stop'
# Started from PowerShell 7, Windows PowerShell would look for its commands in the wrong place.
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$ProgressPreference = 'SilentlyContinue'      # the progress bar makes downloads slow

$version = '3.14.11'
$sums = @{
    amd64 = '52b9775fe08eb7344068fb2ea161482cd78fdccbbe921603271cd60aaaec5964'
    arm64 = 'e3468b4af2bec7dd6390a271f347213b1a18658b0bf33a9d2b73554a2fba536e'
}

function Fail($text) {
    [Console]::Error.WriteLine("install-windows: $text")
    exit 1
}
if ($env:OS -ne 'Windows_NT') { Fail 'this is for Windows' }
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail 'open the terminal as administrator (right-click Terminal or PowerShell, Run as administrator)'
}
$machine = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture
$cpu = @{ X64 = 'amd64'; Arm64 = 'arm64' }["$machine"]
if (-not $cpu) { Fail "there is no version for this processor ($machine)" }
if ([Environment]::OSVersion.Version.Build -lt 17763) { Fail 'Windows 10 1809 or newer is needed' }
$source = Join-Path $PSScriptRoot 'src\proxyctl'
if (-not (Test-Path -LiteralPath "$source\__init__.py")) { Fail 'run it from a copy of the repository' }

$program = Join-Path $env:ProgramFiles 'proxyctl'
$new = "$program.new"
$old = "$program.old"

# ---------- everything new, next to the old one ----------

foreach ($d in $new, $old) { if (Test-Path -LiteralPath $d) { Remove-Item -LiteralPath $d -Recurse -Force } }
New-Item -ItemType Directory -Path "$new\bin", "$new\lib", "$new\python" | Out-Null
$zip = Join-Path $new 'python.zip'
$stamp = 'sha256-of-the-zip.txt'
$installed = "$program\python"
$same = (Test-Path -LiteralPath "$installed\$stamp") -and
    ([IO.File]::ReadAllText("$installed\$stamp") -eq $sums[$cpu])
if ($same -and -not $PythonZip) {
    # An upgrade with the same Python needs no download.
    Copy-Item -Path "$installed\*" -Destination "$new\python" -Recurse
} elseif ($PythonZip) {
    Copy-Item -LiteralPath $PythonZip -Destination $zip
} else {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $name = "python-$version-embed-$cpu.zip"
    Write-Output "downloading $name from python.org"
    try {
        Invoke-WebRequest -UseBasicParsing -OutFile $zip "https://www.python.org/ftp/python/$version/$name"
    } catch {
        Remove-Item -LiteralPath $new -Recurse -Force
        Fail ("Python could not be downloaded: $($_.Exception.Message) Download " +
              "https://www.python.org/ftp/python/$version/$name another way and give it with -PythonZip.")
    }
}
if (Test-Path -LiteralPath $zip) {
    if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne $sums[$cpu]) {
        Remove-Item -LiteralPath $new -Recurse -Force
        Fail "the SHA-256 of Python $version for $cpu is not the expected one; nothing was installed"
    }
    Expand-Archive -LiteralPath $zip -DestinationPath "$new\python"
    [IO.File]::WriteAllText("$new\python\$stamp", $sums[$cpu])
    Remove-Item -LiteralPath $zip
}
# Where this Python looks for code: its own library, and ours. Nothing else.
$pth = (Get-Item "$new\python\python*._pth").FullName
[IO.File]::WriteAllText($pth, ([IO.Path]::GetFileNameWithoutExtension($pth) + ".zip`n.`n..\lib`n"))
Copy-Item -LiteralPath $source -Destination "$new\lib\proxyctl" -Recurse
Get-ChildItem "$new\lib" -Recurse -Directory -Filter __pycache__ | Remove-Item -Recurse -Force
foreach ($f in 'guard-off.ps1', 'uninstall.ps1') {
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot "packaging\windows\$f") -Destination $new
}
$csc = Get-ChildItem "$env:windir\Microsoft.NET\Framework*\v4.0.30319\csc.exe" |
    Sort-Object { $_.FullName -notmatch 'Framework(Arm)?64' } | Select-Object -First 1
if (-not $csc) { Fail 'the .NET Framework 4 that belongs to Windows is missing' }
& $csc.FullName /nologo /optimize /target:exe "/out:$new\bin\proxyctl.exe" (
    Join-Path $PSScriptRoot 'packaging\windows\launcher.cs')
if ($LASTEXITCODE -ne 0) { Fail 'proxyctl.exe could not be made' }
& "$new\bin\proxyctl.exe" version
if ($LASTEXITCODE -ne 0) { Fail 'the new version does not run; nothing was changed' }
& "$new\python\python.exe" -m compileall -q "$new\lib" | Out-Null

# ---------- the swap ----------

# A running program's files cannot be replaced, so the services stop for a moment. Guard's firewall
# filters stay in place meanwhile, and a trial's timer keeps its time.
$running = @(Get-Service -Name 'proxyctl-*' | Where-Object { $_.Status -ne 'Stopped' })
try {
    foreach ($s in $running) { Stop-Service -Name $s.Name -Force }
    if (Test-Path -LiteralPath $program) {
        foreach ($try in 1..20) {
            try { Move-Item -LiteralPath $program -Destination $old; break } catch {
                if ($try -eq 20) { throw }
                Start-Sleep -Milliseconds 500
            }
        }
    }
    try { Move-Item -LiteralPath $new -Destination $program } catch {
        if (Test-Path -LiteralPath $old) { Move-Item -LiteralPath $old -Destination $program }
        throw
    }
} finally {
    # The trial's timer first; a DNS service that ran starts below, or here when that fails.
    foreach ($s in $running | Sort-Object { $_.Name -ne 'proxyctl-guard-revert' }) {
        Start-Service -Name $s.Name -ErrorAction Continue
    }
}
if (Test-Path -LiteralPath $old) { Remove-Item -LiteralPath $old -Recurse -Force -ErrorAction SilentlyContinue }

$key = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
    'SYSTEM\CurrentControlSet\Control\Session Manager\Environment', $true)
$path = $key.GetValue('Path', '', 'DoNotExpandEnvironmentNames')
if (-not $path.Contains(";$program\bin")) {
    $key.SetValue('Path', "$path;$program\bin", $key.GetValueKind('Path'))
}
$key.Close()
if (-not $env:Path.Contains("$program\bin")) { $env:Path += ";$program\bin" }

& "$program\python\python.exe" -X utf8 -c 'from proxyctl.platform import win_api; win_api.tell_environment()'
& "$program\bin\proxyctl.exe" package-hook configure
Write-Output 'proxyctl is installed. In a new terminal, opened as administrator: proxyctl init'
exit 0
