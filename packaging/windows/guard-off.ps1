# Give the network back without proxyctl and without Python. In a terminal opened as administrator:
#
#     powershell -ExecutionPolicy Bypass -File "C:\Program Files\proxyctl\guard-off.ps1"
#
# It removes guard's own firewall filters and DNS rule, stops guard's services and keeps guard off
# after a restart. It touches nothing that proxyctl did not add, and does no harm when guard is off.
$ErrorActionPreference = 'Stop'
# Started from PowerShell 7, Windows PowerShell would look for its commands in the wrong place.
$env:PSModulePath = [Environment]::GetEnvironmentVariable('PSModulePath', 'Machine')
$me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    [Console]::Error.WriteLine('guard-off: open the terminal as administrator')
    exit 1
}
$failed = @()
$data = Join-Path $env:ProgramData 'proxyctl'

# The services first: the DNS service would put its rule back.
foreach ($name in 'proxyctl-guard-revert', 'proxyctl-guard', 'proxyctl-dns') {
    $service = Get-CimInstance Win32_Service -Filter "Name='$name'"
    if (-not $service) { continue }
    & "$env:windir\System32\sc.exe" delete $name | Out-Null
    if ($service.ProcessId) { Stop-Process -Id $service.ProcessId -Force -ErrorAction SilentlyContinue }
}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ProxyctlFilters {
    const string L = "fwpuclnt.dll";
    [DllImport(L, CharSet = CharSet.Unicode)] static extern uint FwpmEngineOpen0(string server, uint auth, IntPtr id, IntPtr session, out IntPtr engine);
    [DllImport(L)] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(L)] static extern uint FwpmFilterCreateEnumHandle0(IntPtr engine, IntPtr template, out IntPtr search);
    [DllImport(L)] static extern uint FwpmFilterEnum0(IntPtr engine, IntPtr search, uint want, out IntPtr entries, out uint got);
    [DllImport(L)] static extern uint FwpmFilterDestroyEnumHandle0(IntPtr engine, IntPtr search);
    [DllImport(L)] static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(L)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(L)] static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
    [DllImport(L)] static extern void FwpmFreeMemory0(ref IntPtr p);
    static void Check(uint code, string what) {
        if (code != 0) throw new Exception(what + " did not work (0x" + code.ToString("x") + ")");
    }
    static Guid Read(IntPtr p) { return (Guid)Marshal.PtrToStructure(p, typeof(Guid)); }
    public static int Remove(Guid provider, Guid sublayer) {
        IntPtr engine, search, entries;
        uint got;
        var keys = new System.Collections.Generic.List<Guid>();
        Check(FwpmEngineOpen0(null, 10, IntPtr.Zero, IntPtr.Zero, out engine), "FwpmEngineOpen0");
        try {
            Check(FwpmFilterCreateEnumHandle0(engine, IntPtr.Zero, out search), "FwpmFilterCreateEnumHandle0");
            do {
                Check(FwpmFilterEnum0(engine, search, 500, out entries, out got), "FwpmFilterEnum0");
                for (int i = 0; i < got; i++) {
                    IntPtr filter = Marshal.ReadIntPtr(entries, i * IntPtr.Size);
                    IntPtr owner = Marshal.ReadIntPtr(filter, 40);      // providerKey of FWPM_FILTER0
                    if (owner != IntPtr.Zero && Read(owner) == provider) keys.Add(Read(filter));
                }
                if (entries != IntPtr.Zero) FwpmFreeMemory0(ref entries);
            } while (got == 500);
            FwpmFilterDestroyEnumHandle0(engine, search);
            foreach (Guid key in keys) { Guid k = key; Check(FwpmFilterDeleteByKey0(engine, ref k), "FwpmFilterDeleteByKey0"); }
            FwpmSubLayerDeleteByKey0(engine, ref sublayer);
            FwpmProviderDeleteByKey0(engine, ref provider);
        } finally { FwpmEngineClose0(engine); }
        return keys.Count;
    }
}
'@
try {
    [void][ProxyctlFilters]::Remove('70726f78-7963-746c-0000-000000000001',   # public-ok
        '70726f78-7963-746c-0000-000000000002')                               # public-ok
} catch { $failed += "the firewall filters are still there: $($_.Exception.Message)" }

$rules = 'HKLM:\SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig'
$rule = "$rules\{7b0c5a52-6f0e-4d0b-9f55-70726f787963}"                       # public-ok
$made = Join-Path $data 'lib\guard\dns-key-made'
try {
    if (Test-Path -LiteralPath $rule) { Remove-Item -LiteralPath $rule }
    if ((Test-Path -LiteralPath $made) -and (Test-Path -LiteralPath $rules) -and
            -not (Get-ChildItem -LiteralPath $rules)) { Remove-Item -LiteralPath $rules }
} catch { $failed += "the DNS rule is still there: $($_.Exception.Message)" }
Clear-DnsClientCache -ErrorAction SilentlyContinue

Remove-Item -Path (Join-Path $data 'run\guard-*'), $made -Force -ErrorAction SilentlyContinue
foreach ($unit in 'proxyctl-guard.service', 'proxyctl-guard-revert.service', 'proxyctl-dns.service') {
    Remove-Item -LiteralPath (Join-Path $data "services\$unit") -Force -ErrorAction SilentlyContinue
}
$guard = Join-Path $data 'lib\guard'
if (Test-Path -LiteralPath $guard) { [IO.File]::WriteAllText("$guard\mode", "off`n") }

if ($failed) {
    foreach ($f in $failed) { [Console]::Error.WriteLine("guard-off: $f") }
    [Console]::Error.WriteLine('guard-off: restart Windows; that removes both')
    exit 1
}
Write-Output 'guard is off, also after a restart'
exit 0
