# Brings the internet back when the app itself cannot start.
# Removes the Kill Switch of every version, frees the adapters from the VPN's DNS and gives
# browsers their settings back. Started by EMERGENCY_RESTORE.bat with administrator rights.
# Time zone and region are restored by the app (Repair page).

$ErrorActionPreference = 'Continue'
$group = 'ZeroLeakNext'
$tunnelDns = '172.19.64.2'
$root = if ((Split-Path $PSScriptRoot -Leaf) -eq 'tools') { Split-Path $PSScriptRoot } else { $PSScriptRoot }
$failed = $false

$oldTunnel = Get-NetAdapter -Name 'ZeroLeakTUN' -ErrorAction SilentlyContinue
if ($oldTunnel -and $oldTunnel.Status -eq 'Up') {
    Write-Host 'Another copy of ZeroLeak is connected. Disconnect and close it first. Nothing was changed.' -ForegroundColor Yellow
    exit 1
}

Write-Host 'Stopping the VPN core...'
Get-Process -Name 'sing-box', 'xray' -ErrorAction SilentlyContinue |
    Where-Object { $_.Path -and ($_.Path -like '*\ZeroLeakVPN\*' -or $_.Path -like "$root\*") } |
    Stop-Process -Force

# Filters of the Windows Filtering Platform. Their keys are fixed (see zeroleak/system/wfp.py).
Write-Host 'Removing the Kill Switch...'
try {
    Add-Type -Namespace ZeroLeak -Name Wfp -MemberDefinition @'
[DllImport("fwpuclnt.dll")]
public static extern uint FwpmEngineOpen0(IntPtr server, uint authentication, IntPtr identity, IntPtr session, out IntPtr engine);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engine);
'@
    $notFound = 2150760451, 2150760453, 2150760455, 2150760456  # 0x80320003, 5, 7 and 8
    $engine = [IntPtr]::Zero
    $code = [ZeroLeak.Wfp]::FwpmEngineOpen0([IntPtr]::Zero, 10, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$engine)
    if ($code) { throw ('the filtering engine does not answer (0x{0:X8})' -f $code) }
    $removed = 0
    foreach ($slot in 0..255) {
        $key = [Guid]('5a65726f-4c65-616b-8e0a-56504e0300{0:x2}' -f $slot)
        $code = [ZeroLeak.Wfp]::FwpmFilterDeleteByKey0($engine, [ref]$key)
        if ($code -eq 0) { $removed++ }
        elseif ($notFound -notcontains $code) { throw ('filter {0} was not removed (0x{1:X8})' -f $slot, $code) }
    }
    $key = [Guid]'5a65726f-4c65-616b-8e0a-56504e020000'
    $null = [ZeroLeak.Wfp]::FwpmSubLayerDeleteByKey0($engine, [ref]$key)
    $key = [Guid]'5a65726f-4c65-616b-8e0a-56504e010000'
    $null = [ZeroLeak.Wfp]::FwpmProviderDeleteByKey0($engine, [ref]$key)
    $null = [ZeroLeak.Wfp]::FwpmEngineClose0($engine)
    Write-Host "  $removed filters removed"
}
catch {
    $failed = $true
    Write-Host "  Not possible: $($_.Exception.Message)" -ForegroundColor Red
}

# A lock can also consist of rules of the Windows Firewall and its default for outgoing traffic.
$rules = @(Get-NetFirewallRule -Group $group -ErrorAction SilentlyContinue)
$journals = @("$env:ProgramData\ZeroLeakVPN\session_journal.json", "$root\ZeroLeak_Data\session_journal.json") |
    Where-Object { Test-Path -LiteralPath $_ } |
    ForEach-Object { Get-Content -LiteralPath $_ -Raw -Encoding UTF8 | ConvertFrom-Json }
$oldLock = @($journals | Where-Object { $_.active -and $_.firewall_locked -and $_.lock -ne 'wfp' }).Count -gt 0
if ($rules.Count -or $oldLock) {
    Write-Host 'Unlocking the Windows Firewall...'
    $rules | Remove-NetFirewallRule
    Set-NetFirewallProfile -All -DefaultInboundAction Block -DefaultOutboundAction Allow
}
$names = @($journals | ForEach-Object { $_.disabled_rules } | Where-Object { $_ })
if ($names.Count) {
    Write-Host "Switching $($names.Count) paused rules back on..."
    foreach ($name in $names) { Enable-NetFirewallRule -Name $name -ErrorAction SilentlyContinue }
}

# Guardian sets policies for location and WebRTC; the journal holds the previous values.
foreach ($policy in @($journals | ForEach-Object { $_.browser_policies } | Where-Object { $_ })) {
    $key = 'HKLM:\' + $policy.path
    if ($policy.path -like 'SOFTWARE\Policies\*' -and (Test-Path -LiteralPath $key)) {
        if ($null -eq $policy.previous) { Remove-ItemProperty -LiteralPath $key -Name $policy.name -ErrorAction SilentlyContinue }
        elseif ($policy.previous -is [array]) { Set-ItemProperty -LiteralPath $key -Name $policy.name -Type MultiString -Value ([string[]]$policy.previous) }
        else { Set-ItemProperty -LiteralPath $key -Name $policy.name -Value $policy.previous }
    }
}

Write-Host 'Releasing DNS...'
foreach ($adapter in @(Get-NetAdapter)) {
    $servers = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses)
    if ($servers -contains $tunnelDns) { Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses }
}
# The DNS changer writes down what every adapter had before. Servers that did not come from it stay.
$changes = @("$env:ProgramData\ZeroLeakVPN\dns_change.json", "$root\ZeroLeak_Data\dns_change.json") |
    Where-Object { Test-Path -LiteralPath $_ } |
    ForEach-Object { Get-Content -LiteralPath $_ -Raw -Encoding UTF8 | ConvertFrom-Json }
foreach ($change in @($changes)) {
    foreach ($former in @($change.adapters)) {
        $adapter = Get-NetAdapter | Where-Object { $_.InterfaceGuid -eq $former.guid }
        if (-not $adapter) { continue }
        $now = @((Get-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ErrorAction SilentlyContinue).ServerAddresses)
        if (-not ($now | Where-Object { $change.given -contains $_ })) { continue }
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
        $servers = @("$($former.static_v4),$($former.static_v6)" -split '[\s,;]+' | Where-Object { $_ })
        if ($servers.Count) { Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $servers }
    }
}
ipconfig.exe /flushdns | Out-Null

Write-Host ''
if ($failed) {
    Write-Host 'The Kill Switch could not be removed. Restart the computer and run this file again.' -ForegroundColor Red
    exit 1
}
Write-Host 'Done. Your internet should work again.' -ForegroundColor Green
Write-Host 'Start ZeroLeak and open Repair to restore time zone and region as well.'
exit 0
