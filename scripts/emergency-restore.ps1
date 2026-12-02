<#
.SYNOPSIS
    SentinelProxy emergency restore: give this computer its normal internet settings back.
    Needs no Node.js. Run from an elevated (Administrator) PowerShell.

.DESCRIPTION
    Use it when the engine is gone and the computer has no internet (system DNS or proxy still point
    at SentinelProxy, or the kill switch firewall rules are still in place). It:
      1. sets every network adapter's DNS back to automatic (DHCP), IPv4 and IPv6
      2. turns the per-user (WinINET) system proxy off and resets the WinHTTP proxy
      3. removes the SentinelProxy-* firewall rules and the old Chakhdi* ones
      4. sets a firewall profile whose default outbound action is Block back to Allow
    Adapters you had set to fixed DNS servers on purpose also go back to DHCP: this is the blunt
    tool. `sentinel-engine restore` puts back exactly what was there before (from its journal).

.PARAMETER WhatIf
    Show what would change without changing anything.

.EXAMPLE
    .\scripts\emergency-restore.ps1 -WhatIf
    .\scripts\emergency-restore.ps1
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param()

$ErrorActionPreference = 'Stop'
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin -and -not $WhatIfPreference) {
    Write-Error 'Run this from an elevated PowerShell (Run as administrator).'
    exit 1
}

# 1. DNS back to DHCP
foreach ($a in Get-NetAdapter) {
    foreach ($family in 'IPv4', 'IPv6') {
        $dns = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily $family -ErrorAction SilentlyContinue
        if ($dns -and $dns.ServerAddresses.Count -gt 0 -and $PSCmdlet.ShouldProcess("$($a.Name) $family DNS", 'reset to DHCP')) {
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses
            Write-Output "dns: $($a.Name) $family reset to DHCP"
        }
    }
}

# 2. system proxy off
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
if ((Get-ItemProperty -Path $key -Name ProxyEnable -ErrorAction SilentlyContinue).ProxyEnable -eq 1 -and
    $PSCmdlet.ShouldProcess('WinINET proxy', 'disable')) {
    Set-ItemProperty -Path $key -Name ProxyEnable -Value 0
    Write-Output 'proxy: WinINET proxy turned off'
}
if ($PSCmdlet.ShouldProcess('WinHTTP proxy', 'reset')) {
    netsh winhttp reset proxy | Out-Null
    Write-Output 'proxy: WinHTTP proxy reset (direct)'
}

# 3. firewall rules
foreach ($r in @(Get-NetFirewallRule -DisplayName 'SentinelProxy-*', 'Chakhdi*' -ErrorAction SilentlyContinue)) {
    if ($PSCmdlet.ShouldProcess("firewall rule '$($r.DisplayName)'", 'remove')) {
        Remove-NetFirewallRule -Name $r.Name
        Write-Output "firewall: removed '$($r.DisplayName)'"
    }
}

# 4. reopen a blocked outbound default
foreach ($p in Get-NetFirewallProfile) {
    if ($p.DefaultOutboundAction -eq 'Block' -and $PSCmdlet.ShouldProcess("$($p.Name) firewall profile", 'default outbound Allow')) {
        Set-NetFirewallProfile -Name $p.Name -DefaultOutboundAction Allow
        Write-Output "firewall: $($p.Name) profile default outbound set to Allow"
    }
}

$journal = Join-Path $PSScriptRoot '..\data\host-state\journal.json'
if ((Test-Path $journal) -and $PSCmdlet.ShouldProcess($journal, 'delete the host journal')) {
    Remove-Item $journal
    Write-Output 'journal: removed (the host no longer holds SentinelProxy settings)'
}
Write-Output 'Done. If pages still do not load, run: ipconfig /flushdns'
