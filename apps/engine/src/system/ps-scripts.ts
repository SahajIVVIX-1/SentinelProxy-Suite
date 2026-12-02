/**
 * Read-only PowerShell scripts used by the Windows driver. They are constants: nothing from the
 * network, the API or the user is ever interpolated into them. Changes are made with netsh/reg and
 * argument arrays only (windows.ts).
 */

/** Every network adapter with its configured (static) and DHCP-provided DNS servers, as JSON. */
export const READ_ADAPTERS = String.raw`$ErrorActionPreference = 'Stop'
$out = foreach ($a in Get-NetAdapter) {
  $v4 = Get-ItemProperty -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\" + $a.InterfaceGuid) -ErrorAction SilentlyContinue
  $v6 = Get-ItemProperty -Path ("HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\" + $a.InterfaceGuid) -ErrorAction SilentlyContinue
  [pscustomobject]@{
    index = [int]$a.ifIndex; name = [string]$a.Name; description = [string]$a.InterfaceDescription
    guid = [string]$a.InterfaceGuid; status = [string]$a.Status
    hardware = [bool]$a.HardwareInterface; virtual = [bool]$a.Virtual
    mediaType = [string]$a.MediaType; physicalMediaType = [string]$a.PhysicalMediaType
    v4NameServer = [string]$v4.NameServer; v4Dhcp = [string]$v4.DhcpNameServer
    v6NameServer = [string]$v6.NameServer; v6Dhcp = [string]$v6.DhcpNameServer
  }
}
ConvertTo-Json -InputObject @($out) -Depth 3 -Compress`;

/** Firewall rules whose display name starts with SentinelProxy- or Chakhdi (v1), as JSON. */
export const READ_FIREWALL_RULES = String.raw`$ErrorActionPreference = 'Stop'
$rules = @(Get-NetFirewallRule -DisplayName 'SentinelProxy-*', 'Chakhdi*' -ErrorAction SilentlyContinue)
$out = foreach ($r in $rules) {
  [pscustomobject]@{ name = [string]$r.DisplayName; direction = [string]$r.Direction; action = [string]$r.Action; enabled = [string]$r.Enabled }
}
ConvertTo-Json -InputObject @($out) -Depth 2 -Compress`;

/** Default inbound/outbound action per firewall profile, as JSON. */
export const READ_FIREWALL_PROFILES = String.raw`$ErrorActionPreference = 'Stop'
$out = foreach ($p in Get-NetFirewallProfile) {
  [pscustomobject]@{ name = [string]$p.Name; enabled = [string]$p.Enabled; inbound = [string]$p.DefaultInboundAction; outbound = [string]$p.DefaultOutboundAction }
}
ConvertTo-Json -InputObject @($out) -Depth 2 -Compress`;
