<#
.SYNOPSIS
    Install (or remove) the SentinelProxy engine as a Windows Scheduled Task.

.DESCRIPTION
    Creates the task "SentinelProxy Engine": at system startup, as SYSTEM, with highest privileges,
    it runs `node dist\cli.js supervise --production --env-file <repo>\.env`. The supervisor keeps the
    engine running, restores the host on a crash (fail_open) and stops after 5 crashes in 10 minutes.
    --production makes the engine use the real Windows host driver and the configured ports (53,
    the proxy port, 443, 80). Build first: `pnpm build:engine`.

    v1 registered node.exe as a Windows service, which cannot start without a service wrapper
    (AUDIT #51). A scheduled task needs no wrapper.

    Stop the engine:  node apps\engine\dist\cli.js stop --env-file .env   (graceful: restores the host)
                      Stop-ScheduledTask alone kills the supervisor without restoring anything.
    Start it:         Start-ScheduledTask -TaskName 'SentinelProxy Engine'

.PARAMETER Uninstall
    Stop and remove the task, then restore the host from the journal (`sentinel-engine restore`).

.EXAMPLE
    .\apps\engine\scripts\register-service.ps1            # install
    .\apps\engine\scripts\register-service.ps1 -Uninstall # remove
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$TaskName = 'SentinelProxy Engine'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$cli = Join-Path $repo 'apps\engine\dist\cli.js'
$envFile = Join-Path $repo '.env'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { throw 'Run this from an elevated PowerShell (Run as administrator).' }

$node = (Get-Command node.exe -ErrorAction Stop).Source

if ($Uninstall) {
    if (Get-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($TaskName, 'stop and unregister')) {
            if (Test-Path $cli) { & $node $cli stop --env-file-if-exists $envFile }  # graceful first
            Stop-ScheduledTask -TaskName $TaskName -ErrorAction SilentlyContinue
            Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false
            Write-Output "Removed scheduled task '$TaskName'."
        }
    } else {
        Write-Output "Scheduled task '$TaskName' is not installed."
    }
    if ((Test-Path $cli) -and $PSCmdlet.ShouldProcess('host settings', 'restore from the journal')) {
        & $node $cli restore --env-file-if-exists $envFile
    }
    return
}

if (-not (Test-Path $cli)) { throw "Build the engine first (pnpm build:engine): $cli not found." }
if (-not (Test-Path $envFile)) { throw "Missing $envFile (ENGINE_API_TOKEN, CA_PASSPHRASE, ...)." }

$arguments = "`"$cli`" supervise --production --env-file `"$envFile`""
$action = New-ScheduledTaskAction -Execute $node -Argument $arguments -WorkingDirectory $repo
$trigger = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -StartWhenAvailable

if ($PSCmdlet.ShouldProcess($TaskName, 'register (at startup, SYSTEM, highest privileges)')) {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Principal $principal `
        -Settings $settings -Description 'SentinelProxy engine (supervised): DNS, proxy, dashboard gateway, host settings' -Force | Out-Null
    Write-Output "Installed '$TaskName': $node $arguments"
    Write-Output "Start it now with: Start-ScheduledTask -TaskName '$TaskName'"
}
