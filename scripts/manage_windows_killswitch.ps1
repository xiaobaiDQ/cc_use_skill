param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Enable", "Disable", "Status")]
    [string]$Action,

    [string]$RulePrefix = "Block-Target-Without-Clash",
    [string[]]$IPv4Cidrs = @("160.79.104.0/23"),
    [string[]]$IPv6Cidrs = @("2607:6bc0::/48"),
    [switch]$NoPause,
    [string]$LogFile = "",
    [string]$GenerateBatchDir = ""
)

$ErrorActionPreference = "Stop"

function Test-IsAdmin {
    return ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator
    )
}

function Write-BatchHelpers {
    param([string]$OutDir, [string]$ScriptPath, [string]$Prefix)
    if (-not $OutDir) { return }
    New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
    $enableBat = Join-Path $OutDir "Enable-KillSwitch.bat"
    $disableBat = Join-Path $OutDir "Disable-KillSwitch.bat"
    Set-Content -Path $enableBat -Encoding ASCII -Value "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -Action Enable -RulePrefix `"$Prefix`""
    Set-Content -Path $disableBat -Encoding ASCII -Value "@echo off`r`npowershell -NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`" -Action Disable -RulePrefix `"$Prefix`""
    Write-Host "Generated clickable UAC helpers:" -ForegroundColor Cyan
    Write-Host " - $enableBat"
    Write-Host " - $disableBat"
}

function Warn-ThirdPartyVpn {
    $vpns = @(
        Get-NetAdapter |
            Where-Object {
                $_.Status -eq "Up" -and
                ($_.InterfaceDescription -match "VPN|WireGuard|OpenVPN|NordLynx|ZeroTier|Tailscale" -or $_.Name -match "VPN") -and
                $_.InterfaceDescription -notmatch "Mihomo|Meta Tunnel" -and
                $_.Name -notmatch "Mihomo|Meta"
            }
    )
    if ($vpns.Count -gt 0) {
        Write-Host "[WARN] Active third-party VPN adapter(s) detected:" -ForegroundColor Yellow
        foreach ($v in $vpns) {
            Write-Host " - $($v.Name) ($($v.InterfaceDescription))" -ForegroundColor Yellow
        }
        Write-Host "Third-party VPN tunnels bypass physical-NIC block rules. Disconnect them when using Clash." -ForegroundColor Yellow
    }
}

if ($GenerateBatchDir) {
    Write-BatchHelpers -OutDir $GenerateBatchDir -ScriptPath $PSCommandPath -Prefix $RulePrefix
}

if ($Action -in @("Enable", "Disable") -and -not (Test-IsAdmin)) {
    $v4Arg = ($IPv4Cidrs | ForEach-Object { "'$_'" }) -join ","
    $v6Arg = ($IPv6Cidrs | ForEach-Object { "'$_'" }) -join ","
    $cmd = "& '$PSCommandPath' -Action $Action -RulePrefix '$RulePrefix'"
    if ($IPv4Cidrs.Count -gt 0) { $cmd += " -IPv4Cidrs @($v4Arg)" }
    if ($IPv6Cidrs.Count -gt 0) { $cmd += " -IPv6Cidrs @($v6Arg)" }
    if ($NoPause) { $cmd += " -NoPause" }
    if ($LogFile) { $cmd += " -LogFile '$LogFile'" }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($cmd))
    try {
        $proc = Start-Process powershell.exe -Verb RunAs -PassThru -Wait -ArgumentList "-NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded"
        exit $proc.ExitCode
    }
    catch {
        Write-Host "[BLOCKED] UAC elevation could not be launched from this non-interactive session: $($_.Exception.Message)" -ForegroundColor Yellow
        Write-Host "Run this command in an Administrator PowerShell (or double-click Enable-KillSwitch.bat):" -ForegroundColor Cyan
        Write-Host "  powershell -NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -Action $Action -RulePrefix `"$RulePrefix`""
        exit 2
    }
}

if ($Action -eq "Status") {
    Write-Host "Windows Firewall Profiles:" -ForegroundColor Cyan
    Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize
    $existing = Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue
    if (-not $existing) {
        Write-Host "No rules found matching '$RulePrefix*'." -ForegroundColor Yellow
    } else {
        $existing | Format-Table DisplayName, Enabled, Direction, Action, Profile -AutoSize
        foreach ($r in $existing) {
            $addr = (($r | Get-NetFirewallAddressFilter).RemoteAddress) -join ","
            $iface = (($r | Get-NetFirewallInterfaceFilter).InterfaceAlias) -join ","
            Write-Host " - $($r.DisplayName): Remote=$addr | Interface=$iface"
        }
    }
    Warn-ThirdPartyVpn
    exit 0
}

if ($LogFile) {
    Start-Transcript -Path $LogFile -Force | Out-Null
}

try {
    if ($Action -eq "Disable") {
        $existing = Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue
        if ($existing) {
            $existing | Remove-NetFirewallRule
            Write-Host "Removed killswitch rules matching '$RulePrefix*'." -ForegroundColor Green
        } else {
            Write-Host "No rules found matching '$RulePrefix*'." -ForegroundColor Yellow
        }
    }
    elseif ($Action -eq "Enable") {
        Warn-ThirdPartyVpn

        $physAdapters = @(
            Get-NetAdapter |
                Where-Object {
                    $_.Status -eq "Up" -and
                    $_.InterfaceDescription -notmatch "Mihomo|Meta Tunnel|Wintun|VMware|VirtualBox|Hyper-V|Bluetooth|TAP|VPN|WireGuard|OpenVPN|NordLynx|ZeroTier|Tailscale" -and
                    $_.Name -notmatch "Mihomo|Meta|Bluetooth|VMnet|vEthernet|VPN"
                } |
                Select-Object -ExpandProperty Name
        )

        if ($physAdapters.Count -eq 0) {
            throw "No active physical network adapters found."
        }

        Write-Host "Target physical adapters: $($physAdapters -join ', ')" -ForegroundColor Cyan
        Get-NetFirewallRule -DisplayName "$RulePrefix*" -ErrorAction SilentlyContinue | Remove-NetFirewallRule

        if ($IPv4Cidrs.Count -gt 0) {
            New-NetFirewallRule `
                -DisplayName "$RulePrefix-IPv4" `
                -Direction Outbound `
                -Action Block `
                -Profile Any `
                -InterfaceAlias $physAdapters `
                -RemoteAddress $IPv4Cidrs | Out-Null
        }

        if ($IPv6Cidrs.Count -gt 0) {
            New-NetFirewallRule `
                -DisplayName "$RulePrefix-IPv6" `
                -Direction Outbound `
                -Action Block `
                -Profile Any `
                -InterfaceAlias $physAdapters `
                -RemoteAddress $IPv6Cidrs | Out-Null
        }

        # Enable firewall with Allow defaults so non-target LAN/VM/WSL/app traffic stays unaffected
        Set-NetFirewallProfile `
            -Profile Domain, Private, Public `
            -Enabled True `
            -DefaultInboundAction Allow `
            -DefaultOutboundAction Allow

        Write-Host "Killswitch enabled:" -ForegroundColor Green
        Get-NetFirewallRule -DisplayName "$RulePrefix*" | Format-Table DisplayName, Enabled, Direction, Action, Profile -AutoSize
        Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | Format-Table -AutoSize
    }
}
finally {
    if ($LogFile) {
        Stop-Transcript | Out-Null
    }
}

if (-not $NoPause) {
    Read-Host "Done. Press Enter to exit"
}
