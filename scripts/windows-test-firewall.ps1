#requires -Version 5.1
<#
.SYNOPSIS
    Run Rust tests with temporary Windows Firewall allow rules; always remove them.

.DESCRIPTION
    Windows Defender Firewall treats every freshly rebuilt cargo test binary
    under target\debug\build\... as a new program and asks for permission.
    This wrapper creates temporary inbound allow rules for the *currently
    existing* NFRP test/server executables, runs a command, then removes
    every rule it created (and any stale NFRP-Temp-* rule from an interrupted run).

    Rules are named NFRP-Temp-<hash> and use -Profile Any, -Protocol Any,
    -Direction Inbound, -Action Allow so the firewall prompt is suppressed.
    Nothing is persisted after the run.

.EXAMPLE
    # From an elevated PowerShell in the repository root:
    pwsh -NoProfile -File scripts/windows-test-firewall.ps1 -Test -- --no-fail-fast

.EXAMPLE
    # Only add rules (then manually run tests and call -Remove):
    pwsh -NoProfile -File scripts/windows-test-firewall.ps1 -Add
    pwsh -NoProfile -File scripts/windows-test-firewall.ps1 -Remove

.NOTES
    This script needs Administrator rights to modify Windows Firewall. If it is
    not elevated and -Test is used it relaunches itself elevated (one UAC prompt).
    It never leaves firewall rules behind after a -Test invocation.
#>
[CmdletBinding()]
param(
    [switch]$Test,
    [switch]$Add,
    [switch]$Remove,
    [string]$TargetDir = 'C:\t-frp',
    [Parameter(ValueFromRemainingArguments = $true)]
    [string[]]$CargoArgs
)

$ErrorActionPreference = 'Stop'

$prefix = 'NFRP-Temp-'

function Test-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-NfrpExecutables {
    param([string]$Root, [string]$RepoRoot)

    $patterns = @()
    if ($Root) {
        $patterns += (Join-Path $Root 'debug\build\nfrp-server\*\out\nfrp_server-*.exe')
        $patterns += (Join-Path $Root 'debug\deps\nfrp_server-*.exe')
        $patterns += (Join-Path $Root 'debug\nfrp-server.exe')
        $patterns += (Join-Path $Root 'debug\nfrp-client.exe')
        $patterns += (Join-Path $Root 'release\nfrp-server.exe')
        $patterns += (Join-Path $Root 'release\nfrp-client.exe')
    }
    if ($RepoRoot) {
        $patterns += (Join-Path $RepoRoot 'target\debug\build\nfrp-server\*\out\nfrp_server-*.exe')
        $patterns += (Join-Path $RepoRoot 'target\debug\deps\nfrp_server-*.exe')
        $patterns += (Join-Path $RepoRoot 'target\debug\nfrp-server.exe')
        $patterns += (Join-Path $RepoRoot 'target\release\nfrp-server.exe')
    }
    $seen = @{}
    foreach ($p in $patterns) {
        foreach ($f in @(Get-ChildItem -Path $p -File -ErrorAction SilentlyContinue)) {
            if (-not $seen.ContainsKey($f.FullName)) {
                $seen[$f.FullName] = $true
                $f
            }
        }
    }
}

function Remove-TempFirewallRules {
    $removed = 0
    $rules = @(Get-NetFirewallRule -ErrorAction SilentlyContinue | Where-Object {
        $_.DisplayName -like "$prefix*"
    })
    foreach ($r in $rules) {
        try {
            Remove-NetFirewallRule -Name $r.Name -ErrorAction Stop
            $removed++
        } catch {
            Write-Warning "Cannot remove firewall rule $($r.DisplayName): $($_.Exception.Message)"
        }
    }
    Write-Host "NFRP temporary firewall rules removed: $removed"
}

function Add-TempFirewallRules {
    param([string]$Root, [string]$RepoRoot)

    # Earlier firewall popups that the user dismissed created permanent
    # inbound Block rules for old NFRP test/server paths (notably the stable
    # nfrp-server.exe). Block rules override plain Allow rules on Windows, so
    # remove those stale NFRP-specific blocks before adding temporary allows.
    $staleBlocks = 0
    $filters = @(Get-NetFirewallApplicationFilter -PolicyStore ActiveStore -ErrorAction SilentlyContinue |
        Where-Object { $_.Program -match '(?i)\\[^\\]*(nfrp|frp)[^\\]*\.exe$' })
    foreach ($find in $filters) {
        $blockRules = @(Get-NetFirewallRule -AssociatedNetFirewallApplicationFilter $find -ErrorAction SilentlyContinue |
            Where-Object { $_.Action -eq 'Block' -and $_.Direction -eq 'Inbound' })
        foreach ($br in $blockRules) {
            try {
                Remove-NetFirewallRule -Name $br.Name -ErrorAction Stop
                $staleBlocks++
            } catch {
                Write-Warning "Cannot remove stale NFRP block rule $($br.DisplayName): $($_.Exception.Message)"
            }
        }
    }
    if ($staleBlocks -gt 0) { Write-Host "Removed stale NFRP block rules: $staleBlocks" }

    $exes = @(Get-NfrpExecutables -Root $Root -RepoRoot $RepoRoot)
    if ($exes.Count -eq 0) {
        Write-Host 'No NFRP server/test executables found; nothing to allow.'
        return
    }
    foreach ($exe in $exes) {
        $hash = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash.Substring(0, 12)
        $name = "$prefix$hash"
        $existing = Get-NetFirewallRule -DisplayName $name -ErrorAction SilentlyContinue
        if (-not $existing) {
            New-NetFirewallRule -DisplayName $name -Direction Inbound -Program $exe.FullName `
                -Action Allow -Profile Any -Protocol Any -Enabled True `
                -Description 'Temporary NFRP test allow rule; removed by windows-test-firewall.ps1' | Out-Null
        }
    }
    Write-Host "NFRP temporary firewall rules active: $($exes.Count)"
}

$isTest = $Test -or $Add -or $Remove
if (-not $isTest) {
    Write-Host 'Usage: windows-test-firewall.ps1 -Test [cargo args...] | -Add | -Remove'
    exit 2
}
if (-not (Test-Admin)) {
    if ($Remove) {
        Write-Host 'Run this script from an elevated PowerShell to remove firewall rules.'
        exit 1
    }
    # Relaunch elevated once. -Test keeps its cargo args; -Add just adds.
    $exe = (Get-Process -Id $PID).Path
    $argList = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', "`"$PSCommandPath`"")
    if ($Test) { $argList += '-Test' }
    if ($Add) { $argList += '-Add' }
    if ($Remove) { $argList += '-Remove' }
    if ($TargetDir) { $argList += @('-TargetDir', "`"$TargetDir`"") }
    if ($CargoArgs.Count -gt 0) { $argList += @('--') + $CargoArgs }
    Write-Host 'Elevating for temporary NFRP firewall rules...'
    $proc = Start-Process -FilePath $exe -ArgumentList $argList -Verb RunAs -Wait -PassThru
    exit $proc.ExitCode
}

try {
    if ($Test) {
        Remove-TempFirewallRules | Out-Null
        Add-TempFirewallRules -Root $TargetDir -RepoRoot (Get-Location).Path
        $cargo = Get-Command cargo -ErrorAction SilentlyContinue
        if (-not $cargo) { throw 'cargo not found in PATH' }
        $cargoArgs2 = @('test', '--workspace') + $CargoArgs
        Write-Host ("Running: cargo " + ($cargoArgs2 -join ' '))
        & cargo @cargoArgs2
        $code = $LASTEXITCODE
        exit $code
    } elseif ($Add) {
        Add-TempFirewallRules -Root $TargetDir -RepoRoot (Get-Location).Path
    } elseif ($Remove) {
        Remove-TempFirewallRules
    }
} finally {
    if ($Test) {
        Remove-TempFirewallRules
    }
}
