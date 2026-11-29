<#
    PurpleLoop Detection #3 - ClickFix / paste-and-run SAFE lab simulation
    MITRE ATT&CK: T1204.004 (Malicious Copy and Paste)

    What it does (all BENIGN - no real payload, no malware download):
      1. Writes a representative command into the Run dialog history (RunMRU), exactly as
         explorer.exe does when a user pastes into Win+R and presses Enter.
      2. Launches a benign interpreter through the Windows shell (Shell.Application), so the
         parent process is explorer.exe - reproducing the real ClickFix parentage.

    Run on an ISOLATED lab Windows VM (office01 / office02). Take a snapshot first.
    Expected Wazuh rules: 100523 (RunMRU), 100520/100521 (explorer child), 100522 (bad args),
    100524 (correlation = critical).

    Usage:
      .\simulate.ps1                 # runs all variants, then cleans up
      .\simulate.ps1 -Variant ps     # one variant: ps | iwr | cmd | mshta
      .\simulate.ps1 -NoCleanup      # leave the RunMRU test values in place
#>

param(
    [ValidateSet('all','ps','iwr','cmd','mshta')]
    [string]$Variant = 'all',
    [switch]$NoCleanup
)

$ErrorActionPreference = 'Continue'
$RunKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU'
$shell  = New-Object -ComObject Shell.Application

function Write-Banner($t) { Write-Host "`n[*] $t" -ForegroundColor Cyan }

function Invoke-PasteAndRun {
    param([string]$Slot, [string]$RunMRUText, [string]$Exe, [string]$Args)
    # 1) the paste artifact: write the command into RunMRU (explorer writes the '\1' suffix)
    New-Item -Path $RunKey -Force | Out-Null
    New-ItemProperty -Path $RunKey -Name $Slot -Value ($RunMRUText + '\1') -PropertyType String -Force | Out-Null
    Write-Host "    RunMRU[$Slot] = $RunMRUText"
    # 2) the execution: launch via the shell so the PARENT is explorer.exe (not this script)
    $shell.ShellExecute($Exe, $Args, '', 'open', 0)
    Start-Sleep -Milliseconds 800
}

Write-Host "=== PurpleLoop ClickFix (paste-and-run) simulation - BENIGN ===" -ForegroundColor Yellow
$slots = @()

if ($Variant -in 'all','ps') {
    Write-Banner "Variant 1: PowerShell, hidden window, encoded-style (benign Write-Host)"
    Invoke-PasteAndRun 'z' 'powershell -NoProfile -WindowStyle Hidden -Command "Write-Host clickfix-sim"' `
        'powershell.exe' '-NoProfile -WindowStyle Hidden -Command "Write-Host clickfix-sim-variant1"'
    $slots += 'z'
}
if ($Variant -in 'all','iwr') {
    Write-Banner "Variant 2: PowerShell download cradle (benign GET to example.com, no execution)"
    Invoke-PasteAndRun 'y' 'powershell -nop -w hidden iwr http://example.com' `
        'powershell.exe' '-NoProfile -WindowStyle Hidden -Command "Invoke-WebRequest http://example.com -UseBasicParsing | Out-Null; Write-Host clickfix-sim-variant2"'
    $slots += 'y'
}
if ($Variant -in 'all','cmd') {
    Write-Banner "Variant 3: cmd + curl (benign GET to example.com)"
    Invoke-PasteAndRun 'x' 'cmd /c curl http://example.com' `
        'cmd.exe' '/c curl.exe -s http://example.com >NUL & echo clickfix-sim-variant3'
    $slots += 'x'
}
if ($Variant -in 'all','mshta') {
    Write-Banner "Variant 4: mshta (benign - closes immediately)"
    Invoke-PasteAndRun 'w' 'mshta vbscript:Close()' `
        'mshta.exe' 'vbscript:Close()'
    $slots += 'w'
}

Write-Host "`n[i] DOCUMENTED GAP (not simulated): the Windows Terminal variant pastes the command" -ForegroundColor DarkGray
Write-Host "    straight into an open PowerShell tab - no Run dialog, no RunMRU, no explorer parent." -ForegroundColor DarkGray
Write-Host "    Only Script Block Logging (rule 100526) can catch that path. See README." -ForegroundColor DarkGray

if (-not $NoCleanup) {
    Start-Sleep -Seconds 2
    Write-Banner "Cleanup: removing RunMRU test values"
    foreach ($s in $slots) { Remove-ItemProperty -Path $RunKey -Name $s -ErrorAction Ignore }
    Write-Host "    done."
} else {
    Write-Host "`n[!] -NoCleanup set: RunMRU test values left in place." -ForegroundColor Yellow
}

Write-Host "`n[+] Simulation complete. Check Wazuh: rule.groups:clickfix" -ForegroundColor Green
