<#
    PurpleLoop Detection #3 - ClickFix / paste-and-run SAFE lab simulation (v2)
    MITRE ATT&CK: T1204.004 (Malicious Copy and Paste)

    v2 drives the REAL Windows Run dialog (owned by explorer.exe) via Shell.FileRun()
    plus SendKeys, so the pasted command runs with explorer.exe as its parent AND is
    recorded in RunMRU by explorer - exactly like a real ClickFix victim. This is the
    only faithful reproduction; the v1 COM ShellExecute shortcut did not reparent.

    REQUIREMENTS:
      - Run on an INTERACTIVE desktop session (the office02 console), NOT over SSH.
      - Do not touch the keyboard/mouse while it types.
      - For the RunMRU rule (100523) to fire, Sysmon must monitor RunMRU - see
        ../sysmon/sysmon-clickfix-runmru.xml. The explorer-parent rules (100520-100522)
        fire from ordinary Sysmon process-creation and need no config change.

    All commands are BENIGN (Write-Host / a GET to example.com / mshta that closes).

    Usage:
      .\simulate.ps1                 # all variants
      .\simulate.ps1 -Variant ps     # one: ps | iwr | cmd | mshta
#>

param(
    [ValidateSet('all','ps','iwr','cmd','mshta')] [string]$Variant = 'all',
    [int]$DelayMs = 900
)

Add-Type -AssemblyName System.Windows.Forms
$shell = New-Object -ComObject Shell.Application

function ConvertTo-SendKeys([string]$s) {
    foreach ($c in '{','}','(',')','+','^','%','~','[',']') { $s = $s.Replace($c, ('{0}{1}{2}' -f '{', $c, '}')) }
    return $s
}

function Invoke-RunDialog([string]$cmd) {
    $shell.FileRun()                                             # real Run dialog (explorer-owned)
    Start-Sleep -Milliseconds $DelayMs
    [System.Windows.Forms.SendKeys]::SendWait('^a')             # clear any prefilled text
    Start-Sleep -Milliseconds 150
    [System.Windows.Forms.SendKeys]::SendWait((ConvertTo-SendKeys $cmd))
    Start-Sleep -Milliseconds 250
    [System.Windows.Forms.SendKeys]::SendWait('{ENTER}')
    Start-Sleep -Milliseconds 800
    Write-Host "    ran via Run dialog: $cmd"
}

Write-Host "=== PurpleLoop ClickFix (paste-and-run) sim v2 - REAL Run dialog, BENIGN ===" -ForegroundColor Yellow
Write-Host "[!] Hands off the keyboard and mouse while it types." -ForegroundColor Yellow
Start-Sleep -Seconds 2

if ($Variant -in 'all','ps') {
    Write-Host "`n[*] Variant 1: PowerShell, hidden window" -ForegroundColor Cyan
    Invoke-RunDialog 'powershell -NoProfile -WindowStyle Hidden -Command Write-Host clickfix-sim-variant1'
}
if ($Variant -in 'all','iwr') {
    Write-Host "`n[*] Variant 2: PowerShell download cradle (benign GET to example.com)" -ForegroundColor Cyan
    Invoke-RunDialog 'powershell -nop -w hidden -Command iwr http://example.com -UseBasicParsing'
}
if ($Variant -in 'all','cmd') {
    Write-Host "`n[*] Variant 3: cmd + curl (benign GET to example.com)" -ForegroundColor Cyan
    Invoke-RunDialog 'cmd /c curl -s http://example.com'
}
if ($Variant -in 'all','mshta') {
    Write-Host "`n[*] Variant 4: mshta (benign, closes immediately)" -ForegroundColor Cyan
    Invoke-RunDialog 'mshta vbscript:Close()'
}

Write-Host "`n[i] DOCUMENTED GAP (not simulated): Windows Terminal variant - no Run dialog," -ForegroundColor DarkGray
Write-Host "    no RunMRU, no explorer parent. Only Script Block Logging (100526) can see it." -ForegroundColor DarkGray

Write-Host "`n[+] Done. Commands ran under explorer.exe and are recorded in RunMRU." -ForegroundColor Green
Write-Host "    Check Wazuh: rule.groups:clickfix  (expect 100520-100522; +100523/100524 once Sysmon watches RunMRU)" -ForegroundColor Green
