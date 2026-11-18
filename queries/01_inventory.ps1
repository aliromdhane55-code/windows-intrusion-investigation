# =============================================================
# 01_inventory.ps1 - Evidence inventory, OTRF APT29 Day 1 dataset
# Usage: powershell -ExecutionPolicy Bypass -File .\queries\01_inventory.ps1
# =============================================================

# --- Settings: adjust these paths if your folders are different ---
$DataDir = "C:\DFIR\apt29"
$OutDir  = "C:\DFIR\windows-intrusion-investigation\docs\02-evidence-inventory"

# --- 1. Integrity ---
Write-Host "`n[1] Integrity" -ForegroundColor Cyan
$zip  = "$DataDir\raw\apt29_evals_day1_manual.zip"
$json = (Get-ChildItem "$DataDir\extracted\*.json")[0]
"ZIP  SHA-256: " + (Get-FileHash $zip -Algorithm SHA256).Hash
"JSON file   : " + $json.Name
"JSON size   : " + $json.Length + " bytes"
"JSON SHA-256: " + (Get-FileHash $json.FullName -Algorithm SHA256).Hash

# --- 2. Load all events ---
Write-Host "`n[2] Loading events (a few minutes)..." -ForegroundColor Cyan
$events = Get-Content $json.FullName | ForEach-Object { $_ | ConvertFrom-Json }
"Total events: " + $events.Count

# --- 3. Time range ---
Write-Host "`n[3] Time range" -ForegroundColor Cyan
$t = $events.EventTime | Sort-Object
"First EventTime (UTC-4): " + $t[0]
"Last  EventTime (UTC-4): " + $t[-1]

# --- 4. Hosts and collector ---
Write-Host "`n[4] Events per host and per collector" -ForegroundColor Cyan
$events | Group-Object Hostname | Sort-Object Count -Descending | Select-Object Count, Name | Format-Table -AutoSize
$events | Group-Object host | Select-Object Count, Name | Format-Table -AutoSize

# --- 5. Export inventory tables to CSV ---
Write-Host "`n[5] Exporting CSV files" -ForegroundColor Cyan
$events | Group-Object Channel, EventID | Sort-Object Count -Descending |
    Select-Object Count, Name | Export-Csv "$OutDir\eventids_by_channel.csv" -NoTypeInformation
$events | Group-Object Hostname, Channel | Sort-Object Name |
    Select-Object Count, Name | Export-Csv "$OutDir\coverage_by_host_channel.csv" -NoTypeInformation
$events | Where-Object {
    ($_.Channel -eq 'Microsoft-Windows-Sysmon/Operational' -and [int]$_.EventID -eq 1) -or
    ($_.Channel -eq 'Security' -and [int]$_.EventID -eq 4688)
} | Group-Object Hostname, Channel | Sort-Object Name |
    Select-Object Count, Name | Export-Csv "$OutDir\process_creation_by_host.csv" -NoTypeInformation
"CSV files written to: " + $OutDir

# --- 6. Key events: present or not observed ---
Write-Host "`n[6] Key Security/System events" -ForegroundColor Cyan
$key = 4624,4625,4648,4672,4698,4720,1102,7045
$events | Where-Object { ($_.Channel -eq 'Security' -or $_.Channel -eq 'System') -and $key -contains [int]$_.EventID } |
    Group-Object Channel, EventID | Select-Object Count, Name | Format-Table -AutoSize

Write-Host "`n[6b] Key Sysmon events" -ForegroundColor Cyan
$sys = 8,17,19,20,21,22
$events | Where-Object { $_.Channel -eq 'Microsoft-Windows-Sysmon/Operational' -and $sys -contains [int]$_.EventID } |
    Group-Object EventID | Select-Object Count, Name | Format-Table -AutoSize