# =============================================================
# 02_split_for_import.ps1 - Split the dataset into NDJSON parts for Kibana upload
# =============================================================

$src    = (Get-ChildItem "C:\DFIR\apt29\extracted\*.json")[0].FullName
$outDir = "C:\DFIR\apt29\import"

New-Item -ItemType Directory -Path $outDir -Force | Out-Null

$i = 0
Get-Content $src -Encoding UTF8 -ReadCount 40000 | ForEach-Object {
    $i++
    $path = Join-Path $outDir ("apt29_day1_part{0:D2}.ndjson" -f $i)
    [System.IO.File]::WriteAllLines($path, [string[]]$_)
}

Get-ChildItem $outDir | Select-Object Name, Length