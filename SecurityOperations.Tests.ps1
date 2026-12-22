# Run with: powershell -ExecutionPolicy Bypass -File .\SecurityOperations.Tests.ps1
# These tests need no administrator rights and change nothing on the system.

. "$PSScriptRoot\SecurityOperations.ps1" -Quiet -MITREMapping

$failed = 0
function Assert-Equal {
    param([string]$Name, $Actual, $Expected)
    if ("$Actual" -eq "$Expected") {
        Write-Host "PASS  $Name" -ForegroundColor Green
    } else {
        Write-Host "FAIL  $Name (expected '$Expected', got '$Actual')" -ForegroundColor Red
        $script:failed++
    }
}

$folder = Join-Path ([IO.Path]::GetTempPath()) "winsoc test $PID"
New-Item -ItemType Directory -Path $folder | Out-Null
try {
    $program = Join-Path $folder "my app.exe"
    Set-Content -Path $program -Value "test"

    Assert-Equal "quoted path" (Resolve-CommandPath "`"$program`" -run") $program
    Assert-Equal "unquoted path with spaces" (Resolve-CommandPath "$program -k netsvcs") $program
    Assert-Equal "environment variable" (Resolve-CommandPath '%SystemRoot%\System32\svchost.exe -k x') "$env:SystemRoot\System32\svchost.exe"
    Assert-Equal "driver path" (Resolve-CommandPath '\SystemRoot\System32\ntoskrnl.exe') "$env:SystemRoot\System32\ntoskrnl.exe"
    Assert-Equal "empty path" (Resolve-CommandPath "") ""

    Assert-Equal "encoded command" (Test-SuspiciousCommand "powershell -enc SQBFAFgAIAAoAE4AZQB3AA==") "encoded PowerShell command"
    Assert-Equal "temp folder" (Test-SuspiciousCommand 'C:\Users\a\AppData\Local\Temp\x.exe') "runs from a temp folder"
    Assert-Equal "normal program" (Test-SuspiciousCommand '"C:\Program Files\App\app.exe" --start') ""
    Assert-Equal "template folder is not temp" (Test-SuspiciousCommand 'C:\Program Files\Templates\app.exe') ""

    Assert-Equal "finds a stored password" (Find-StoredCredential 'DB_PASSWORD=hunter2hunter2') "DB_PASSWORD"
    Assert-Equal "finds a JSON key" (Find-StoredCredential '{"api_key": "abc123def456"}') "api_key"
    Assert-Equal "ignores placeholders" (Find-StoredCredential 'API_KEY=your_key_here') ""
    Assert-Equal "ignores variables and calls" (Find-StoredCredential '$token = $env:TOKEN; password: ${{ secrets.PW }}; $pwd = Get-Pw(1)') ""

    $SeverityFilter = "High"
    Assert-Equal "filter keeps critical" (Test-SeverityIncluded "Critical") $true
    Assert-Equal "filter drops medium" (Test-SeverityIncluded "Medium") $false
    $SeverityFilter = "All"

    Add-Finding -Title "Low <b>" -Description "one`ntwo" -Severity "Low" -MITRE "T1110"
    Add-Finding -Title "Top" -Description "x" -Severity "Critical"
    Assert-Equal "MITRE name is included" $Script:Findings[0].MITRE "T1110 - Brute Force"

    Export-SecurityReport -Format All -ReportPath $folder
    $html = Get-Content (Join-Path $folder "*.html") -Raw
    $json = Get-Content (Join-Path $folder "*.json") -Raw | ConvertFrom-Json
    $csv = @(Import-Csv (Get-Item (Join-Path $folder "*.csv")).FullName)
    Assert-Equal "HTML is escaped" ($html -match 'Low &lt;b&gt;') $true
    Assert-Equal "HTML lists critical first" ($html.IndexOf('>Top<') -lt $html.IndexOf('Low &lt;b')) $true
    Assert-Equal "JSON has both findings" $json.Findings.Count 2
    Assert-Equal "CSV has both findings" $csv.Count 2

    $before = @{ Registry = @{ 'Run|A' = 'a.exe'; 'Run|B' = 'b.exe' }; Processes = @{} }
    $after = @{ Registry = @{ 'Run|A' = 'a.exe'; 'Run|C' = 'C:\Temp\c.exe' }; Processes = @{} }
    Compare-MonitorSnapshot -Before $before -After $after 6>$null
    Assert-Equal "monitor reports one addition and one removal" $Script:Alerts.Count 2
    Assert-Equal "risky addition is critical" @($Script:Alerts | Where-Object { $_.Severity -eq "Critical" }).Count 1
} finally {
    Remove-Item -LiteralPath $folder -Recurse -Force
}

if ($failed) { Write-Host "`n$failed test(s) failed" -ForegroundColor Red; exit 1 }
Write-Host "`nAll tests passed" -ForegroundColor Green
