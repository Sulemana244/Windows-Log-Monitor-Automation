# Define the 'Red Flag' Event IDs for your monitoring tool
$CriticalEvents = @{
    'Security'   = @(4625, 4720, 4722) # Failed Logon, Account Created, Account Enabled
    'System'     = @(7045)             # New Service Installed (Potential Persistence)
    'Microsoft-Windows-PowerShell/Operational' = @(4104) # Script Block Logging
}

function Get-SecurityAlerts {
    Write-Host "--- Scanning Windows Logs for Suspicious Activity ---" -ForegroundColor Cyan
    
    foreach ($Log in $CriticalEvents.Keys) {
        $IDs = $CriticalEvents[$Log]
        try {
            # This is the 'engine' that filters the logs
            Get-WinEvent -FilterHashtable @{LogName=$Log; Id=$IDs} -ErrorAction SilentlyContinue | 
            Select-Object TimeCreated, Id, LevelDisplayName, Message
        } catch {
            Write-Warning "Could not access the $Log log. Try running VS Code as Administrator."
        }
    }
}

# This line actually runs the function so you can see the results
# Define the path where the report will be saved
$ReportPath = "$PSScriptRoot\Security_Alert_Report.csv"

# Run the detection and save it to a CSV file
$Results = Get-SecurityAlerts 

if ($Results) {
    $Results | Export-Csv -Path $ReportPath -NoTypeInformation
    Write-Host "Success! Report saved to: $ReportPath" -ForegroundColor Green
} else {
    Write-Host "No suspicious events found during this scan." -ForegroundColor Yellow
}