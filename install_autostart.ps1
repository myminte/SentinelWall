$ErrorActionPreference = 'Stop'
$projectDir = "d:\Antigravity Project\Firewall"
$exePath = "$projectDir\target\release\sentinel-firewall.exe"
$iconPath = "$projectDir\assets\sentinelwall.ico"
$logPath = "C:\Users\olo\.gemini\antigravity\brain\92188bc3-c789-4d5f-b489-25a96257f527\scratch\autostart_result.txt"
$out = @()

# 1. Stop any older running instance so the new Admin background service takes over cleanly
Get-Process -Name "sentinel-firewall" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500

# 2. Register Scheduled Task to auto-start silently as Administrator on Windows Logon
$taskName = "SentinelWallAutoStart"
$action = New-ScheduledTaskAction -Execute $exePath -Argument "--background" -WorkingDirectory $projectDir
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
$out += "[OK] Scheduled Task '$taskName' registered (AtLogOn, Admin/Highest, --background)"

# 3. Create Desktop & Start Menu shortcuts with custom icon
$wsh = New-Object -ComObject WScript.Shell
$shortcutPaths = @(
    "$env:USERPROFILE\Desktop\SentinelWall.lnk",
    "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\SentinelWall.lnk"
)
foreach ($sp in $shortcutPaths) {
    $sc = $wsh.CreateShortcut($sp)
    $sc.TargetPath = $exePath
    $sc.WorkingDirectory = $projectDir
    $sc.IconLocation = "$iconPath,0"
    $sc.Description = "SentinelWall - Rust Kernel Firewall & Activity Map"
    $sc.Save()
    $out += "[OK] Shortcut created: $sp"
}

# 4. Start the background service immediately via Scheduled Task (full Admin!)
Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 2
$out += "[OK] Started SentinelWall background engine (Admin WFP + ETW)"

$out | Out-File -FilePath $logPath -Encoding utf8
