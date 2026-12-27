Unregister-ScheduledTask -TaskName "SentinelWallAutoStart" -Confirm:$false -ErrorAction SilentlyContinue
Remove-Item "$env:USERPROFILE\Desktop\SentinelWall.lnk" -Force -ErrorAction SilentlyContinue
Remove-Item "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\SentinelWall.lnk" -Force -ErrorAction SilentlyContinue
Write-Output "SentinelWall auto-start and shortcuts removed."
