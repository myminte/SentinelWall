; SentinelWall Windows Installer Script (Inno Setup 6)

#define MyAppName "SentinelWall"
#define MyAppVersion "1.0.2"
#define MyAppPublisher "SentinelWall Security"
#define MyAppExeName "sentinel-firewall.exe"

[Setup]
AppId={{9B4D8F21-3C7E-4A12-8F5B-2E9C7D1A4088}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DefaultGroupName={#MyAppName}
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=SentinelWall-Setup-{#MyAppVersion}
SetupIconFile=..\assets\sentinelwall.ico
UninstallDisplayIcon={app}\sentinelwall.ico
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
DisableProgramGroupPage=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut (สร้างไอคอนบนหน้าจอ Desktop)"; GroupDescription: "Additional icons:"; Flags: checkedonce
Name: "autostart"; Description: "Start SentinelWall automatically with Windows (รันอัตโนมัติทุกครั้งที่เปิดเครื่อง)"; GroupDescription: "Startup:"; Flags: checkedonce

[Files]
Source: "..\target\release\{#MyAppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\sentinelwall.ico"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\assets\sentinelwall.png"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\sentinelwall.ico"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\sentinelwall.ico"; Tasks: desktopicon

[Run]
; Stop any previous instance cleanly before registering task
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Get-Process -Name 'sentinel-firewall' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated
; Register Admin Auto-Start Scheduled Task if selected
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$a = New-ScheduledTaskAction -Execute '{app}\{#MyAppExeName}' -Argument '--background' -WorkingDirectory '{app}'; $t = New-ScheduledTaskTrigger -AtLogOn; $p = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest; $s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Seconds 0); Register-ScheduledTask -TaskName 'SentinelWallAutoStart' -Action $a -Trigger $t -Principal $p -Settings $s -Force"""; Tasks: autostart; Flags: runhidden waituntilterminated
; Launch SentinelWall after install
Filename: "{app}\{#MyAppExeName}"; Description: "Launch {#MyAppName} now (เปิดใช้งาน SentinelWall ทันที)"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""Get-Process -Name 'sentinel-firewall' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Unregister-ScheduledTask -TaskName 'SentinelWallAutoStart' -Confirm:$false -ErrorAction SilentlyContinue"""; Flags: runhidden waituntilterminated
