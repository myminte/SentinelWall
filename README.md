# SentinelWall 🛡️

**SentinelWall** is a lightweight, full-system **Windows Kernel Firewall (WFP) + Real-Time Activity Map + Credential & Screen-Capture Guard** written in **Rust**.

## Features
- **Kernel-Level Firewall (Windows Filtering Platform — WFP):** Real-time outbound & inbound IPv4/IPv6 blocking per `.exe` with persistent rules (`C:\ProgramData\SentinelWall\sentinel_rules.json`).
- **Real-Time ETW Activity Map:** Monitors live file access (`Kernel-File`), outbound network byte bursts (`Kernel-Network`), and DNS resolutions (`DNS-Client`) rendered in an interactive **3-Zone Grouped Map** or **Network Web Graph** (Thai & English UI + Light/Dark mode).
- **Windows Credential & Password Vault Shield:** Protects Windows `SAM`/`SECURITY`/`SYSTEM` hives, Windows Credentials & Vault, DPAPI Master Keys, Chrome/Edge/Brave/Opera/Vivaldi/Firefox password & cookie databases, SSH/AWS/Git/Discord/Telegram keys — with **Auto-Block** on unauthorized access.
- **Screen-Capture & Upload Spike Guard (`SmartGuard`):** Detects Windows Graphics Capture usage and rapid outbound upload spikes (configurable down to `1 KB`) to stop covert screenshot exfiltration.
- **Auto-Updating Threat Intelligence DB:** Automatically downloads and caches 57,000+ verified malicious domains & botnet/C2 IPs (IPsum Level 3+, URLhaus, Phishing Filter) every 24 hours with instant auto-blocking.
- **Native Desktop App + System Tray + Auto-Start:** Runs silently in the Windows System Tray with native Windows desktop popup alerts, standalone desktop app window, and Admin auto-start on logon.

## Download & Install
Download **`SentinelWall-Setup-1.0.0.exe`** from the [Releases](../../releases) page and run the installer.

## Build from Source
Requirements: Windows 10/11 (x64), Rust toolchain (`rustc` / `cargo`), Visual Studio Build Tools, and Inno Setup 6 (optional, for installer).

```powershell
cargo build --release
```

To build the Windows installer (`dist\SentinelWall-Setup-1.0.0.exe`):
```powershell
ISCC.exe installer\SentinelWall.iss
```
