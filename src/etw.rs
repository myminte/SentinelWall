use crate::detector::{
    inspect_file_event, inspect_malware_connection, inspect_privacy_sensor, inspect_upload_bytes,
};
use crate::models::{FirewallPolicy, NetworkConnectionRecord};
use crate::state::{AppState, ProcessEntry};
use chrono::Utc;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::windows::ffi::OsStrExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tracing::{info, warn};

#[cfg(windows)]
use windows::core::{GUID, PCWSTR, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, ERROR_SUCCESS, FILETIME, INVALID_HANDLE_VALUE};
#[cfg(windows)]
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_TCPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
#[cfg(windows)]
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
#[cfg(windows)]
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
#[cfg(windows)]
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW, CONTROLTRACE_HANDLE,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    TRACE_LEVEL_INFORMATION, WNODE_FLAG_TRACED_GUID,
};
#[cfg(windows)]
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
#[cfg(windows)]
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER, KEY_READ,
    REG_VALUE_TYPE,
};
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

// Global state pointer for ETW C callback
static GLOBAL_ETW_STATE: OnceLock<Arc<AppState>> = OnceLock::new();
static DEVICE_DRIVE_MAP: OnceLock<Vec<(String, String)>> = OnceLock::new();

// Microsoft-Windows-Kernel-File: {EDD08927-9CC4-4E65-B970-C2560FB5C289}
#[cfg(windows)]
const KERNEL_FILE_PROVIDER: GUID = GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289);
// Microsoft-Windows-Kernel-Network: {7DD42A49-5329-4832-8DFD-43D979153A88}
#[cfg(windows)]
const KERNEL_NETWORK_PROVIDER: GUID = GUID::from_u128(0x7DD42A49_5329_4832_8DFD_43D979153A88);
// Microsoft-Windows-DNS-Client: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
#[cfg(windows)]
const DNS_CLIENT_PROVIDER: GUID = GUID::from_u128(0x1C95126E_7EEA_49A9_A3FE_A378B03DDB4D);

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn get_device_drive_map() -> &'static Vec<(String, String)> {
    DEVICE_DRIVE_MAP.get_or_init(|| {
        let mut map = Vec::new();
        #[cfg(windows)]
        unsafe {
            for letter in b'A'..=b'Z' {
                let drive = format!("{}:", letter as char);
                let drive_w = to_wide_null(&drive);
                let mut buf = [0u16; 260];
                let len = QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut buf));
                if len > 0 {
                    let end = buf.iter().position(|&c| c == 0).unwrap_or(len as usize);
                    let dev = String::from_utf16_lossy(&buf[..end]).to_lowercase();
                    if !dev.is_empty() {
                        map.push((dev, drive));
                    }
                }
            }
        }
        map
    })
}

fn translate_nt_path(nt_path: &str) -> String {
    let lower = nt_path.to_lowercase();
    for (dev, drive) in get_device_drive_map() {
        if lower.starts_with(dev) {
            return format!("{}{}", drive, &nt_path[dev.len()..]);
        }
    }
    if let Some(stripped) = nt_path.strip_prefix("\\??\\") {
        return stripped.to_string();
    }
    nt_path.to_string()
}

pub fn lookup_process_instant(pid: u32) -> Option<(String, String)> {
    #[cfg(windows)]
    unsafe {
        let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = [0u16; 512];
        let mut size = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(
            hproc,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        )
        .is_ok();
        let _ = CloseHandle(hproc);
        if ok && size > 0 {
            let path = String::from_utf16_lossy(&buf[..size as usize]);
            let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
            return Some((name, path));
        }
        None
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        None
    }
}

/// Starts background polling for Processes, TCP Connections (IPv4/IPv6), and Windows Screen-Capture status.
pub fn spawn_pollers(state: Arc<AppState>) {
    // Process & Network Poller (every 2 seconds)
    let st1 = state.clone();
    tokio::spawn(async move {
        let mut tick_count: u64 = 0;
        loop {
            refresh_processes(&st1);
            refresh_tcp_connections(&st1);
            check_screen_capture_registry(&st1);

            // Reset 5-second upload burst window every ~6 seconds (3 ticks)
            tick_count += 1;
            if tick_count % 3 == 0 {
                let mut procs = st1.processes.write().unwrap();
                for p in procs.values_mut() {
                    p.bytes_sent_window = 0;
                }
            }

            // Broadcast live snapshot to connected WebSocket clients
            if st1.tx.receiver_count() > 0 {
                let snap = st1.build_snapshot();
                if let Ok(json) = serde_json::to_string(&snap) {
                    let _ = st1.tx.send(json);
                }
            }

            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

fn refresh_processes(state: &Arc<AppState>) {
    #[cfg(windows)]
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return;
        };
        if snap == INVALID_HANDLE_VALUE {
            return;
        }

        let mut pe = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut alive_pids = HashMap::new();
        let now = Utc::now();

        if Process32FirstW(snap, &mut pe).is_ok() {
            loop {
                let pid = pe.th32ProcessID;
                let ppid = pe.th32ParentProcessID;
                let name_end = pe
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(pe.szExeFile.len());
                let name = String::from_utf16_lossy(&pe.szExeFile[..name_end]);

                let mut path = String::new();
                let mut started_at = now;
                if let Ok(hproc) = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    let mut buf = [0u16; 512];
                    let mut size = buf.len() as u32;
                    if QueryFullProcessImageNameW(
                        hproc,
                        PROCESS_NAME_WIN32,
                        PWSTR(buf.as_mut_ptr()),
                        &mut size,
                    )
                    .is_ok()
                    {
                        path = String::from_utf16_lossy(&buf[..size as usize]);
                    }
                    let mut ct = FILETIME::default();
                    let mut et = FILETIME::default();
                    let mut kt = FILETIME::default();
                    let mut ut = FILETIME::default();
                    if GetProcessTimes(hproc, &mut ct, &mut et, &mut kt, &mut ut).is_ok() {
                        let ticks = ((ct.dwHighDateTime as u64) << 32) | (ct.dwLowDateTime as u64);
                        const EPOCH_DIFF: u64 = 11_644_473_600;
                        let secs = (ticks / 10_000_000).saturating_sub(EPOCH_DIFF) as i64;
                        if let Some(dt) = chrono::DateTime::from_timestamp(secs, 0) {
                            started_at = dt;
                        }
                    }
                    let _ = CloseHandle(hproc);
                }

                alive_pids.insert(pid, (ppid, name, path, started_at));

                if Process32NextW(snap, &mut pe).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);

        let mut newly_spawned: Vec<(u32, String, String)> = Vec::new();
        {
            let mut procs = state.processes.write().unwrap();
            // Retain alive processes
            procs.retain(|pid, _| alive_pids.contains_key(pid));

            for (pid, (ppid, name, path, started_at)) in alive_pids {
                let is_new = !procs.contains_key(&pid);
                if is_new && !path.is_empty() {
                    newly_spawned.push((pid, name.clone(), path.clone()));
                }
                procs
                    .entry(pid)
                    .and_modify(|e| {
                        e.last_seen = now;
                        if e.path.is_empty() && !path.is_empty() {
                            e.path = path.clone();
                        }
                    })
                    .or_insert_with(|| ProcessEntry {
                        pid,
                        parent_pid: ppid,
                        name,
                        path,
                        bytes_sent_total: 0,
                        bytes_sent_window: 0,
                        bytes_recv_total: 0,
                        sensitive_file_hits: 0,
                        screen_capture_active: false,
                        location_access_active: false,
                        alert_count: 0,
                        started_at,
                        last_seen: now,
                    });
            }
        }

        // Zero-Trust Block-First Mode: immediately block unknown newly launched apps outside Windows/Program Files (0 bytes leaked!)
        let zt_enabled = state.config.read().unwrap().zero_trust_new_apps;
        if zt_enabled && !newly_spawned.is_empty() {
            for (pid, name, path) in newly_spawned {
                let low_name = name.to_lowercase();
                let low_path = path.to_lowercase();
                if crate::config::CORE_TRUSTED_PROCESSES.contains(&low_name.as_str())
                    || state.is_trusted_app(&path)
                    || state.get_policy(&path) != FirewallPolicy::Allow
                {
                    continue;
                }
                if low_path.starts_with("c:\\windows\\")
                    || low_path.starts_with("c:\\program files\\")
                    || low_path.starts_with("c:\\program files (x86)\\")
                {
                    continue;
                }
                let dedup = format!("zerotrust:{}", low_path);
                state.record_alert(
                    &dedup,
                    crate::models::AlertSeverity::High,
                    crate::models::AlertCategory::FirewallBlocked,
                    pid,
                    name.clone(),
                    path.clone(),
                    "Zero-Trust Block-First".into(),
                    format!("🔒 Zero-Trust ล็อกแอปใหม่ก่อนออกเน็ต: {}", name),
                    format!(
                        "แอปใหม่ '{}' ({}) ถูกบล็อกออกเน็ตไว้ก่อนตั้งแต่ไบต์แรก (0 B) กด '✅ อนุญาต' หากคุณไว้ใจแอปนี้",
                        name, path
                    ),
                    true,
                );
            }
        }
    }
}

fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}

fn refresh_tcp_connections(state: &Arc<AppState>) {
    #[cfg(windows)]
    unsafe {
        let now = Utc::now();
        let procs_snapshot: HashMap<u32, (String, String)> = {
            let procs = state.processes.read().unwrap();
            procs
                .iter()
                .map(|(&pid, p)| (pid, (p.name.clone(), p.path.clone())))
                .collect()
        };
        let dns_snapshot = state.dns_cache.read().unwrap().clone();

        let mut new_conns: HashMap<String, NetworkConnectionRecord> = HashMap::new();

        // IPv4 TCP table
        let mut size = 0u32;
        let _ = GetExtendedTcpTable(None, &mut size, false, AF_INET.0 as u32, TCP_TABLE_OWNER_PID_ALL, 0);
        if size > 0 {
            let mut buf = vec![0u8; size as usize];
            if GetExtendedTcpTable(
                Some(buf.as_mut_ptr() as *mut _),
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
                let rows = std::slice::from_raw_parts(
                    table.table.as_ptr() as *const MIB_TCPROW_OWNER_PID,
                    table.dwNumEntries as usize,
                );
                for row in rows {
                    if row.dwState != 5 && row.dwState != 3 {
                        // Focus on ESTABLISHED and SYN_SENT
                        continue;
                    }
                    let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr)).to_string();
                    let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr)).to_string();
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    let remote_port = u16::from_be(row.dwRemotePort as u16);
                    let pid = row.dwOwningPid;

                    let (pname, ppath) = procs_snapshot
                        .get(&pid)
                        .cloned()
                        .unwrap_or_else(|| (format!("PID {}", pid), String::new()));
                    let domain = dns_snapshot.get(&remote_ip).cloned();
                    let is_mal = inspect_malware_connection(
                        state,
                        pid,
                        &pname,
                        &ppath,
                        &remote_ip,
                        domain.as_deref(),
                    );
                    let blocked = is_mal || state.get_policy(&ppath) == FirewallPolicy::Block;

                    let key = format!("tcp4:{}:{}:{}", pid, remote_ip, remote_port);
                    new_conns.insert(
                        key,
                        NetworkConnectionRecord {
                            pid,
                            process_name: pname,
                            protocol: "TCP".into(),
                            local_addr: local_ip,
                            local_port,
                            remote_addr: remote_ip,
                            remote_port,
                            remote_domain: domain,
                            state: tcp_state_name(row.dwState).into(),
                            bytes_sent: 0,
                            bytes_recv: 0,
                            last_seen: now,
                            blocked,
                        },
                    );
                }
            }
        }

        // IPv6 TCP table
        let mut size6 = 0u32;
        let _ = GetExtendedTcpTable(
            None,
            &mut size6,
            false,
            AF_INET6.0 as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if size6 > 0 {
            let mut buf6 = vec![0u8; size6 as usize];
            if GetExtendedTcpTable(
                Some(buf6.as_mut_ptr() as *mut _),
                &mut size6,
                false,
                AF_INET6.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            ) == 0
            {
                let table6 = &*(buf6.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
                let rows6 = std::slice::from_raw_parts(
                    table6.table.as_ptr() as *const MIB_TCP6ROW_OWNER_PID,
                    table6.dwNumEntries as usize,
                );
                for row in rows6 {
                    if row.dwState != 5 && row.dwState != 3 {
                        continue;
                    }
                    let local_ip = Ipv6Addr::from(row.ucLocalAddr).to_string();
                    let remote_ip = Ipv6Addr::from(row.ucRemoteAddr).to_string();
                    let local_port = u16::from_be(row.dwLocalPort as u16);
                    let remote_port = u16::from_be(row.dwRemotePort as u16);
                    let pid = row.dwOwningPid;

                    let (pname, ppath) = procs_snapshot
                        .get(&pid)
                        .cloned()
                        .unwrap_or_else(|| (format!("PID {}", pid), String::new()));
                    let domain = dns_snapshot.get(&remote_ip).cloned();
                    let is_mal = inspect_malware_connection(
                        state,
                        pid,
                        &pname,
                        &ppath,
                        &remote_ip,
                        domain.as_deref(),
                    );
                    let blocked = is_mal || state.get_policy(&ppath) == FirewallPolicy::Block;

                    let key = format!("tcp6:{}:{}:{}", pid, remote_ip, remote_port);
                    new_conns.insert(
                        key,
                        NetworkConnectionRecord {
                            pid,
                            process_name: pname,
                            protocol: "TCP6".into(),
                            local_addr: local_ip,
                            local_port,
                            remote_addr: remote_ip,
                            remote_port,
                            remote_domain: domain,
                            state: tcp_state_name(row.dwState).into(),
                            bytes_sent: 0,
                            bytes_recv: 0,
                            last_seen: now,
                            blocked,
                        },
                    );
                }
            }
        }

        let mut conns = state.connections.write().unwrap();
        // Retain recent connections (last 30s) and merge updated active ones
        conns.retain(|_, c| (now - c.last_seen).num_seconds() <= 30);
        for (k, v) in new_conns {
            conns
                .entry(k)
                .and_modify(|existing| {
                    existing.last_seen = v.last_seen;
                    existing.state = v.state.clone();
                    existing.blocked = v.blocked;
                    if existing.remote_domain.is_none() {
                        existing.remote_domain = v.remote_domain.clone();
                    }
                })
                .or_insert(v);
        }
    }
}

fn check_screen_capture_registry(state: &Arc<AppState>) {
    #[cfg(windows)]
    unsafe {
        let sensors = [
            ("screen_capture", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\graphicsCaptureProgrammatic\\NonPackaged"),
            ("screen_capture", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\graphicsCaptureWithoutBorder\\NonPackaged"),
            ("screen_capture", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\graphicsCaptureProgrammatic"),
            ("screen_capture", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\graphicsCaptureWithoutBorder"),
            ("location", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location\\NonPackaged"),
            ("location", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location"),
            ("webcam", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam\\NonPackaged"),
            ("webcam", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\webcam"),
            ("microphone", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone\\NonPackaged"),
            ("microphone", "Software\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\microphone"),
        ];

        for (kind, sub) in sensors {
            let sub_w = to_wide_null(sub);
            let mut hkey = HKEY::default();
            if RegOpenKeyExW(HKEY_CURRENT_USER, PCWSTR(sub_w.as_ptr()), 0, KEY_READ, &mut hkey)
                != ERROR_SUCCESS
            {
                continue;
            }

            let mut idx = 0u32;
            loop {
                let mut name_buf = [0u16; 260];
                let mut name_len = name_buf.len() as u32;
                let res = RegEnumKeyExW(
                    hkey,
                    idx,
                    PWSTR(name_buf.as_mut_ptr()),
                    &mut name_len,
                    None,
                    PWSTR::null(),
                    None,
                    None,
                );
                if res != ERROR_SUCCESS {
                    break;
                }
                idx += 1;

                let child_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
                if child_name == "NonPackaged" {
                    continue;
                }

                let child_w = to_wide_null(&child_name);
                let mut child_key = HKEY::default();
                if RegOpenKeyExW(hkey, PCWSTR(child_w.as_ptr()), 0, KEY_READ, &mut child_key)
                    == ERROR_SUCCESS
                {
                    let start = read_reg_qword(child_key, "LastUsedTimeStart").unwrap_or(0);
                    let stop = read_reg_qword(child_key, "LastUsedTimeStop").unwrap_or(0);
                    let active = start > 0 && stop == 0;
                    if active {
                        inspect_privacy_sensor(state, kind, &child_name, true);
                    }
                    let _ = RegCloseKey(child_key);
                }
            }
            let _ = RegCloseKey(hkey);
        }
    }
}

#[cfg(windows)]
unsafe fn read_reg_qword(hkey: HKEY, name: &str) -> Option<u64> {
    let name_w = to_wide_null(name);
    let mut val = 0u64;
    let mut size = std::mem::size_of::<u64>() as u32;
    let mut typ = REG_VALUE_TYPE::default();
    if RegQueryValueExW(
        hkey,
        PCWSTR(name_w.as_ptr()),
        None,
        Some(&mut typ),
        Some(&mut val as *mut u64 as *mut u8),
        Some(&mut size),
    ) == ERROR_SUCCESS
    {
        Some(val)
    } else {
        None
    }
}

/// Starts a real-time Windows ETW tracing session for Kernel-File, Kernel-Network, and DNS-Client.
/// Requires Administrator privileges; gracefully skips if non-admin.
pub fn spawn_etw_collector(state: Arc<AppState>) {
    if !state.is_admin {
        warn!("Skipping Kernel ETW collector (requires Administrator). Process & TCP map will still run.");
        return;
    }

    let _ = GLOBAL_ETW_STATE.set(state.clone());

    std::thread::spawn(move || {
        #[cfg(windows)]
        unsafe {
            run_etw_session(state);
        }
    });
}

#[cfg(windows)]
unsafe fn run_etw_session(state: Arc<AppState>) {
    let session_name = "SentinelWallETW";
    let session_name_w = to_wide_null(session_name);

    let prop_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() + (session_name_w.len() * 2) + 64;
    let mut prop_buf = vec![0u8; prop_size];

    let init_props = |buf: &mut [u8]| {
        buf.fill(0);
        let props = &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES);
        props.Wnode.BufferSize = buf.len() as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC
        props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
        props.LoggerNameOffset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>() as u32;
        props.BufferSize = 64;
        props.MinimumBuffers = 8;
        props.MaximumBuffers = 32;
    };

    // Stop any previous stale SentinelWallETW session
    init_props(&mut prop_buf);
    let _ = ControlTraceW(
        CONTROLTRACE_HANDLE { Value: 0 },
        PCWSTR(session_name_w.as_ptr()),
        prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
        EVENT_TRACE_CONTROL_STOP,
    );

    // Start fresh real-time ETW session
    init_props(&mut prop_buf);
    let mut session_handle = CONTROLTRACE_HANDLE { Value: 0 };
    let start_err = StartTraceW(
        &mut session_handle,
        PCWSTR(session_name_w.as_ptr()),
        prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
    );
    if start_err != ERROR_SUCCESS {
        warn!("StartTraceW failed: {:?}", start_err);
        return;
    }

    // Enable Kernel-File provider (Create / Open / Filename)
    let file_err = EnableTraceEx2(
        session_handle,
        &KERNEL_FILE_PROVIDER,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
        TRACE_LEVEL_INFORMATION as u8,
        0x10 | 0x20 | 0x80, // KERNEL_FILE_KEYWORD_FILENAME | FILEIO | CREATE
        0,
        0,
        None,
    );
    if file_err == ERROR_SUCCESS {
        state.etw_file_active.store(true, Ordering::Relaxed);
        info!("ETW Microsoft-Windows-Kernel-File enabled.");
    }

    // Enable Kernel-Network provider (TCP/UDP Send & Recv byte counters)
    let net_err = EnableTraceEx2(
        session_handle,
        &KERNEL_NETWORK_PROVIDER,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
        TRACE_LEVEL_INFORMATION as u8,
        0x10 | 0x20 | 0x40 | 0x80,
        0,
        0,
        None,
    );
    if net_err == ERROR_SUCCESS {
        state.etw_net_active.store(true, Ordering::Relaxed);
        info!("ETW Microsoft-Windows-Kernel-Network enabled.");
    }

    // Enable DNS-Client provider (Domain -> IP mapping)
    let _ = EnableTraceEx2(
        session_handle,
        &DNS_CLIENT_PROVIDER,
        EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
        TRACE_LEVEL_INFORMATION as u8,
        0xFFFFFFFFFFFFFFFF,
        0,
        0,
        None,
    );

    let mut session_name_mut = session_name_w.clone();
    let mut logfile = EVENT_TRACE_LOGFILEW::default();
    logfile.LoggerName = PWSTR(session_name_mut.as_mut_ptr());
    logfile.Anonymous1.ProcessTraceMode =
        PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    logfile.Anonymous2.EventRecordCallback = Some(etw_event_callback);

    let trace_handle: PROCESSTRACE_HANDLE = OpenTraceW(&mut logfile);
    if trace_handle.Value == u64::MAX {
        warn!("OpenTraceW failed.");
        return;
    }

    info!("ETW real-time event loop started.");
    let handles = [trace_handle];
    let _ = ProcessTrace(&handles, None, None);
}

#[cfg(windows)]
unsafe extern "system" fn etw_event_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    let Some(state) = GLOBAL_ETW_STATE.get() else {
        return;
    };

    let pid = rec.EventHeader.ProcessId;
    let provider = rec.EventHeader.ProviderId;
    let event_id = rec.EventHeader.EventDescriptor.Id;
    let data_len = rec.UserDataLength as usize;
    if data_len == 0 || rec.UserData.is_null() {
        return;
    }
    let data = std::slice::from_raw_parts(rec.UserData as *const u8, data_len);

    if provider == KERNEL_FILE_PROVIDER {
        // Event IDs 10 (NameCreate), 12 (Create), 30 (CreateNewFile) contain UTF-16LE NT file paths
        if event_id == 10 || event_id == 12 || event_id == 30 {
            if let Some(raw_path) = extract_utf16_path(data) {
                let dos_path = translate_nt_path(&raw_path);
                let op = match event_id {
                    10 => "OPEN",
                    12 => "CREATE/READ",
                    _ => "FILE_ACCESS",
                };
                inspect_file_event(state, pid, &dos_path, op);
            }
        }
    } else if provider == KERNEL_NETWORK_PROVIDER {
        // Event IDs 10 (TcpIpSendIPV4), 26 (TcpIpSendIPV6), 42 (UdpIpSendIPV4), 58 (UdpIpSendIPV6)
        // Standard Kernel-Network Send layout: PID (u32) at offset 0, Size (u32) at offset 4
        if (event_id == 10 || event_id == 26 || event_id == 42 || event_id == 58) && data.len() >= 8
        {
            let ev_pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]) as u64;
            let target_pid = if ev_pid != 0 { ev_pid } else { pid };
            if size > 0 && size < 50_000_000 {
                inspect_upload_bytes(state, target_pid, size, "Outbound Network");
            }
        }
    } else if provider == DNS_CLIENT_PROVIDER {
        // Event ID 3008 (Query Completed): UTF-16LE strings contain QueryName and QueryResults (IPs)
        if event_id == 3008 {
            let strings = extract_utf16_strings(data);
            if strings.len() >= 2 {
                let domain = strings[0].trim().to_string();
                if domain.contains('.') && !domain.contains(' ') {
                    for s in strings.iter().skip(1) {
                        for token in s.split([';', ',', ' ']) {
                            let clean = token.trim().trim_start_matches("type: 5 ");
                            if clean.parse::<Ipv4Addr>().is_ok()
                                || clean.parse::<Ipv6Addr>().is_ok()
                            {
                                state.record_dns(clean.to_string(), domain.clone());
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Fast, zero-dependency extractor for UTF-16LE NT/DOS file paths inside ETW Kernel-File payloads.
fn extract_utf16_path(data: &[u8]) -> Option<String> {
    if data.len() < 12 {
        return None;
    }
    // Look for UTF-16LE `\Device\` or `\??\` or `:\`
    let u16_len = data.len() / 2;
    let mut words = Vec::with_capacity(u16_len);
    for i in 0..u16_len {
        words.push(u16::from_le_bytes([data[i * 2], data[i * 2 + 1]]));
    }

    let mut start = None;
    for i in 0..words.len().saturating_sub(4) {
        if words[i] == b'\\' as u16
            && ((words[i + 1] == b'D' as u16 && words[i + 2] == b'e' as u16)
                || (words[i + 1] == b'?' as u16 && words[i + 2] == b'?' as u16))
        {
            start = Some(i);
            break;
        }
    }

    let s = start?;
    let end = words[s..]
        .iter()
        .position(|&c| c == 0)
        .map(|off| s + off)
        .unwrap_or(words.len());
    if end <= s + 4 {
        return None;
    }
    Some(String::from_utf16_lossy(&words[s..end]))
}

fn extract_utf16_strings(data: &[u8]) -> Vec<String> {
    let mut result = Vec::new();
    let u16_len = data.len() / 2;
    let mut current = Vec::new();
    for i in 0..u16_len {
        let w = u16::from_le_bytes([data[i * 2], data[i * 2 + 1]]);
        if w == 0 {
            if current.len() >= 4 {
                let s = String::from_utf16_lossy(&current);
                if s.chars().all(|c| !c.is_control()) {
                    result.push(s);
                }
            }
            current.clear();
        } else if (0x20..=0x7E).contains(&w) {
            current.push(w);
        } else {
            current.clear();
        }
    }
    result
}
