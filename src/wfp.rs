use crate::config::normalize_path;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::sync::Mutex;
use tracing::{info, warn};

#[cfg(windows)]
use windows::core::{GUID, PCWSTR, PWSTR};
#[cfg(windows)]
use windows::Win32::Foundation::{CloseHandle, HANDLE};
#[cfg(windows)]
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::{
    FwpmEngineClose0, FwpmEngineOpen0, FwpmFilterAdd0, FwpmFilterDeleteById0, FwpmFreeMemory0,
    FwpmGetAppIdFromFileName0, FwpmSubLayerAdd0, FWP_ACTION_BLOCK, FWP_BYTE_BLOB,
    FWP_CONDITION_VALUE0, FWP_CONDITION_VALUE0_0, FWP_MATCH_EQUAL, FWP_VALUE0,
    FWPM_CONDITION_ALE_APP_ID, FWPM_DISPLAY_DATA0, FWPM_FILTER0, FWPM_FILTER_CONDITION0,
    FWPM_LAYER_ALE_AUTH_CONNECT_V4, FWPM_LAYER_ALE_AUTH_CONNECT_V6,
    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWPM_SESSION0,
    FWPM_SESSION_FLAG_DYNAMIC, FWPM_SUBLAYER0, FWP_BYTE_BLOB_TYPE,
};
#[cfg(windows)]
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
#[cfg(windows)]
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;
#[cfg(windows)]
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, TerminateProcess, PROCESS_TERMINATE,
};

// Unique Sublayer GUID for SentinelWall
#[cfg(windows)]
const SENTINEL_SUBLAYER_GUID: GUID = GUID::from_u128(0x9b4d8f21_3c7e_4a12_8f5b_2e9c7d1a4088);

pub fn is_elevated_admin() -> bool {
    #[cfg(windows)]
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut ret_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
    #[cfg(not(windows))]
    {
        false
    }
}

pub fn kill_process_by_pid(pid: u32) -> Result<(), String> {
    #[cfg(windows)]
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE, false, pid)
            .map_err(|e| format!("OpenProcess({}) failed: {}", pid, e))?;
        let res = TerminateProcess(handle, 1)
            .map_err(|e| format!("TerminateProcess({}) failed: {}", pid, e));
        let _ = CloseHandle(handle);
        res
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
        Err("Unsupported OS".into())
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub struct WfpFirewall {
    #[cfg(windows)]
    engine: Mutex<Option<usize>>, // Store HANDLE.0 as usize for Send+Sync
    filters: Mutex<HashMap<String, Vec<u64>>>,
    active: bool,
}

impl WfpFirewall {
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            if !is_elevated_admin() {
                warn!("Not running as Administrator — WFP Firewall running in Standby/Monitor mode.");
                return Self {
                    engine: Mutex::new(None),
                    filters: Mutex::new(HashMap::new()),
                    active: false,
                };
            }

            unsafe {
                let mut name_w = to_wide_null("SentinelWall WFP Session");
                let mut desc_w = to_wide_null("Real-time Rust Firewall & Exfiltration Blocker");
                let session = FWPM_SESSION0 {
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(name_w.as_mut_ptr()),
                        description: PWSTR(desc_w.as_mut_ptr()),
                    },
                    flags: FWPM_SESSION_FLAG_DYNAMIC,
                    ..Default::default()
                };

                let mut engine_handle = HANDLE::default();
                let err = FwpmEngineOpen0(
                    PCWSTR::null(),
                    RPC_C_AUTHN_WINNT,
                    None,
                    Some(&session),
                    &mut engine_handle,
                );
                if err != 0 {
                    warn!("FwpmEngineOpen0 failed with error code: 0x{:08X}", err);
                    return Self {
                        engine: Mutex::new(None),
                        filters: Mutex::new(HashMap::new()),
                        active: false,
                    };
                }

                // Add SentinelWall Sublayer
                let mut sub_name_w = to_wide_null("SentinelWall Firewall Sublayer");
                let mut sub_desc_w = to_wide_null("Outbound/Inbound App Control Sublayer");
                let sublayer = FWPM_SUBLAYER0 {
                    subLayerKey: SENTINEL_SUBLAYER_GUID,
                    displayData: FWPM_DISPLAY_DATA0 {
                        name: PWSTR(sub_name_w.as_mut_ptr()),
                        description: PWSTR(sub_desc_w.as_mut_ptr()),
                    },
                    weight: 0xFFFE,
                    ..Default::default()
                };
                let sub_err = FwpmSubLayerAdd0(engine_handle, &sublayer, None);
                if sub_err != 0 && sub_err != 0x80320009 {
                    // 0x80320009 = FWP_E_ALREADY_EXISTS
                    warn!("FwpmSubLayerAdd0 returned 0x{:08X}", sub_err);
                }

                info!("WFP Kernel Firewall initialized successfully.");
                Self {
                    engine: Mutex::new(Some(engine_handle.0 as usize)),
                    filters: Mutex::new(HashMap::new()),
                    active: true,
                }
            }
        }
        #[cfg(not(windows))]
        {
            Self {
                filters: Mutex::new(HashMap::new()),
                active: false,
            }
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn block_application(&self, exe_path: &str) -> Result<(), String> {
        let norm = normalize_path(exe_path);
        if norm.is_empty() {
            return Err("Empty executable path".into());
        }

        // Already blocked
        {
            let map = self.filters.lock().unwrap();
            if map.contains_key(&norm) {
                return Ok(());
            }
        }

        #[cfg(windows)]
        {
            let engine_guard = self.engine.lock().unwrap();
            let Some(raw_handle) = *engine_guard else {
                return Err("WFP engine not active (run as Administrator to enforce kernel blocks)".into());
            };
            let engine_handle = HANDLE(raw_handle as *mut _);

            unsafe {
                let path_w = to_wide_null(exe_path);
                let mut app_id: *mut FWP_BYTE_BLOB = std::ptr::null_mut();
                let res = FwpmGetAppIdFromFileName0(PCWSTR(path_w.as_ptr()), &mut app_id);
                if res != 0 || app_id.is_null() {
                    return Err(format!(
                        "FwpmGetAppIdFromFileName0 failed for '{}' (0x{:08X})",
                        exe_path, res
                    ));
                }

                let layers = [
                    FWPM_LAYER_ALE_AUTH_CONNECT_V4,
                    FWPM_LAYER_ALE_AUTH_CONNECT_V6,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
                    FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
                ];

                let mut created_ids = Vec::new();
                let mut filter_name_w = to_wide_null(&format!("SentinelWall Block: {}", exe_path));
                let mut filter_desc_w = to_wide_null("Blocked by SentinelWall WFP Engine");

                for layer in layers {
                    let mut cond = FWPM_FILTER_CONDITION0 {
                        fieldKey: FWPM_CONDITION_ALE_APP_ID,
                        matchType: FWP_MATCH_EQUAL,
                        conditionValue: FWP_CONDITION_VALUE0 {
                            r#type: FWP_BYTE_BLOB_TYPE,
                            Anonymous: FWP_CONDITION_VALUE0_0 { byteBlob: app_id },
                        },
                    };

                    let mut filter = FWPM_FILTER0 {
                        displayData: FWPM_DISPLAY_DATA0 {
                            name: PWSTR(filter_name_w.as_mut_ptr()),
                            description: PWSTR(filter_desc_w.as_mut_ptr()),
                        },
                        layerKey: layer,
                        subLayerKey: SENTINEL_SUBLAYER_GUID,
                        weight: FWP_VALUE0::default(),
                        numFilterConditions: 1,
                        filterCondition: &mut cond,
                        ..Default::default()
                    };
                    filter.action.r#type = FWP_ACTION_BLOCK;

                    let mut filter_id = 0u64;
                    let add_res = FwpmFilterAdd0(engine_handle, &filter, None, Some(&mut filter_id));
                    if add_res == 0 {
                        created_ids.push(filter_id);
                    } else {
                        warn!("FwpmFilterAdd0 failed on layer: 0x{:08X}", add_res);
                    }
                }

                FwpmFreeMemory0(&mut (app_id as *mut _));

                if created_ids.is_empty() {
                    return Err("Failed to add any WFP filter rules".into());
                }

                info!(
                    "WFP blocked application '{}' ({} filters installed)",
                    exe_path,
                    created_ids.len()
                );
                self.filters.lock().unwrap().insert(norm, created_ids);
                Ok(())
            }
        }

        #[cfg(not(windows))]
        {
            Err("WFP is Windows-only".into())
        }
    }

    pub fn unblock_application(&self, exe_path: &str) -> Result<(), String> {
        let norm = normalize_path(exe_path);
        let ids = {
            let mut map = self.filters.lock().unwrap();
            map.remove(&norm)
        };

        let Some(ids) = ids else {
            return Ok(());
        };

        #[cfg(windows)]
        {
            let engine_guard = self.engine.lock().unwrap();
            if let Some(raw_handle) = *engine_guard {
                let engine_handle = HANDLE(raw_handle as *mut _);
                unsafe {
                    for id in ids {
                        let _ = FwpmFilterDeleteById0(engine_handle, id);
                    }
                }
                info!("WFP unblocked application '{}'", exe_path);
            }
        }
        Ok(())
    }

    pub fn blocked_count(&self) -> usize {
        self.filters.lock().unwrap().len()
    }
}

impl Drop for WfpFirewall {
    fn drop(&mut self) {
        #[cfg(windows)]
        {
            if let Ok(mut guard) = self.engine.lock() {
                if let Some(raw_handle) = guard.take() {
                    unsafe {
                        let _ = FwpmEngineClose0(HANDLE(raw_handle as *mut _));
                    }
                }
            }
        }
    }
}
