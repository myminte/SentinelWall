use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use std::process::Command;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::Notify;

#[cfg(windows)]
use windows::core::PCWSTR;
#[cfg(windows)]
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
#[cfg(windows)]
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
#[cfg(windows)]
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_ERROR, NIIF_WARNING,
    NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
#[cfg(windows)]
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, ChangeWindowMessageFilterEx, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
    DestroyMenu, DestroyWindow, DispatchMessageW, GetCursorPos, GetMessageW, LoadIconW,
    PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, TrackPopupMenu,
    TranslateMessage, CW_USEDEFAULT, HICON, IDI_APPLICATION, MF_SEPARATOR, MF_STRING, MSG,
    MSGFLT_ALLOW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_APP, WM_COMMAND, WM_DESTROY,
    WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPEDWINDOW,
};

const WM_TRAYICON: u32 = WM_APP + 1;
const ID_OPEN_APP: usize = 1001;
const ID_OPEN_BROWSER: usize = 1002;
const ID_QUIT: usize = 1003;

static TRAY_SHUTDOWN: OnceLock<Arc<Notify>> = OnceLock::new();
static TRAY_HWND: AtomicUsize = AtomicUsize::new(0);
static WM_TASKBAR_CREATED: AtomicU32 = AtomicU32::new(0);

/// Displays a native Windows desktop notification banner from the SentinelWall System Tray icon.
pub fn show_tray_notification(title: &str, body: &str, critical: bool) {
    #[cfg(windows)]
    {
        let raw = TRAY_HWND.load(Ordering::Relaxed);
        if raw == 0 {
            return;
        }
        unsafe {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: HWND(raw as *mut _),
                uID: 1,
                uFlags: NIF_INFO,
                dwInfoFlags: if critical { NIIF_ERROR } else { NIIF_WARNING },
                ..Default::default()
            };

            let title_w: Vec<u16> = title.encode_utf16().collect();
            let tlen = title_w.len().min(nid.szInfoTitle.len().saturating_sub(1));
            nid.szInfoTitle[..tlen].copy_from_slice(&title_w[..tlen]);

            let body_w: Vec<u16> = body.encode_utf16().collect();
            let blen = body_w.len().min(nid.szInfo.len().saturating_sub(1));
            nid.szInfo[..blen].copy_from_slice(&body_w[..blen]);

            let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }
    #[cfg(not(windows))]
    {
        let _ = (title, body, critical);
    }
}

#[cfg(windows)]
fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

#[cfg(windows)]
unsafe fn build_tray_nid(hwnd: HWND) -> NOTIFYICONDATAW {
    let hinstance = GetModuleHandleW(PCWSTR::null()).unwrap_or_default();
    let hicon: HICON = LoadIconW(hinstance, PCWSTR(1 as *const u16))
        .or_else(|_| LoadIconW(None, IDI_APPLICATION))
        .unwrap_or_default();

    let mut nid = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: 1,
        uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
        uCallbackMessage: WM_TRAYICON,
        hIcon: hicon,
        ..Default::default()
    };

    let tip = "SentinelWall — ไฟร์วอลล์ Rust กำลังทำงาน (คลิกเพื่อเปิด)";
    let tip_w: Vec<u16> = tip.encode_utf16().collect();
    let max_len = nid.szTip.len().saturating_sub(1);
    let copy_len = tip_w.len().min(max_len);
    nid.szTip[..copy_len].copy_from_slice(&tip_w[..copy_len]);
    nid
}

#[cfg(windows)]
unsafe fn add_tray_icon_with_retry(hwnd: HWND) {
    let nid = build_tray_nid(hwnd);
    // At Windows Logon, explorer.exe's taskbar may not be ready yet — retry until NIM_ADD succeeds!
    for _ in 0..30 {
        if Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
            return;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

pub fn spawn_tray_icon(shutdown: Arc<Notify>) {
    let _ = TRAY_SHUTDOWN.set(shutdown.clone());

    std::thread::spawn(move || {
        #[cfg(windows)]
        unsafe {
            run_tray_loop(shutdown);
        }
    });
}

#[cfg(windows)]
unsafe fn run_tray_loop(shutdown: Arc<Notify>) {
    let hinstance = match GetModuleHandleW(PCWSTR::null()) {
        Ok(h) => h,
        Err(_) => return,
    };

    let tb_msg_name = to_wide_null("TaskbarCreated");
    let tb_msg = RegisterWindowMessageW(PCWSTR(tb_msg_name.as_ptr()));
    WM_TASKBAR_CREATED.store(tb_msg, Ordering::Relaxed);

    let class_name = to_wide_null("SentinelWallTrayWindowClass");
    let wc = WNDCLASSW {
        lpfnWndProc: Some(tray_wnd_proc),
        hInstance: hinstance.into(),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    let _ = RegisterClassW(&wc);

    let title = to_wide_null("SentinelWall Tray");
    let Ok(hwnd) = CreateWindowExW(
        Default::default(),
        PCWSTR(class_name.as_ptr()),
        PCWSTR(title.as_ptr()),
        WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        None,
        None,
        hinstance,
        None,
    ) else {
        return;
    };

    // Allow TaskbarCreated broadcast from non-elevated explorer.exe even when we run as Administrator!
    if tb_msg != 0 {
        let _ = ChangeWindowMessageFilterEx(hwnd, tb_msg, MSGFLT_ALLOW, None);
    }

    TRAY_HWND.store(hwnd.0 as usize, Ordering::Relaxed);
    add_tray_icon_with_retry(hwnd);

    // Watch for external shutdown (e.g. from Web UI "Quit" button)
    let hwnd_raw = hwnd.0 as usize;
    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build();
        if let Ok(rt) = rt {
            rt.block_on(async {
                shutdown.notified().await;
            });
        }
        unsafe {
            let h = HWND(hwnd_raw as *mut _);
            let _ = DestroyWindow(h);
        }
    });

    let mut msg = MSG::default();
    while GetMessageW(&mut msg, None, 0, 0).as_bool() {
        let _ = TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    TRAY_HWND.store(0, Ordering::Relaxed);
    let nid = build_tray_nid(hwnd);
    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
}

#[cfg(windows)]
unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let tb_msg = WM_TASKBAR_CREATED.load(Ordering::Relaxed);
    if tb_msg != 0 && msg == tb_msg {
        // Explorer taskbar just started or restarted — re-register our tray icon!
        let nid = build_tray_nid(hwnd);
        let _ = Shell_NotifyIconW(NIM_ADD, &nid);
        return LRESULT(0);
    }

    match msg {
        WM_TRAYICON => {
            let event = (lparam.0 & 0xFFFF) as u32;
            if event == WM_LBUTTONDBLCLK || event == WM_LBUTTONUP {
                crate::open_desktop_app_window();
            } else if event == WM_RBUTTONUP {
                show_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd = wparam.0 & 0xFFFF;
            match cmd {
                ID_OPEN_APP => {
                    crate::open_desktop_app_window();
                }
                ID_OPEN_BROWSER => {
                    let _ = Command::new("cmd")
                        .args(["/C", "start", "", "http://127.0.0.1:8787"])
                        .spawn();
                }
                ID_QUIT => {
                    if let Some(sd) = TRAY_SHUTDOWN.get() {
                        sd.notify_waiters();
                    }
                    let _ = DestroyWindow(hwnd);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

#[cfg(windows)]
unsafe fn show_context_menu(hwnd: HWND) {
    let Ok(menu) = CreatePopupMenu() else {
        return;
    };

    let open_app = to_wide_null("เปิดหน้าต่าง SentinelWall");
    let open_web = to_wide_null("เปิดในเบราว์เซอร์ (127.0.0.1:8787)");
    let quit_txt = to_wide_null("ปิดระบบ SentinelWall");

    let _ = AppendMenuW(menu, MF_STRING, ID_OPEN_APP, PCWSTR(open_app.as_ptr()));
    let _ = AppendMenuW(menu, MF_STRING, ID_OPEN_BROWSER, PCWSTR(open_web.as_ptr()));
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(menu, MF_STRING, ID_QUIT, PCWSTR(quit_txt.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(
        menu,
        TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    let _ = DestroyMenu(menu);
}
