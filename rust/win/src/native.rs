use super::*;
use std::{
    os::windows::ffi::OsStrExt,
    ptr::{null, null_mut},
    sync::OnceLock,
};
use windows_sys::Win32::{
    Foundation::*,
    Networking::WinInet::InternetSetOptionW,
    System::{
        Diagnostics::ToolHelp::*, LibraryLoader::GetModuleHandleW,
        SystemInformation::GetSystemDirectoryW, Threading::CreateMutexW,
    },
    UI::{Shell::*, WindowsAndMessaging::*},
};
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub fn handle_ok(h: usize) -> bool {
    h != 0 && h != usize::MAX
}
pub struct Instance(HANDLE);
impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: this object exclusively owns a valid kernel handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
pub fn instance() -> Result<Instance> {
    let name = wide(r"Local\SuperDPI_Turkey_Desktop");
    // SAFETY: name lives across the call, default security, unowned mutex.
    let (h, e) = unsafe {
        let h = CreateMutexW(null(), 0, name.as_ptr());
        (h, GetLastError())
    };
    ensure!(handle_ok(h as usize), "Uygulama kilidi alınamadı");
    let lock = Instance(h);
    ensure!(e != ERROR_ALREADY_EXISTS, "SuperDPI zaten çalışıyor.");
    Ok(lock)
}
pub(crate) fn system_dir() -> Result<PathBuf> {
    let mut buf = [0; 1024];
    // SAFETY: writable buffer and its length in UTF-16 units.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(n > 0 && n < buf.len());
    Ok(String::from_utf16(&buf[..n])?.into())
}
pub(crate) fn protected(path: &Path) -> bool {
    path.canonicalize()
        .is_ok_and(|real| in_program_files(&real))
}
/// Compares an already resolved path without touching the file system again,
/// so the path that passes is the path the caller goes on to use.
pub(crate) fn in_program_files(real: &Path) -> bool {
    [CSIDL_PROGRAM_FILES, CSIDL_PROGRAM_FILESX86]
        .iter()
        .any(|id| {
            let mut b = [0; 260];
            // SAFETY: SHGetFolderPathW needs a MAX_PATH buffer, no owner or access token.
            let rc =
                unsafe { SHGetFolderPathW(null_mut(), *id as i32, null_mut(), 0, b.as_mut_ptr()) };
            let n = b.iter().position(|x| *x == 0).unwrap_or(0);
            rc == 0
                && n > 0
                && PathBuf::from(String::from_utf16_lossy(&b[..n]))
                    .canonicalize()
                    .is_ok_and(|dir| real.starts_with(dir))
        })
}
pub fn admin() -> bool {
    // SAFETY: shell32 query takes no arguments and opens no owned handle.
    unsafe { IsUserAnAdmin() != 0 }
}
pub(crate) fn elevate() -> Result<()> {
    let exe = std::env::current_exe()?;
    let path: Vec<_> = exe.as_os_str().encode_wide().chain([0]).collect();
    // SAFETY: both argument strings are terminated and remain live for ShellExecuteW.
    let r = unsafe {
        ShellExecuteW(
            null_mut(),
            wide("runas").as_ptr(),
            path.as_ptr(),
            wide("--handover").as_ptr(),
            null(),
            SW_SHOW,
        )
    };
    ensure!(r as usize > 32, "Yönetici olarak başlatılamadı");
    Ok(())
}
pub(crate) fn notify() {
    // SAFETY: both global WinINet refresh options require null buffers.
    unsafe {
        for opt in [39, 37] {
            InternetSetOptionW(null_mut(), opt, null(), 0);
        }
    }
}
pub(crate) fn running_game() -> Option<&'static str> {
    // SAFETY: snapshot flag selects the process list, PID is ignored.
    let h = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if !handle_ok(h as usize) {
        return None;
    }
    let handle = Instance(h);
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: valid snapshot and initialized size, entry lives throughout enumeration.
    unsafe {
        let mut ok = Process32FirstW(handle.0, &mut entry);
        while ok != 0 {
            let n = entry.szExeFile.iter().position(|x| *x == 0).unwrap_or(260);
            if let Some(s) = game(&String::from_utf16_lossy(&entry.szExeFile[..n])) {
                return Some(s);
            }
            ok = Process32NextW(handle.0, &mut entry);
        }
    }
    None
}
pub fn window_class(pid: u32) -> String {
    format!("SuperDPISessionEndWatcher_{pid}")
}
static END: OnceLock<Box<dyn Fn() + Send + Sync>> = OnceLock::new();
unsafe extern "system" fn session_proc(h: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if m == WM_ENDSESSION
        && w != 0
        && let Some(cb) = END.get()
    {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(cb));
        return 0;
    }
    // SAFETY: original parameters are forwarded by this registered window procedure.
    unsafe {
        if m == WM_DESTROY {
            PostQuitMessage(0);
            return 0;
        }
        DefWindowProcW(h, m, w, l)
    }
}
pub struct Watcher(usize, Option<thread::JoinHandle<()>>);
impl Drop for Watcher {
    fn drop(&mut self) {
        // SAFETY: the worker thread owns the invisible window and receives WM_CLOSE.
        unsafe {
            PostMessageW(self.0 as HWND, WM_CLOSE, 0, 0);
        }
        if let Some(t) = self.1.take() {
            let _ = t.join();
        }
    }
}
pub fn watch_session(cb: impl Fn() + Send + Sync + 'static) -> Result<Watcher> {
    ensure!(END.set(Box::new(cb)).is_ok());
    let (tx, rx) = std::sync::mpsc::channel();
    let t = thread::spawn(move || {
        let name = wide(&window_class(std::process::id()));
        // SAFETY: window and class are thread-local, strings outlive the loop, the
        // callback has static lifetime. Only the creating thread dispatches messages.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                hInstance: instance,
                lpszClassName: name.as_ptr(),
                lpfnWndProc: Some(session_proc),
                ..Default::default()
            };
            if RegisterClassW(&class) == 0 {
                return;
            }
            let h = CreateWindowExW(
                0,
                name.as_ptr(),
                name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            if h.is_null() || tx.send(h as usize).is_err() {
                return;
            }
            let mut msg = MSG::default();
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            UnregisterClassW(name.as_ptr(), instance);
        }
    });
    Ok(Watcher(rx.recv_timeout(Duration::from_secs(2))?, Some(t)))
}

#[test]
fn session_messages() {
    let (tx, rx) = std::sync::mpsc::channel();
    let watcher = watch_session(move || {
        let _ = tx.send(());
    })
    .unwrap();
    // SAFETY: message sent synchronously to our own test window while the watcher lives.
    unsafe {
        SendMessageW(watcher.0 as HWND, WM_ENDSESSION, 0, 0);
        assert!(rx.try_recv().is_err());
        SendMessageW(watcher.0 as HWND, WM_ENDSESSION, 1, 0);
    }
    rx.recv_timeout(Duration::from_secs(1)).unwrap();
}
