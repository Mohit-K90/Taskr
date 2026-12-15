//! Windows-specific actions. Non-Windows builds get no-op stubs so `cargo check` works anywhere.

#[cfg(windows)]
mod imp {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::ProcessStatus::K32EmptyWorkingSet;
    use windows_sys::Win32::System::Threading::*;

    const NO_WINDOW: u32 = 0x0800_0000;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(h: HANDLE) -> i32;
        fn NtResumeProcess(h: HANDLE) -> i32;
    }

    fn with_handle<F: FnOnce(HANDLE) -> bool>(pid: u32, access: u32, f: F) -> bool {
        unsafe {
            let h = OpenProcess(access, 0, pid);
            if h.is_null() {
                return false;
            }
            let r = f(h);
            CloseHandle(h);
            r
        }
    }

    /// Flush a process's working set to the standby list (frees RAM without killing it).
    pub fn trim(pid: u32) -> bool {
        with_handle(pid, PROCESS_SET_QUOTA | PROCESS_QUERY_INFORMATION, |h| unsafe { K32EmptyWorkingSet(h) != 0 })
    }
    pub fn suspend(pid: u32, on: bool) -> bool {
        with_handle(pid, PROCESS_SUSPEND_RESUME, |h| unsafe {
            (if on { NtSuspendProcess(h) } else { NtResumeProcess(h) }) >= 0
        })
    }
    pub fn set_priority(pid: u32, class: u32) -> bool {
        with_handle(pid, PROCESS_SET_INFORMATION, |h| unsafe { SetPriorityClass(h, class) != 0 })
    }
    pub fn is_admin() -> bool {
        unsafe {
            let mut tok: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                return false;
            }
            let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret = 0u32;
            let ok = GetTokenInformation(
                tok,
                TokenElevation,
                &mut e as *mut _ as *mut core::ffi::c_void,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret,
            );
            CloseHandle(tok);
            ok != 0 && e.TokenIsElevated != 0
        }
    }
    pub fn run_hidden(cmd: &str, args: &[&str]) -> bool {
        Command::new(cmd).args(args).creation_flags(NO_WINDOW).status().map(|s| s.success()).unwrap_or(false)
    }
    pub fn relaunch_admin() -> bool {
        let Ok(exe) = std::env::current_exe() else { return false };
        let ps = format!("Start-Process -FilePath '{}' -Verb RunAs", exe.display());
        run_hidden("powershell", &["-NoProfile", "-WindowStyle", "Hidden", "-Command", &ps])
    }
    pub fn open_location(path: &str) {
        let _ = Command::new("explorer").arg(format!("/select,{}", path)).spawn();
    }
    pub const PRIO_IDLE: u32 = IDLE_PRIORITY_CLASS;
    pub const PRIO_BELOW: u32 = BELOW_NORMAL_PRIORITY_CLASS;
    pub const PRIO_NORMAL: u32 = NORMAL_PRIORITY_CLASS;
    pub const PRIO_ABOVE: u32 = ABOVE_NORMAL_PRIORITY_CLASS;
    pub const PRIO_HIGH: u32 = HIGH_PRIORITY_CLASS;
}

#[cfg(not(windows))]
mod imp {
    pub fn trim(_: u32) -> bool { false }
    pub fn suspend(_: u32, _: bool) -> bool { false }
    pub fn set_priority(_: u32, _: u32) -> bool { false }
    pub fn is_admin() -> bool { false }
    pub fn run_hidden(_: &str, _: &[&str]) -> bool { false }
    pub fn relaunch_admin() -> bool { false }
    pub fn open_location(_: &str) {}
    pub const PRIO_IDLE: u32 = 0;
    pub const PRIO_BELOW: u32 = 1;
    pub const PRIO_NORMAL: u32 = 2;
    pub const PRIO_ABOVE: u32 = 3;
    pub const PRIO_HIGH: u32 = 4;
}

pub use imp::*;

/// Stop a Windows service, optionally disabling auto-start (needs admin).
pub fn stop_service(name: &str, disable: bool) {
    if disable {
        run_hidden("sc", &["config", name, "start=", "disabled"]);
    }
    run_hidden("sc", &["stop", name]);
}
