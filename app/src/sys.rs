//! Windows: реестр, брандмауэр, один экземпляр, job object для движка.
use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command};
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, SetForegroundWindow, ShowWindow, SW_HIDE, SW_RESTORE, SW_SHOWNORMAL,
};
use winreg::enums::{HKEY_CURRENT_USER, KEY_SET_VALUE};
use winreg::RegKey;

pub const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub const TITLE: &str = "F_ckCensor Proxy";
const RULE: &str = "F_ckCensor proxy";
const RUN_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// false, если программа уже запущена; тогда её окно выводится вперёд.
pub fn single_instance(wait_for_old: bool) -> bool {
    unsafe {
        if wait_for_old {
            // После обновления прежний процесс ещё закрывается и держит мьютекс.
            std::thread::sleep(std::time::Duration::from_secs(3));
        }
        // Хэндл не закрывается: мьютекс живёт до конца процесса.
        CreateMutexW(null(), 0, wide("Local\\F_ckCensorProxy").as_ptr());
        if GetLastError() != ERROR_ALREADY_EXISTS {
            return true;
        }
        let hwnd = FindWindowW(null(), wide(TITLE).as_ptr());
        if !hwnd.is_null() {
            ShowWindow(hwnd, SW_RESTORE);
            SetForegroundWindow(hwnd);
        }
        false
    }
}

pub fn set_autostart(on: bool) -> std::io::Result<()> {
    let key = RegKey::predef(HKEY_CURRENT_USER).open_subkey_with_flags(RUN_KEY, KEY_SET_VALUE)?;
    if on {
        let exe = std::env::current_exe()?;
        key.set_value("F_ckCensorProxy", &format!("\"{}\" --tray", exe.display()))
    } else {
        match key.delete_value("F_ckCensorProxy") {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    }
}

pub fn autostart_enabled() -> bool {
    RegKey::predef(HKEY_CURRENT_USER)
        .open_subkey(RUN_KEY)
        .and_then(|k| k.get_value::<String, _>("F_ckCensorProxy"))
        .is_ok()
}

pub fn open(url: &str) {
    unsafe {
        ShellExecuteW(null_mut(), wide("open").as_ptr(), wide(url).as_ptr(), null(), null(), SW_SHOWNORMAL);
    }
}

/// Есть ли разрешающее правило брандмауэра для этого движка.
pub fn firewall_ready(engine: &Path) -> bool {
    Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={RULE}"), "verbose"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| {
            // netsh пишет в кодировке консоли, поэтому сравнивается только имя файла.
            let name = engine.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_lowercase();
            o.status.success() && String::from_utf8_lossy(&o.stdout).to_lowercase().contains(&name)
        })
        .unwrap_or(false)
}

/// Добавляет правило с запросом прав администратора; доступ только из локальной сети.
pub fn add_firewall_rule(engine: &Path) {
    let args = format!(
        "advfirewall firewall add rule name=\"{RULE}\" dir=in action=allow program=\"{}\" protocol=TCP remoteip=localsubnet",
        engine.display()
    );
    unsafe {
        ShellExecuteW(null_mut(), wide("runas").as_ptr(), wide("netsh").as_ptr(), wide(&args).as_ptr(), null(), SW_HIDE);
    }
}

/// Привязывает движок к программе: Windows завершит его, даже если программу сняли в диспетчере задач.
pub fn kill_with_parent(child: &Child) -> std::io::Result<OwnedHandle> {
    unsafe {
        let job = CreateJobObjectW(null(), null());
        if job.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let owned = OwnedHandle::from_raw_handle(job as _);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            std::mem::size_of_val(&info) as u32,
        ) == 0 || AssignProcessToJobObject(job, child.as_raw_handle() as _) == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(owned)
    }
}

/// Адреса компьютера в локальной сети: сначала 192.168.x.x, затем 10.x.x.x.
pub fn lan_addresses() -> Vec<Ipv4Addr> {
    let host = std::env::var("COMPUTERNAME").unwrap_or_default();
    let mut ips: Vec<Ipv4Addr> = (host.as_str(), 0)
        .to_socket_addrs()
        .map(|it| {
            it.filter_map(|a| match a.ip() {
                IpAddr::V4(v4) if v4.is_private() => Some(v4),
                _ => None,
            })
            .collect()
        })
        .unwrap_or_default();
    ips.sort_by_key(|ip| match ip.octets()[0] {
        192 => 0,
        10 => 1,
        _ => 2,
    });
    ips.dedup();
    ips
}
