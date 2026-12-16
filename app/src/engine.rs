//! Движок прокси (mitmproxy с аддоном F_ckCensor): распаковка, запуск и разбор вывода.
mod stats;
pub use stats::Stats;
use std::io::{BufRead, BufReader, Read};
use std::net::TcpListener;
use std::os::windows::io::OwnedHandle;
use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::thread;

use crate::sys;

const ALLOW_HOSTS: [&str; 3] = [
    r"(^|\.)yandex\.(net|ru|com)(:|$)",
    r"^raw\.githubusercontent\.com(:|$)",
    r"^mitm\.it(:|$)",
];

pub fn home() -> PathBuf {
    PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap_or_default()).join("F_ckCensorProxy")
}

pub fn listen_host() -> &'static str {
    if std::env::var("FKC_LOCAL_ONLY").as_deref() == Ok("1") {
        "127.0.0.1"
    } else {
        "0.0.0.0"
    }
}

pub fn local_only() -> bool {
    listen_host() == "127.0.0.1"
}

/// Исходники репозитория для разработки: FKC_ENGINE_DIR указывает на папку с .venv.
fn dev_dir() -> Option<PathBuf> {
    std::env::var_os("FKC_ENGINE_DIR").map(PathBuf::from)
}

pub fn exe_path() -> PathBuf {
    match dev_dir() {
        Some(dir) => dir.join(r".venv\Scripts\mitmdump.exe"),
        None => home().join(r"engine\fkc-engine.exe"),
    }
}

#[cfg(feature = "bundled")]
pub fn unpack() -> Result<(), String> {
    const ZIP: &[u8] = include_bytes!(env!("FKC_ENGINE_ZIP"));
    if dev_dir().is_some() {
        return Ok(());
    }
    let dir = home().join("engine");
    let stamp = dir.join("stamp");
    use sha2::{Digest, Sha256};
    static STAMP: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let want = STAMP.get_or_init(|| format!("{} {:x}", env!("CARGO_PKG_VERSION"), Sha256::digest(ZIP)));
    if std::fs::read_to_string(&stamp).is_ok_and(|s| &s == want) && exe_path().exists() {
        return Ok(());
    }
    if dir.exists() {
        std::fs::remove_dir_all(&dir).map_err(|e| format!("не удалось обновить движок: {e}"))?;
    }
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(ZIP)).map_err(|e| e.to_string())?;
    archive.extract(&dir).map_err(|e| format!("не удалось распаковать движок: {e}"))?;
    std::fs::write(stamp, want).map_err(|e| e.to_string())
}

#[cfg(not(feature = "bundled"))]
pub fn unpack() -> Result<(), String> {
    if exe_path().exists() {
        Ok(())
    } else {
        Err("движок не найден: эта сборка без движка, задайте FKC_ENGINE_DIR".into())
    }
}

pub enum Line {
    Output(u64, String),
    /// Вывод закончился: движок номер N завершился.
    Closed(u64),
}

pub struct Running {
    child: Child,
    job: Option<OwnedHandle>,
}

impl Drop for Running {
    fn drop(&mut self) {
        // Закрытие job завершает движок и его дочерние процессы, включая FFmpeg.
        drop(self.job.take());
        let _ = self.child.wait();
    }
}

pub fn start<F>(port: u16, title_marker: &str, run: u64, on_line: F) -> Result<Running, String>
where
    F: Fn(Line) + Send + Clone + 'static,
{
    unpack()?;
    check_port(port)?;
    let mut cmd = Command::new(exe_path());
    if let Some(dir) = dev_dir() {
        cmd.arg("-s").arg(dir.join("fkc_proxy.py"));
    }
    cmd.args(["--listen-host", listen_host(), "--listen-port", &port.to_string(), "--set", "flow_detail=0"]);
    for host in ALLOW_HOSTS {
        cmd.args(["--allow-hosts", host]);
    }
    let data = home().join("data");
    std::fs::create_dir_all(&data).map_err(|e| e.to_string())?;
    let mut child = cmd
        .env("FKC_DATA_DIR", data)
        .env("FKC_TITLE_MARKER", title_marker)
        .env("PYTHONIOENCODING", "utf-8")
        .env("PYTHONUNBUFFERED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(sys::CREATE_NO_WINDOW)
        .spawn()
        .map_err(|e| format!("движок не запустился: {e}"))?;
    let job = match sys::kill_with_parent(&child) {
        Ok(job) => job,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("не удалось привязать движок к приложению: {e}"));
        }
    };

    let out = child.stdout.take().expect("stdout");
    let err = child.stderr.take().expect("stderr");
    let errors = on_line.clone();
    let stderr = thread::spawn(move || read_lines(run, err, errors));
    thread::spawn(move || {
        read_lines(run, out, on_line.clone());
        let _ = stderr.join();
        on_line(Line::Closed(run));
    });
    Ok(Running { child, job: Some(job) })
}

fn check_port(port: u16) -> Result<(), String> {
    use std::io::ErrorKind::AddrInUse;
    for attempt in 0..=4 {
        match TcpListener::bind((listen_host(), port)) {
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == AddrInUse && attempt < 4 => {
                thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) if e.kind() == AddrInUse => {
                return Err(format!("порт {port} занят другой программой. закройте её или смените порт в настройках"));
            }
            Err(e) => return Err(format!("не удалось открыть порт {port}: {e}")),
        }
    }
    unreachable!()
}

fn read_lines<R: Read, F: Fn(Line)>(run: u64, src: R, on_line: F) {
    for line in BufReader::new(src).split(b'\n').map_while(Result::ok) {
        on_line(Line::Output(run, String::from_utf8_lossy(&line).trim_end().to_string()));
    }
}

#[cfg(all(test, feature = "bundled"))]
mod bundled_tests {
    /// Распаковывает вшитый движок и ждёт сигнала готовности: cargo test --features bundled -- --ignored
    #[test]
    #[ignore = "нужна сеть, пишет в %LOCALAPPDATA%"]
    fn engine_starts() {
        let (tx, rx) = std::sync::mpsc::channel();
        let port = std::net::TcpListener::bind(("127.0.0.1", 0))
            .unwrap().local_addr().unwrap().port();
        let child = super::start(port, crate::DEFAULT_TITLE_MARKER, 1, move |line| {
            let _ = tx.send(line);
        })
        .expect("запуск");
        let mut stats = super::Stats::default();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(90);
        while !stats.ready {
            match rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now()))
                .expect("движок молчит") {
                super::Line::Output(_, line) => {
                    stats.feed(&line);
                }
                super::Line::Closed(_) => panic!("движок завершился: {:?}", stats.tail),
            }
        }
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_ok());
        drop(child);
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !matches!(rx.recv_timeout(deadline.saturating_duration_since(std::time::Instant::now())),
                        Ok(super::Line::Closed(1))) {
            assert!(std::time::Instant::now() < deadline, "движок не завершился");
        }
        assert!(std::net::TcpStream::connect(("127.0.0.1", port)).is_err());
    }
}
