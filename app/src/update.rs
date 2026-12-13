//! Обновление из релизов GitHub. Запросы делает curl.exe, который есть в Windows 10 и новее.
use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

use crate::sys;

const LATEST: &str = "https://api.github.com/repos/Zomka/F_ckCensor-Proxy/releases/latest";
const DOWNLOAD: &str = "https://github.com/Zomka/F_ckCensor-Proxy/releases/download";
const ASSET: &str = "F_ckCensor-Proxy.exe";

fn curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let system = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let out = Command::new(format!(r"{system}\System32\curl.exe"))
        .args(["-sSfL", "--proto", "=https", "--max-time", "900", "--retry", "4", "--retry-all-errors", "-A", "fkc-proxy"])
        .args(args)
        .creation_flags(sys::CREATE_NO_WINDOW)
        .output()
        .map_err(|e| format!("curl не запустился: {e}"))?;
    if out.status.success() {
        Ok(out.stdout)
    } else {
        Err(String::from_utf8_lossy(&out.stderr).trim().to_string())
    }
}

fn parts(version: &str) -> Option<Vec<u32>> {
    version.trim_start_matches('v').split('.').map(|p| p.parse().ok()).collect()
}

pub fn newer(tag: &str, current: &str) -> bool {
    matches!((parts(tag), parts(current)), (Some(a), Some(b)) if a > b)
}

/// Тег свежего релиза, если он новее этой сборки.
pub fn check() -> Result<Option<String>, String> {
    let body = curl(&[LATEST])?;
    let json: serde_json::Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let tag = json["tag_name"].as_str().ok_or("в ответе GitHub нет версии")?;
    Ok(newer(tag, env!("CARGO_PKG_VERSION")).then(|| tag.to_string()))
}

/// Скачивает релиз, сверяет SHA256 и подменяет exe. Прежний файл остаётся рядом как .old.
pub fn install(tag: &str) -> Result<(), String> {
    if parts(tag).is_none() {
        return Err(format!("странный номер версии: {tag}"));
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let new = exe.with_extension("new");
    let sums = curl(&[&format!("{DOWNLOAD}/{tag}/SHA256.txt")])?;
    curl(&["-o", &new.to_string_lossy(), &format!("{DOWNLOAD}/{tag}/{ASSET}")])
        .and_then(|_| verify(&new, &String::from_utf8_lossy(&sums)))
        .inspect_err(|_| {
            let _ = std::fs::remove_file(&new);
        })?;
    let old = exe.with_extension("old");
    let _ = std::fs::remove_file(&old);
    std::fs::rename(&exe, &old).map_err(|e| format!("не удалось заменить программу: {e}"))?;
    if let Err(e) = std::fs::rename(&new, &exe) {
        let _ = std::fs::rename(&old, &exe);
        return Err(format!("не удалось заменить программу: {e}"));
    }
    Ok(())
}

fn verify(file: &Path, sums: &str) -> Result<(), String> {
    let want = sums
        .lines()
        .find_map(|l| l.split_once("  ").filter(|(_, name)| name.trim() == ASSET).map(|(h, _)| h.to_lowercase()))
        .ok_or("в SHA256.txt нет суммы программы")?;
    let mut file = std::fs::File::open(file).map_err(|e| e.to_string())?;
    let mut sha = Sha256::new();
    std::io::copy(&mut file, &mut sha).map_err(|e| e.to_string())?;
    let got = format!("{:x}", sha.finalize());
    if got == want {
        Ok(())
    } else {
        Err("скачанный файл повреждён: контрольная сумма не совпала".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compares_versions() {
        assert!(newer("v0.2.2", "0.2.1"));
        assert!(newer("v0.2.0", "0.1.0"));
        assert!(newer("v0.10.0", "0.9.0"));
        assert!(!newer("v0.2.0", "0.2.0"));
        assert!(!newer("v0.1.9", "0.2.0"));
        assert!(!newer("nightly", "0.2.0"));
    }

    #[test]
    fn checks_sum() {
        let file = std::env::temp_dir().join("fkc-sum-test");
        std::fs::write(&file, b"abc").unwrap();
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        assert!(verify(&file, &format!("{abc}  {ASSET}\r\n")).is_ok());
        assert!(verify(&file, &format!("{}  {ASSET}", "0".repeat(64))).is_err());
        assert!(verify(&file, "").is_err());
        std::fs::remove_file(file).unwrap();
    }
}
