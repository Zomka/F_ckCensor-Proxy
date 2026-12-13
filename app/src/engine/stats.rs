use std::collections::VecDeque;

/// То, что окно показывает о работе движка.
#[derive(Default)]
pub struct Stats {
    pub ready: bool,
    pub database: String,
    pub tracks: u32,
    pub albums: u32,
    pub played: std::collections::HashSet<String>,
    pub devices: std::collections::HashSet<String>,
    pub cert_rejected: bool,
    pub tail: VecDeque<String>,
}

impl Stats {
    /// true, если изменилось что-то видимое в окне.
    pub fn feed(&mut self, line: &str) -> bool {
        if let Some(raw) = line.strip_prefix("FKC_EVENT ") {
            let Ok(event) = serde_json::from_str::<serde_json::Value>(raw) else {
                return false;
            };
            if event["event"] != "ready" {
                return false;
            }
            self.ready = true;
            self.database = event["database"].as_str().unwrap_or("offline").to_owned();
            self.tracks = event["tracks"].as_u64().unwrap_or(0) as u32;
            self.albums = event["albums"].as_u64().unwrap_or(0) as u32;
            return true;
        }
        if self.tail.len() == 40 {
            self.tail.pop_front();
        }
        self.tail.push_back(line.to_string());
        let Some(msg) = line.split_once("[fkc] ").map(|(_, m)| m) else {
            return false;
        };
        if let Some(ip) = msg.strip_prefix("подключилось устройство ") {
            return self.devices.insert(ip.trim().to_owned());
        } else if let Some(track) = msg.strip_prefix("<<< аудио ") {
            return track.split_whitespace().next().is_some_and(|id| self.played.insert(id.to_owned()));
        } else if msg.starts_with("!!! КЛИЕНТ ОТВЕРГ СЕРТИФИКАТ") {
            self.cert_rejected = true;
        } else {
            return false;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::Stats;

    #[test]
    fn reads_addon_output() {
        let mut s = Stats::default();
        assert!(!s.feed("[19:41:06.195] [fkc] в базе 2579 аудиозамен, 75 альбомов"));
        assert!(!s.ready);
        assert!(s.feed(r#"FKC_EVENT {"event":"ready","database":"loading","tracks":0,"albums":0}"#));
        assert!(s.ready);
        assert_eq!(s.tracks, 0);
        assert!(s.feed(r#"FKC_EVENT {"event":"ready","database":"online","tracks":2579,"albums":75}"#));
        assert_eq!(s.database, "online");
        assert!(s.feed("[19:41:07.000] [fkc] подключилось устройство 192.168.1.20"));
        assert!(s.feed("[19:41:08.000] [fkc] <<< аудио 42 из кэша: весь → HTTP 200"));
        assert!(!s.feed("[19:41:09.000] [fkc] <<< аудио 42 из кэша: bytes=0-1 → HTTP 206"));
        assert!(!s.feed("HTTP(S) proxy listening at *:8080."));
        assert_eq!((s.tracks, s.albums, s.played.len(), s.devices.len()), (2579, 75, 1, 1));
    }
}
