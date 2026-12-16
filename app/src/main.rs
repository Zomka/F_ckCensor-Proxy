//! F_ckCensor Proxy для Windows: окно и значок в трее для запуска прокси.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod engine;
mod sys;
mod update;

use base64::Engine as _;
use serde_json::{json, Value};
use tao::dpi::LogicalSize;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::{IconExtWindows, WindowBuilderExtWindows};
use tao::window::{Icon, ResizeDirection, Window, WindowBuilder};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use wry::{WebContext, WebView, WebViewBuilder};

const REPO: &str = "https://github.com/Zomka/F_ckCensor-Proxy";
const ORIGINAL: &str = "https://github.com/S4YN3X/F_ckCensor";
const DEFAULT_TITLE_MARKER: &str = "(*)";

enum Msg {
    Ipc(String),
    Engine(engine::Line),
    Menu(String),
    ShowWindow,
    /// Результат проверки: тег новой версии, если она есть.
    Checked(Result<Option<String>, String>),
    Installed(Result<(), String>),
}

struct Settings {
    port: u16,
    title_marker: String,
    start_proxy: bool,
    hide_to_tray: bool,
    animations: bool,
    theme: String,
    /// None, пока пользователь не ответил, обновляться ли автоматически.
    auto_update: Option<bool>,
}

impl Settings {
    fn title_marker(value: &Value) -> &str {
        value.as_str().map(str::trim)
            .filter(|marker| !marker.is_empty() && !marker.contains('\0'))
            .unwrap_or(DEFAULT_TITLE_MARKER)
    }

    fn load() -> Self {
        let v: Value = std::fs::read(engine::home().join("settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(Value::Null);
        let flag = |k: &str| v[k].as_bool().unwrap_or(true);
        Settings {
            port: v["port"].as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p >= 1024).unwrap_or(8080),
            title_marker: Self::title_marker(&v["titleMarker"]).to_owned(),
            start_proxy: flag("startProxy"),
            hide_to_tray: flag("hideToTray"),
            animations: flag("animations"),
            theme: v["theme"].as_str().unwrap_or("system").to_string(),
            auto_update: v["autoUpdate"].as_bool(),
        }
    }

    fn json(&self) -> Value {
        json!({"port": self.port, "titleMarker": self.title_marker, "startProxy": self.start_proxy, "hideToTray": self.hide_to_tray,
               "animations": self.animations, "theme": self.theme, "autoUpdate": self.auto_update})
    }

    fn save(&self) {
        let _ = std::fs::create_dir_all(engine::home());
        let _ = std::fs::write(engine::home().join("settings.json"), self.json().to_string());
    }
}

struct App {
    settings: Settings,
    child: Option<engine::Running>,
    run: u64,
    stats: engine::Stats,
    error: String,
    firewall: bool,
    /// Тег найденной новой версии.
    update: Option<String>,
    update_note: String,
    busy: bool,
    proxy: EventLoopProxy<Msg>,
}

impl App {
    fn check_update(&mut self) {
        if self.busy {
            return;
        }
        self.busy = true;
        self.update_note = "проверяем обновления".into();
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let _ = proxy.send_event(Msg::Checked(update::check()));
        });
    }

    fn install_update(&mut self) {
        let Some(tag) = self.update.clone().filter(|_| !self.busy) else {
            return;
        };
        self.busy = true;
        self.update_note = format!("скачиваем {tag}");
        let proxy = self.proxy.clone();
        std::thread::spawn(move || {
            let _ = proxy.send_event(Msg::Installed(update::install(&tag)));
        });
    }

    fn start(&mut self) {
        self.stop();
        self.error.clear();
        self.run += 1;
        let proxy = self.proxy.clone();
        let started = engine::unpack().and_then(|()| {
            // Правило добавляется до запуска, иначе Windows покажет свой запрос и может заблокировать движок.
            self.firewall = firewall_ready();
            if !self.firewall {
                sys::add_firewall_rule(&engine::exe_path());
            }
            engine::start(self.settings.port, &self.settings.title_marker, self.run, move |line| {
                let _ = proxy.send_event(Msg::Engine(line));
            })
        });
        match started {
            Ok(child) => self.child = Some(child),
            Err(e) => self.error = e,
        }
    }

    fn stop(&mut self) {
        drop(self.child.take());
        self.stats = engine::Stats::default();
    }

    fn status(&self) -> &'static str {
        match (&self.child, self.stats.ready) {
            (None, _) => "off",
            (Some(_), false) => "starting",
            _ => "on",
        }
    }

    fn state(&self) -> Value {
        let port = self.settings.port;
        let ips = if engine::local_only() {
            vec![std::net::Ipv4Addr::LOCALHOST]
        } else {
            sys::lan_addresses()
        };
        let addresses: Vec<Value> = ips
            .iter()
            .take(3)
            .map(|ip| {
                let cert = format!("http://{ip}:{port}/cert");
                let pac = format!("http://{ip}:{port}/proxy.pac");
                json!({"ip": ip.to_string(), "cert": cert, "pac": pac, "certQr": qr(&cert), "pacQr": qr(&pac)})
            })
            .collect();
        json!({
            "status": self.status(),
            "database": self.stats.database,
            "error": self.error,
            "firewall": self.firewall,
            "tracks": self.stats.tracks,
            "albums": self.stats.albums,
            "played": self.stats.played.len(),
            "devices": self.stats.devices.len(),
            "certRejected": self.stats.cert_rejected,
            "addresses": addresses,
            "autostart": sys::autostart_enabled(),
            "settings": self.settings.json(),
            "version": env!("CARGO_PKG_VERSION"),
            "update": self.update,
            "updateNote": self.update_note,
            "busy": self.busy,
        })
    }
}

fn firewall_ready() -> bool {
    engine::local_only() || sys::firewall_ready(&engine::exe_path())
}

fn qr(text: &str) -> String {
    qrcode::QrCode::new(text)
        .map(|code| code.render::<qrcode::render::svg::Color>().min_dimensions(160, 160).build())
        .unwrap_or_default()
}

/// Страница окна; шрифт встроен data-адресами, чтобы окно не ходило в сеть.
fn page() -> String {
    macro_rules! font {
        ($file:literal) => {
            ($file, include_bytes!(concat!("../ui/fonts/", $file)).as_slice())
        };
    }
    let mut css = include_str!("../ui/fonts/fonts.css").to_string();
    for (name, bytes) in [
        font!("plexmono-400-cyrillic.woff2"),
        font!("plexmono-400-latin.woff2"),
        font!("plexmono-500-cyrillic.woff2"),
        font!("plexmono-500-latin.woff2"),
        font!("plexmono-600-cyrillic.woff2"),
        font!("plexmono-600-latin.woff2"),
        font!("plexmono-700-cyrillic.woff2"),
        font!("plexmono-700-latin.woff2"),
    ] {
        let data = base64::engine::general_purpose::STANDARD.encode(bytes);
        css = css.replace(name, &format!("data:font/woff2;base64,{data}"));
    }
    include_str!("../ui/index.html").replace("<!--fonts-->", &format!("<style>{css}</style>"))
}

fn push(webview: &WebView, app: &App) {
    let _ = webview.evaluate_script(&format!("window.fkcPush && window.fkcPush({})", app.state()));
}

fn show(window: &Window) {
    window.set_visible(true);
    window.set_minimized(false);
    window.set_focus();
}

/// Команда из окна. Возвращает true, если программу нужно закрыть.
fn handle(app: &mut App, window: &Window, msg: &Value) -> bool {
    let arg = &msg["arg"];
    match msg["cmd"].as_str().unwrap_or_default() {
        "toggle" => {
            if app.child.is_some() {
                app.stop();
            } else {
                app.start();
            }
        }
        "firewall" if !engine::local_only() => {
            sys::add_firewall_rule(&engine::exe_path());
        }
        "recheck" => app.firewall = firewall_ready(),
        "setting" => {
            let value = &arg["value"];
            let on = value.as_bool().unwrap_or(false);
            match arg["key"].as_str().unwrap_or_default() {
                "autostart" => {
                    if let Err(e) = sys::set_autostart(on) {
                        app.error = format!("автозапуск не изменился: {e}");
                    }
                }
                "startProxy" => app.settings.start_proxy = on,
                "hideToTray" => app.settings.hide_to_tray = on,
                "animations" => app.settings.animations = on,
                "autoUpdate" => {
                    app.settings.auto_update = Some(on);
                    if on {
                        app.check_update();
                    }
                }
                "theme" => app.settings.theme = value.as_str().unwrap_or("system").to_string(),
                "titleMarker" => {
                    let marker = Settings::title_marker(value);
                    if marker != app.settings.title_marker {
                        app.settings.title_marker = marker.to_owned();
                        if app.child.is_some() {
                            app.start();
                        }
                    }
                }
                "port" => {
                    if let Some(port) = value.as_u64().and_then(|p| u16::try_from(p).ok()).filter(|p| *p >= 1024) {
                        if port != app.settings.port {
                            app.settings.port = port;
                            if app.child.is_some() {
                                app.start();
                            }
                        }
                    }
                }
                _ => {}
            }
            app.settings.save();
        }
        "open" => {
            if let Some(path) = arg.as_str().filter(|p| p.is_empty() || p.starts_with('/')) {
                sys::open(&format!("{REPO}{path}"));
            }
        }
        "original" => sys::open(ORIGINAL),
        "checkUpdate" => app.check_update(),
        "installUpdate" => app.install_update(),
        "dismissError" => app.error.clear(),
        "drag" => {
            let _ = window.drag_window();
        }
        "resizeTop" => {
            let _ = window.drag_resize_window(ResizeDirection::North);
        }
        "minimize" => window.set_minimized(true),
        "maximize" => window.set_maximized(!window.is_maximized()),
        "close" => {
            if app.settings.hide_to_tray {
                window.set_visible(false);
            } else {
                return true;
            }
        }
        _ => {}
    }
    false
}

fn tray(proxy: &EventLoopProxy<Msg>) -> (TrayIcon, MenuItem) {
    let menu = Menu::new();
    let toggle = MenuItem::with_id("toggle", "включить прокси", true, None);
    let _ = menu.append_items(&[
        &toggle,
        &MenuItem::with_id("open", "открыть окно", true, None),
        &PredefinedMenuItem::separator(),
        &MenuItem::with_id("quit", "выход", true, None),
    ]);
    let icon = tray_icon::Icon::from_resource(1, Some((32, 32))).expect("значок");
    let tray = TrayIconBuilder::new()
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_icon(icon)
        .with_tooltip(sys::TITLE)
        .build()
        .expect("значок в трее");
    let menu_proxy = proxy.clone();
    MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
        let _ = menu_proxy.send_event(Msg::Menu(e.id.0));
    })));
    let click_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |e| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            let _ = click_proxy.send_event(Msg::ShowWindow);
        }
    }));
    (tray, toggle)
}

fn main() {
    let updated = std::env::args().any(|a| a == "--updated");
    if !sys::single_instance(updated) {
        return;
    }
    if let Ok(exe) = std::env::current_exe() {
        let _ = std::fs::remove_file(exe.with_extension("old"));
    }
    let hidden = std::env::args().any(|a| a == "--tray");
    let event_loop = EventLoopBuilder::<Msg>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let window = WindowBuilder::new()
        .with_title(sys::TITLE)
        .with_inner_size(LogicalSize::new(900.0, 640.0))
        .with_min_inner_size(LogicalSize::new(720.0, 560.0))
        .with_decorations(false)
        .with_undecorated_shadow(true)
        .with_window_icon(Icon::from_resource(1, None).ok())
        .with_visible(false)
        .build(&event_loop)
        .expect("окно");

    let mut context = WebContext::new(Some(engine::home().join("webview")));
    let ipc = proxy.clone();
    let webview = WebViewBuilder::new_with_web_context(&mut context)
        .with_html(page())
        .with_ipc_handler(move |req| {
            let _ = ipc.send_event(Msg::Ipc(req.into_body()));
        })
        .build(&window);
    let webview = match webview {
        Ok(w) => w,
        Err(_) => {
            // Без WebView2 окно не нарисовать; на Windows 11 среда есть всегда.
            sys::open("https://go.microsoft.com/fwlink/p/?LinkId=2124703");
            return;
        }
    };

    let mut app = App {
        settings: Settings::load(),
        child: None,
        run: 0,
        stats: engine::Stats::default(),
        error: String::new(),
        firewall: true,
        update: None,
        update_note: String::new(),
        busy: false,
        proxy: proxy.clone(),
    };
    let mut tray_items: Option<(TrayIcon, MenuItem)> = None;

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        let mut changed = false;
        let mut quit = false;
        match event {
            Event::NewEvents(StartCause::Init) => {
                tray_items = Some(tray(&proxy));
                if app.settings.start_proxy {
                    app.start();
                }
                if app.settings.auto_update == Some(true) {
                    app.check_update();
                }
                changed = true;
            }
            Event::UserEvent(Msg::Ipc(body)) => {
                let msg: Value = serde_json::from_str(&body).unwrap_or(Value::Null);
                if msg["cmd"].as_str() == Some("ready") {
                    if !hidden {
                        show(&window);
                    }
                } else {
                    quit = handle(&mut app, &window, &msg);
                }
                changed = true;
            }
            Event::UserEvent(Msg::Engine(engine::Line::Output(run, line)))
                if run == app.run && app.child.is_some() =>
            {
                let loading = !app.stats.ready;
                changed = app.stats.feed(&line);
                if loading && app.stats.ready {
                    app.firewall = firewall_ready();
                }
            }
            Event::UserEvent(Msg::Engine(engine::Line::Closed(run))) => {
                // Старый движок после перезапуска тоже присылает Closed, он не в счёт.
                if run == app.run && app.child.is_some() {
                    let last = app.stats.tail.iter().rev().find(|l| !l.is_empty()).cloned().unwrap_or_default();
                    app.stop();
                    app.error = format!("прокси остановился: {last}");
                    changed = true;
                }
            }
            Event::UserEvent(Msg::Checked(result)) => {
                app.busy = false;
                changed = true;
                match result {
                    Ok(Some(tag)) => {
                        app.update_note = format!("вышла версия {tag}");
                        app.update = Some(tag);
                        // Сразу ставим только с разрешения и сразу после запуска, пока никто не слушает.
                        if app.settings.auto_update == Some(true) && app.stats.devices.is_empty() {
                            app.install_update();
                        }
                    }
                    Ok(None) => {
                        app.update = None;
                        app.update_note = "у вас последняя версия".into();
                    }
                    Err(e) => app.update_note = format!("не удалось проверить: {e}"),
                }
            }
            Event::UserEvent(Msg::Installed(result)) => {
                app.busy = false;
                changed = true;
                let restarted = result.and_then(|()| {
                    app.stop();
                    let mut next = std::process::Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
                    next.arg("--updated");
                    if !window.is_visible() {
                        next.arg("--tray");
                    }
                    next.spawn().map_err(|e| e.to_string())
                });
                match restarted {
                    Ok(_) => quit = true,
                    Err(e) => app.update_note = format!("обновление не установилось: {e}"),
                }
            }
            Event::UserEvent(Msg::Menu(id)) => {
                match id.as_str() {
                    "toggle" => {
                        quit = handle(&mut app, &window, &json!({"cmd": "toggle"}));
                    }
                    "open" => show(&window),
                    "quit" => quit = true,
                    _ => {}
                }
                changed = true;
            }
            Event::UserEvent(Msg::ShowWindow) => {
                show(&window);
                app.firewall = app.child.is_none() || firewall_ready();
                changed = true;
            }
            Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                quit = handle(&mut app, &window, &json!({"cmd": "close"}));
            }
            _ => {}
        }
        if changed {
            push(&webview, &app);
            if let Some((tray, toggle)) = &tray_items {
                let on = app.child.is_some();
                toggle.set_text(if on { "выключить прокси" } else { "включить прокси" });
                let _ = tray.set_tooltip(Some(if on { "F_ckCensor Proxy: включён" } else { "F_ckCensor Proxy: выключен" }));
            }
        }
        if quit {
            app.stop();
            tray_items = None;
            *flow = ControlFlow::Exit;
        }
    });
}
