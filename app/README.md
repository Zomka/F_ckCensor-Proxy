# Приложение для Windows

Окно и значок в трее на Rust (tao, wry, tray-icon). Внутри exe лежит движок: Python, mitmproxy и аддон из корня репозитория, упакованные PyInstaller. Пользователю Python ставить не нужно.

Оформление, шрифт IBM Plex Mono (лицензия в `ui/fonts/OFL.txt`) и значок взяты из [S4YN3X/F_ckCensor](https://github.com/S4YN3X/F_ckCensor) (MIT).

## Обновления

С разрешения пользователя программа при запуске спрашивает у GitHub последний релиз, скачивает exe, сверяет SHA256 из того же релиза, заменяет себя и перезапускается. Если к прокси уже подключился телефон, новая версия только предлагается кнопкой. Контрольная сумма защищает от повреждённой загрузки, но не от подмены самого релиза: exe не подписан.

## Разработка

Без вшитого движка приложение берёт его из репозитория, где уже создана `.venv`:

```powershell
$env:FKC_ENGINE_DIR = (Resolve-Path ..).Path
cargo run
```

## Сборка exe с движком

Из корня репозитория:

```powershell
pip install -r requirements.txt pyinstaller
python app/engine/build.py build
$env:FKC_ENGINE_ZIP = (Resolve-Path build/engine.zip).Path
cargo build --release --features bundled --manifest-path app/Cargo.toml
```

## Релиз

Тег вида `v0.1.0` запускает `.github/workflows/release.yml`: он собирает exe и прикладывает его к релизу вместе с контрольной суммой. Версию в `app/Cargo.toml` держите такой же, как в теге.
