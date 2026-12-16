# Приложение для Windows

Окно и значок в трее на Rust (tao, wry, tray-icon). В версии 0.2.2 внутри exe лежат Python, mitmproxy, FFmpeg и аддон из корня репозитория, упакованные PyInstaller. Для окна требуется Microsoft Edge WebView2 Runtime.

Оформление, шрифт IBM Plex Mono (лицензия в `ui/fonts/OFL.txt`) и значок взяты из [S4YN3X/F_ckCensor](https://github.com/S4YN3X/F_ckCensor). Уведомление MIT для материалов проекта есть в [THIRD-PARTY-NOTICES](../THIRD-PARTY-NOTICES).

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
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt pyinstaller
.\.venv\Scripts\python.exe app/engine/build.py build
$env:FKC_ENGINE_ZIP = (Resolve-Path build/engine.zip).Path
cargo build --release --locked --features bundled --manifest-path app/Cargo.toml
```

## Релиз

Соберите и проверьте приложение на Windows локально. Версия в `app/Cargo.toml` должна совпадать с номером в теге без префикса `v`. В GitHub Releases загрузите проверенный `F_ckCensor-Proxy.exe`, `SHA256.txt`, `LICENSE`, `THIRD-PARTY-NOTICES` и `app/ui/fonts/OFL.txt` (под именем `IBM-Plex-Mono-OFL.txt`). Укажите в описании релиза автора Zomka и [официальный репозиторий](https://github.com/Zomka/F_ckCensor-Proxy). Для автообновления в строке после хеша SHA-256 нужны два пробела перед именем файла.

Резервную сборку в GitHub Actions можно запустить вручную через **Actions → Сборка приложения для Windows → Run workflow**. Workflow `.github/workflows/release.yml` сохраняет файлы как артефакт без публикации релиза. Отправка тега сборку не запускает.

## Проверки перед сборкой

В корне репозитория в окружении с зависимостями из `requirements.txt` выполните `python -m unittest discover -s tests -v`. Тесты движка используют временные файлы и локальный FFmpeg. Сеть и аккаунт Яндекс Музыки им не нужны.

В Windows выполните `cargo test --release --locked --manifest-path app/Cargo.toml`. Для проверки встроенного движка передайте `--features bundled -- --ignored` при заданном `FKC_ENGINE_ZIP`. Перед этой проверкой укажите временные `LOCALAPPDATA` и `USERPROFILE`, уберите `FKC_ENGINE_DIR` из окружения и задайте `FKC_LOCAL_ONLY=1`. Так тест использует собственные настройки и сертификат. Этот же режим позволяет проверять окно и прокси на одном ПК без правила брандмауэра. Прокси в этом режиме слушает только `127.0.0.1`.

Готовность движка передаётся строкой `FKC_EVENT` с JSON. Статус базы может меняться уже после запуска процесса. Окно учитывает только события текущего запуска.
