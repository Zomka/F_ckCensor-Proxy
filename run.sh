#!/bin/sh
# Starts the F_ckCensor proxy on all interfaces.
# Decrypts only Yandex, raw.githubusercontent.com and mitm.it; other traffic is tunneled as is.
# Set PORT to change the port, FKC_DEBUG=1 to write logs/.
cd "$(dirname "$0")" || exit 1
# Ответ хранится в .autoupdate (yes или no); удалите файл, чтобы спросили снова.
if [ -d .git ] && [ ! -f .autoupdate ] && [ -t 0 ]; then
  printf 'Обновлять прокси автоматически при запуске? [y/N] '
  read -r answer
  case "$answer" in [yYдД]*) echo yes >.autoupdate ;; *) echo no >.autoupdate ;; esac
fi
if [ -d .git ] && [ "$(cat .autoupdate 2>/dev/null)" = yes ]; then
  ./update.sh || echo "F_ckCensor Proxy: обновиться не удалось, запускаю текущую версию"
fi
exec .venv/bin/mitmdump -s fkc_proxy.py --listen-host 0.0.0.0 --listen-port "${PORT:-8080}" \
  --allow-hosts '(^|\.)yandex\.(net|ru|com)(:|$)' \
  --allow-hosts '^raw\.githubusercontent\.com(:|$)' \
  --allow-hosts '^mitm\.it(:|$)' \
  --set flow_detail=0
