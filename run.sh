#!/bin/sh
# Starts the F_ckCensor proxy on all interfaces.
# Decrypts only Yandex, raw.githubusercontent.com and mitm.it; other traffic is tunneled as is.
# Set PORT to change the port, FKC_DEBUG=1 to write logs/.
cd "$(dirname "$0")" || exit 1
exec .venv/bin/mitmdump -s fkc_proxy.py --listen-host 0.0.0.0 --listen-port "${PORT:-8080}" \
  --allow-hosts '(^|\.)yandex\.(net|ru|com)(:|$)' \
  --allow-hosts '^raw\.githubusercontent\.com(:|$)' \
  --allow-hosts '^mitm\.it(:|$)' \
  --set flow_detail=0
