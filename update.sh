#!/bin/sh
# Обновляет прокси до последнего релиза. Нужна установка через git clone.
set -eu
cd "$(dirname "$0")"
git fetch --quiet --tags origin
latest=$(git tag --list 'v*' --sort=-v:refname | head -n 1)
[ -n "$latest" ] || exit 0
if git merge-base --is-ancestor "$latest" HEAD; then
  echo "F_ckCensor Proxy: обновлений нет"
  exit 0
fi
git merge --ff-only --quiet "$latest"
[ -x .venv/bin/pip ] && .venv/bin/pip install --quiet --disable-pip-version-check -r requirements.txt
echo "F_ckCensor Proxy: обновлено до $latest"
