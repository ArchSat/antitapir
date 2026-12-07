#!/usr/bin/env bash
# Установка HTTP :80 reverse-proxy для игровых зон (фикс TOAD) в хостовый nginx VPS.
# Копирует game-cdn-proxy.conf в /etc/nginx/conf.d/, проверяет конфиг, reload.
# При сбое nginx -t — авто-откат (убирает файл). Сайт site/mail не затрагивается.
#
# Запускать НА VPS:  ./host-nginx/install.sh
set -euo pipefail
cd "$(dirname "$0")"
SRC=game-cdn-proxy.conf
DST=/etc/nginx/conf.d/game-cdn-proxy.conf
TS=$(date +%Y%m%d-%H%M%S)
BK="/root/sdp-backups/${TS}-nginx-gamescdn"

[ -f "$SRC" ] || { echo "!! не найден $SRC (рядом со скриптом)"; exit 1; }
command -v nginx >/dev/null 2>&1 || { echo "!! nginx не найден — запускать на VPS"; exit 1; }

mkdir -p "$BK"
echo "[1/4] бэкап /etc/nginx/conf.d -> $BK/conf.d"
cp -a /etc/nginx/conf.d "$BK"/conf.d 2>/dev/null || true
[ -f "$DST" ] && cp -a "$DST" "$BK"/game-cdn-proxy.conf.bak && echo "    (существующий $DST сохранён в $BK)"

echo "[2/4] $SRC -> $DST"
cp "$SRC" "$DST"

echo "[3/4] nginx -t"
if ! nginx -t 2>&1; then
    echo "!! nginx -t не прошёл — откат"
    rm -f "$DST"
    [ -f "$BK"/game-cdn-proxy.conf.bak ] && cp -a "$BK"/game-cdn-proxy.conf.bak "$DST"
    echo "!! откат выполнен, конфиг возвращён к предыдущему состоянию"
    exit 1
fi

echo "[4/4] reload nginx"
nginx -s reload
echo
echo "OK: HTTP :80 proxy для игровых зон развёрнут."
echo "Проверка (манифест через VPS, ожидаете НЕ 404):"
echo "  curl -s -o /dev/null -w '%{http_code}\\n' -H 'Host: cdn.deadorbit.net' 'http://127.0.0.1/<путь_манифеста>'"
echo "Откат: rm $DST && nginx -t && nginx -s reload   (бэкап в $BK)"
