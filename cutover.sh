#!/usr/bin/env bash
# kat-овер :443 — Фаза 3. Переводит хостовый nginx на 127.0.0.1:8443 (+PROXY protocol),
# затем поднимает SNI-демукс на :443. Есть авто-откат при сбое.
set -euo pipefail
cd /opt/smart-dns-proxy

# URL вашего сайта для пост-проверки после кат-овера
# (замените на свой домен или экспортируйте SITE_URL перед запуском)
SITE_URL="${SITE_URL:-https://site.example.com}"

TS=$(date +%Y%m%d-%H%M%S)
BK="/root/sdp-backups/${TS}"
mkdir -p "$BK"
cp -a /etc/nginx "$BK/nginx-etc"
echo "[1/7] бэкап /etc/nginx -> $BK/nginx-etc"

# Только АКТИВНО загружаемые файлы (resolved sites-enabled/* + conf.d/*.conf + nginx.conf),
# в которых есть активная (незакомментированная) listen-строка на :443.
# Отключённые файлы и .bak НЕ трогаем.
mapfile -t CANDIDATES < <({
        for l in /etc/nginx/sites-enabled/*; do readlink -f "$l" 2>/dev/null; done
        ls /etc/nginx/conf.d/*.conf 2>/dev/null
        echo /etc/nginx/nginx.conf
    } 2>/dev/null | sort -u)
FILES=()
for f in "${CANDIDATES[@]}"; do
    [ -f "$f" ] || continue
    grep -qE '^[[:space:]]*listen[^;]*\b443\b' "$f" && FILES+=("$f")
done
echo "[2/7] активные файлы с :443 -> ${FILES[*]:-<нет>}"
[ "${#FILES[@]}" -gt 0 ] || { echo "!! не найдено активного :443 listen — прервано (ничего не меняю)"; exit 1; }

rollback() {
    echo "!! ОШИБКА — откат: возвращаю /etc/nginx из бэкапа"
    rm -rf /etc/nginx
    cp -a "$BK/nginx-etc" /etc/nginx
    if nginx -t; then systemctl reload nginx; else echo "!! ВНИМАНИЕ: откат не удался, ручками: cp -a $BK/nginx-etc /etc"; fi
    docker compose --profile cutover rm -sf demux 2>/dev/null || true
}
trap rollback ERR

# 443 -> 127.0.0.1:8443 + proxy_protocol (только строки, начинающиеся с listen; комментарии не трогаем)
for f in "${FILES[@]}"; do
    sed -i -E '/^[[:space:]]*listen/ s/\b443\b/127.0.0.1:8443 proxy_protocol/g' "$f"
done
echo "[3/7] listen 443 -> 127.0.0.1:8443 proxy_protocol"

nginx -t
echo "[4/7] nginx -t OK -> reload (начинается окно даунтайма ~секунды)"
systemctl reload nginx

for i in $(seq 1 50); do ss -Htln 'sport = :443' | grep -q . || break; sleep 0.2; done
if ss -Htln 'sport = :443' | grep -q .; then echo "!! :443 не освободился"; exit 1; fi

echo "[5/7] старт demux на :443"
docker compose --profile cutover up -d demux
for i in $(seq 1 50); do ss -Htln 'sport = :443' | grep -q . && break; sleep 0.2; done
if ! ss -Htln 'sport = :443' | grep -q .; then echo "!! demux не занял :443"; exit 1; fi

trap - ERR
echo "[6/7] проверка"
code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$SITE_URL" || echo 000)
echo "    $SITE_URL -> HTTP $code"
subj=$(echo | openssl s_client -connect 127.0.0.1:443 -servername www7.signon2.deadorbit.net 2>/dev/null | openssl x509 -noout -subject 2>/dev/null || true)
echo "    Bungie SNI cert -> ${subj:-<пусто>}"
sleep 1
echo "    хвост access.log (ожидается реальный IP, не 127.0.0.1):"
tail -3 /var/log/nginx/access.log 2>/dev/null || true
echo "[7/7] готово"