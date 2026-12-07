#!/bin/bash
# sdp-healthcheck.sh — лёгкая проверка здоровья AntiTapir.
#
# Запускается таймером sdp-healthcheck.timer (каждые 5 минут). БЕЗ алертов:
# неудачи пишутся в journal с приорит user.err (logger -t sdp-healthcheck),
# при успехе — тишина. Смотреть: journalctl -t sdp-healthcheck -p err
# или systemctl status sdp-healthcheck.
#
# Что проверяется:
# - systemd-сервисы: sdp-acl-manager, sdp-ipset-prepare, nginx, docker, firewalld;
# - контейнеры sdp-dns (running + healthy) и sdp-demux (running);
# - порты: :53 udp (dig через loopback), :443, :80, :8053;
# - ipset sdp_whitelist существует (от него зависит ACL :53);
# - conntrack заполнен < 80%;
# - диск / заполнен < 90%;
# - MemAvailable > 100 МБ.
#
# Установка на хост:
#   cp sdp-healthcheck.sh /usr/local/sbin/ && chmod 755 /usr/local/sbin/sdp-healthcheck.sh
#   cp sdp-healthcheck.service sdp-healthcheck.timer /etc/systemd/system/
#   systemctl daemon-reload && systemctl enable --now sdp-healthcheck.timer
set -uo pipefail

FAIL=0
err() { FAIL=1; logger -t sdp-healthcheck -p user.err "ПРОВЕРКА: $*"; }

# 1) systemd-сервисы
for svc in sdp-acl-manager sdp-ipset-prepare nginx docker firewalld; do
  systemctl is-active -q "$svc" || err "сервис $svc не active"
done

# 2) контейнеры
running=$(docker inspect -f '{{.State.Running}}' sdp-dns 2>/dev/null || echo false)
[[ "$running" == true ]] || err "контейнер sdp-dns не запущен"
health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' sdp-dns 2>/dev/null || echo none)
[[ "$health" == healthy || "$health" == none ]] || err "sdp-dns health: $health"
running=$(docker inspect -f '{{.State.Running}}' sdp-demux 2>/dev/null || echo false)
[[ "$running" == true ]] || err "контейнер sdp-demux не запущен"

# 3) порты (loopback; :53 — ACL не трогает: -i lo ACCEPT в INPUT раньше direct)
# :53 — минимальный сырой DNS-запрос через python3: на хосте НЕТ dig/nslookup
# (bind-utils не установлен), а ставить пакет ради одной проверки не нужно.
timeout 6 python3 - <<'PYEOF' || err "DNS :53 не отвечает"
import socket, sys
q = (b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00'
     b'\x07example\x03com\x00'
     b'\x00\x01\x00\x01')
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
try:
    s.sendto(q, ('127.0.0.1', 53))
    data, _ = s.recvfrom(512)
    sys.exit(0 if len(data) > 12 else 1)
except (socket.timeout, OSError):
    sys.exit(1)
finally:
    s.close()
PYEOF
timeout 3 bash -c '</dev/tcp/127.0.0.1/443' 2>/dev/null || err "порт :443 не слушается"
timeout 3 bash -c '</dev/tcp/127.0.0.1/80' 2>/dev/null || err "порт :80 не слушается"
timeout 3 bash -c '</dev/tcp/127.0.0.1/8053' 2>/dev/null || err "порт :8053 (acl-manager) не слушается"

# 4) ipset (fail-closed ACL зависит от его существования)
ipset list sdp_whitelist >/dev/null 2>&1 || err "ipset sdp_whitelist отсутствует"

# 5) conntrack < 80%
ct_max=$(cat /proc/sys/net/netfilter/nf_conntrack_max 2>/dev/null || echo 0)
ct_cur=$(cat /proc/sys/net/netfilter/nf_conntrack_count 2>/dev/null || echo 0)
if (( ct_max > 0 && ct_cur * 100 / ct_max > 80 )); then
  err "conntrack $ct_cur/$ct_max (> 80%)"
fi

# 6) диск / < 90%
disk_use=$(df -P / | awk 'NR==2 {gsub(/%/,""); print $5}')
[[ -n "$disk_use" ]] && (( disk_use >= 90 )) && err "диск / заполнен на ${disk_use}%"

# 7) память
mem_avail_kb=$(awk '/^MemAvailable/ {print $2}' /proc/meminfo)
[[ -n "$mem_avail_kb" ]] && (( mem_avail_kb < 102400 )) \
  && err "мало памяти: MemAvailable $(( mem_avail_kb / 1024 )) МБ"

if (( FAIL != 0 )); then
  exit 1
fi
# Успех — молча (не спамим journal; успех виден по systemctl status)
exit 0
