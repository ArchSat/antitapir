#!/usr/bin/env bash
# OpenWrt: split-DNS для трёх игровых зон Bungie -> AntiTapir VPS.
# Добавляет зоны в dnsmasq роутера (list server '/зона/VPS_IP'), форвард на VPS.
# С бэкапом /etc/config/dhcp и идемпотентностью (повторный запуск не дублирует записи).
#
# Запускать НА роутере (OpenWrt):  apply-split-dns.sh [VPS_IP]
# По умолчанию VPS_IP = 203.0.113.10.
set -euo pipefail
VPS_IP="${1:-203.0.113.10}"
ZONES="deadorbit.net gravityshavings.net steamserver.net"
TS=$(date +%Y%m%d-%H%M%S)
BK="/root/sdp-router-backup"

command -v uci >/dev/null 2>&1 || { echo "!! uci не найден — запускать на OpenWrt"; exit 1; }

mkdir -p "$BK"
echo "[1/4] бэкап /etc/config/dhcp -> $BK/dhcp-$TS.cfg"
cp -a /etc/config/dhcp "$BK/dhcp-$TS.cfg"

echo "[2/4] добавление зон (идемпотентно)"
for z in $ZONES; do
    entry="/$z/$VPS_IP"
    if uci get dhcp.@dnsmasq[0].server 2>/dev/null | grep -qF "$entry"; then
        echo "    - $entry уже есть, пропуск"
    else
        echo "    + $entry"
        uci add_list dhcp.@dnsmasq[0].server="$entry"
    fi
done

echo "[3/4] uci commit dhcp"
uci commit dhcp

echo "[4/4] перезапуск dnsmasq"
/etc/init.d/dnsmasq restart

echo
echo "OK. Проверка:"
echo "  nslookup www1.signon2.deadorbit.net   # -> $VPS_IP (подмена)"
echo "  nslookup cdn.deadorbit.net            # -> $VPS_IP (подмена, для :80-прокси)"
echo "  nslookup bungie.net                   # -> настоящий IP (НЕ $VPS_IP, идёт через stubby)"
echo
echo "Откат: restore $BK/dhcp-$TS.cfg или запустить rollback-split-dns.sh"
