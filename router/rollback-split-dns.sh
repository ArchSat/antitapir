#!/usr/bin/env bash
# Откат split-DNS на роутере OpenWrt: убирает три игровые зоны из dnsmasq.
# После — DNS роутера возвращается к обычному (stubby/апстрим), игровые зоны
# больше не форвардятся на VPS.
#
# Запускать НА роутере (OpenWrt):  rollback-split-dns.sh [VPS_IP]
set -euo pipefail
VPS_IP="${1:-203.0.113.10}"
ZONES="deadorbit.net gravityshavings.net steamserver.net"

command -v uci >/dev/null 2>&1 || { echo "!! uci не найден — запускать на OpenWrt"; exit 1; }

echo "[1/3] удаление зон"
for z in $ZONES; do
    entry="/$z/$VPS_IP"
    if uci del_list dhcp.@dnsmasq[0].server="$entry" 2>/dev/null; then
        echo "    - удалено $entry"
    else
        echo "    - $entry не найдено (пропуск)"
    fi
done

echo "[2/3] uci commit dhcp"
uci commit dhcp

echo "[3/3] перезапуск dnsmasq"
/etc/init.d/dnsmasq restart

echo
echo "OK: игровые зоны убраны из split-DNS роутера."
echo "Проверка: nslookup www1.signon2.deadorbit.net  # -> теперь настоящий IP (не $VPS_IP)"
echo "Полный откат к бэкапу: cp -a <бэкап>/dhcp-<TS>.cfg /etc/config/dhcp && /etc/init.d/dnsmasq restart"
