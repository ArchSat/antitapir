#!/usr/bin/env bash
# Обновление ACL на :53 при смене «белого» IP клиента (домашний IP динамический).
#
# Добавляет NEW-IP с TTL через САМООБСЛУЖИВАНИЕ acl-manager (POST / с
# X-Real-IP): запись попадает в whitelist.json и СРАЗУ в ядровой сет
# ipset sdp_whitelist (firewall direct-правила :53 проверяют его до правил
# firewalld). Старые записи не трогает.
#
# Запускать НА VPS. Требование: sdp-acl-manager запущен
# (systemctl status sdp-acl-manager).
#
# Нюансы:
# - запись получит TTL (ttl_days из whitelist.json, дефолт 7 дней); для
#   бессрочной записи добавляйте через /admin (SSH-туннель) без expires;
# - rate-limit самообслуживания (5 добавлений/сутки на IP) тоже действует.
#
# Использование: ./update-acl.sh <новый_IP>
set -euo pipefail
NEW=${1:?usage: update-acl.sh <new_ip>}
PORT="${ACL_MANAGER_PORT:-8053}"

# X-Real-IP acl-manager доверяет только с loopback — мы на самом VPS.
RESP=$(curl -fsS -X POST -H "X-Real-IP: ${NEW}" "http://127.0.0.1:${PORT}/" 2>&1) || {
    echo "!! acl-manager не отвечает на 127.0.0.1:${PORT}" >&2
    echo "   systemctl status sdp-acl-manager" >&2
    exit 1
}

if echo "$RESP" | grep -qE 'добавлен в whitelist|Уже в whitelist'; then
    echo "OK: ${NEW} в whitelist (TTL см. ttl_days в whitelist.json)."
    echo "Проверка в ядровом сете:"
    ipset list sdp_whitelist 2>/dev/null | grep -F "$NEW" || echo "  (в сете не найдено — проверьте вручную)"
else
    echo "!! сервер не подтвердил добавление; фрагмент ответа:" >&2
    echo "$RESP" | tr -d '\n' | grep -oE '<div class="(error|success)">.{0,200}' >&2 || true
    exit 1
fi
