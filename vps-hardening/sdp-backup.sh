#!/bin/bash
# sdp-backup.sh — ежедневный бэкап конфигов и состояния AntiTapir.
#
# Запускается таймером sdp-backup.timer (раз в сутки, Persistent=true —
# если VPS был выключен к моменту срабатывания, бэкап сделает при первом
# старте). Архив -> /root/sdp-backups/daily/, хранение 14 дней.
#
# Что попадает:
# - /opt/smart-dns-proxy (код + compose + конфиги dns/demux/nginx; БЕЗ venv
#   и __pycache__ — они пересобираются), включая data/whitelist.json;
# - /etc/sdp-acl.ipset — бэкап ipset-сета (ручное восстановление:
#   ipset restore < /root/sdp-backups/daily/<архив>/etc/sdp-acl.ipset);
# - /etc/nginx/conf.d, /etc/firewalld — конфиги firewall и vhost'ов;
# - sysctl/modules-load для conntrack;
# - все systemd-юниты sdp-*.
#
# Восстановление: tar -xzf <архив> -C / (осторожно: перетирает текущие
# конфиги — сначала посмотри содержимое: tar -tzf <архив>).
#
# Установка на хост:
#   cp sdp-backup.sh /usr/local/sbin/ && chmod 755 /usr/local/sbin/sdp-backup.sh
#   cp sdp-backup.service sdp-backup.timer /etc/systemd/system/
#   systemctl daemon-reload && systemctl enable --now sdp-backup.timer
set -euo pipefail

BACKUP_ROOT=/root/sdp-backups/daily
RETENTION_DAYS=14
TS=$(date -u +%Y%m%d-%H%M%S)
ARCHIVE="$BACKUP_ROOT/sdp-backup-$TS.tar.gz"

mkdir -p "$BACKUP_ROOT"
chmod 700 "$BACKUP_ROOT"

# Пути ОТНОСИТЕЛЬНО / (tar -C /). Отсутствующие пропускаем молча —
# на другой машине может не быть какой-то части (например, ipset-бэкапа).
PATHS=(
  opt/smart-dns-proxy
  etc/sdp-acl.ipset
  etc/nginx/conf.d
  etc/firewalld
  etc/sysctl.d/99-sdp-hardening.conf
  etc/modules-load.d/sdp-conntrack.conf
  etc/systemd/system/sdp-acl-manager.service
  etc/systemd/system/sdp-ipset-prepare.service
  etc/systemd/system/sdp-conntrack-tune.service
  etc/systemd/system/sdp-backup.service
  etc/systemd/system/sdp-backup.timer
  etc/systemd/system/sdp-healthcheck.service
  etc/systemd/system/sdp-healthcheck.timer
)

EXIST=()
for p in "${PATHS[@]}"; do
  [[ -e "/$p" ]] && EXIST+=("$p")
done
if ((${#EXIST[@]} == 0)); then
  logger -t sdp-backup -p user.err "нечего архивировать — ни один путь не найден"
  exit 1
fi

# venv и кэши не архивируем (пересобираются; venv раздут)
tar --exclude='.venv' --exclude='__pycache__' --exclude='*.pyc' \
    -czf "$ARCHIVE" -C / "${EXIST[@]}"
chmod 600 "$ARCHIVE"

# Ротация: храним RETENTION_DAYS дней
find "$BACKUP_ROOT" -name 'sdp-backup-*.tar.gz' -mtime +"$RETENTION_DAYS" -delete

SIZE=$(du -h "$ARCHIVE" | cut -f1)
logger -t sdp-backup -p user.info "бэкап готов: $ARCHIVE ($SIZE, путей: ${#EXIST[@]})"
echo "$ARCHIVE ($SIZE)"
