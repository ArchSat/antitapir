#!/usr/bin/env bash
# Локальный запуск менеджера :53 ACL через Docker (dry-run backend — firewall НЕ трогает).
# После запуска:  http://127.0.0.1:8053
#
# Сеть адаптируется к движку:
# - Docker Desktop (WSL2): host-net — это VM, loopback из WSL не виден,
#   а публикация "127.0.0.1:порт" падает с 500 (известный баг). Поэтому
#   bridge + публикация порта, приложение биндится на 0.0.0.0 ВНУТРИ контейнера;
#   наружу порт торчит только в VM Docker Desktop (не в LAN).
# - Нативный движок (VPS/сервер): host-net + bind приложения строго на 127.0.0.1.
#
# whitelist.json монтируется из каталога репозитория — правки из веб-морды
# сохраняются в файл репозитория. Контейнер работает от твоего uid,
# чтобы файл не стал root-овым.
set -euo pipefail
cd "$(dirname "$0")"

PORT="${ACL_PORT:-8053}"
NAME="sdp-acl-manager"

DAEMON_NAME="$(docker info --format '{{.Name}}' 2>/dev/null || echo unknown)"
if [[ "$DAEMON_NAME" == *docker-desktop* ]]; then
  echo "== движок: Docker Desktop ($DAEMON_NAME) — bridge + публикация порта =="
  NET_ARGS=(-p "${PORT}:8053")
  ACL_BIND="0.0.0.0"
else
  echo "== движок: ${DAEMON_NAME} — host-net, bind только на loopback =="
  NET_ARGS=(--network host)
  ACL_BIND="127.0.0.1"
fi

# если контейнер с таким именем уже есть (крутится или брошен при прошлом
# падении) — убрать целиком (идемпотентный перезапуск)
if [ -n "$(docker ps -aq -f "name=^${NAME}$")" ]; then
  echo "== убираю старый контейнер ${NAME} =="
  docker rm -f "$NAME" >/dev/null
fi

echo "== собираю образ sdp/acl-manager:local =="
docker build -q -t sdp/acl-manager:local .

echo "== запускаю http://127.0.0.1:${PORT}  (бэкенд: dry-run) =="
echo "   извне:  ssh -L ${PORT}:127.0.0.1:${PORT} vps   затем http://127.0.0.1:${PORT}"
docker run -d --name "$NAME" \
  --restart unless-stopped \
  --user "$(id -u):$(id -g)" \
  "${NET_ARGS[@]}" \
  -v "$PWD/data:/data" \
  -e ACL_BACKEND=dryrun \
  -e ACL_WHITELIST_PATH=/data/whitelist.json \
  -e ACL_HOST="${ACL_BIND}" \
  -e ACL_PORT=8053 \
  sdp/acl-manager:local >/dev/null

echo "OK. UI: http://127.0.0.1:${PORT}   (админка: /admin)"
echo "Стоп: docker stop ${NAME}"
