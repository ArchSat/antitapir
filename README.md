# AntiTapir — обход региональной блокировки Bungie (Destiny 2)

Self-hosted «Smart DNS» для обхода региональной блокировки Bungie (ошибка **TAPIR**)
и сбоя загрузки файлов конфигурации (ошибка **TOAD**) в Destiny 2.

Идея простая: клиент (или роутер вместо него) резолвит игровые авторизационные зоны
Bungie в IP этого VPS, а VPS прозрачно ретранслирует трафик на настоящие серверы
Bungie/Akamai. **На клиенте — никаких VPN и туннелей**, только смена DNS (а если
сплит-DNS настроен на роутере — клиент вообще не меняется).

Работает на PS5 / Xbox / ПК без установки чего-либо на клиент.

> **Важно:** проект не обходит блокировки Роскомнадзора и не является VPN или
> анти-блок-сервисом. Решается другая проблема — региональные ограничения самой
> Bungie в Destiny 2 (ошибки **TAPIR/TOAD**): игровые DNS-зоны резолвятся в VPS
> за пределами России, и Bungie видит соединение с европейского IP.

## Как это работает (за 30 секунд)

```
Клиент / роутер (DNS)
   │  www7.signon2.deadorbit.net  ->  203.0.113.10   (подмена)
   │  cdn.deadorbit.net           ->  203.0.113.10   (подмена)
   ▼
VPS 203.0.113.10 (Нидерланды — эгресс не российский)
   ├─ :53  dnsmasq (sdp-dns)
   │        зоны deadorbit.net / gravityshavings.net / steamserver.net -> IP VPS
   ├─ :443 demux (sdp-demux, nginx-stream + ssl_preread, +PROXY)
   │        ├─ SNI из игровых зон -> stripper 127.0.0.1:9444 -> passthrough на реальный
   │        │                     сервер Bungie :443 (stripper снимает PROXY-заголовок;
   │        │                     TLS НЕ расшифровывается)
   │        └─ всё прочее (сайт/сканеры) -> host nginx :8443 (PROXY с реальным IP клиента)
   └─ :80  host nginx (game-cdn-proxy)
            └─ Host из игровых зон -> reverse-proxy на настоящий origin (Akamai) по HTTP
               сюда игра качает манифесты контента/конфиги — без этого TOAD
   ▼
Реальные серверы Bungie / Akamai
```

Три слоя, каждый закрывает свою дыру:

1. **DNS (:53)** — игра резолвит зоны авторизации/CDN в VPS вместо настоящих IP.
   Без этого игра коннектится напрямую к заблокированным эндпоинтам → **TAPIR** (гео-блок).
2. **SNI-ретрансляция (:443)** — TLS-трафик игры идёт через VPS на настоящие серверы.
   TLS не расшифровывается (`ssl_preread`) — сертификат Destiny доезжает до клиента
   end-to-end. Через этот слой работают логин (signon2) и P2P.
3. **HTTP-ретрансляция (:80)** — Destiny 2 качает манифесты контента/конфигов по
   **чистому HTTP** (не TLS) с `cdn.deadorbit.net`. Без прокси на :80 дефолтный сайт
   VPS отвечает на манифест **404** → «не удалось загрузить файлы конфигурации» → **TOAD**.

## Ошибки, которые решает этот стек

| Ошибка | Что означает | Причина | Что чинит |
|---|---|---|---|
| **TAPIR** | Региональная блокировка Bungie | Игра резолвит зоны в настоящие IP и коннектится напрямую (российский эгресс) | DNS-подмена + SNI-ретрансляция :443 (нитерландский эгресс) |
| **TOAD** | Не удалось загрузить файлы конфигурации | Игра качает манифест по HTTP :80, а VPS отдаёт на него 404 | HTTP reverse-proxy :80 (`game-cdn-proxy`) |

Подробный разбор и методика диагностики — в [docs/troubleshooting.md](docs/troubleshooting.md).

## Структура репозитория

```
antitapir/
├── README.md                  — этот файл
├── docker-compose.yml         — стек: dns + demux (контейнеры) + acl-manager
├── cutover.sh                 — кат-овер :443 (Фаза 3, с авто-откатом)
├── update-acl.sh              — добавление IP в :53-ACL через самообслуживание
│                                acl-manager (POST на loopback, для динамического
│                                домашнего IP)
├── vps-hardening/             — харденинг VPS под нагрузкой (клоны файлов хоста):
│   │                            99-sdp-hardening.conf — sysctl conntrack;
│   │                            sdp-conntrack-tune.service — тюнинг после firewalld;
│   │                            sdp-ipset-prepare.service — пустой ipset до firewalld
│   │                            (для direct-правил ACL);
│   │                            sdp-backup.sh/.service/.timer — ежедневный бэкап
│   │                            конфигов и состояния (04:30 UTC, 14 дней);
│   │                            sdp-healthcheck.sh/.service/.timer — проверка
│   │                            здоровья каждые 5 минут (только journal, без алертов)
├── dnsmasq/
│   ├── Dockerfile             — alpine + dnsmasq
│   └── dnsmasq.conf           — подмена зон (address=/зона/IP_VPS), кэш 20k
├── demux/
│   ├── Dockerfile             — nginx:alpine (stream-модуль)
│   ├── nginx.conf             — прод SNI-демукс :443 (со stripper-хопом)
│   └── nginx-test.conf        — тест-демукс :10443 (та же схема, прод не трогает)
├── host-nginx/
│   ├── game-cdn-proxy.conf    — HTTP :80 proxy для игровых зон (фикс TOAD),
│   │                            limit_conn + limit_rate (харденинг)
│   ├── 00-hardening.conf      — server_tokens off + зона limit_conn (все vhost)
│   ├── acl-allow.conf         — nginx-фрагменты для публикации самообслуживания
│   ├── acl-https.conf         — HTTPS-блок домена самообслуживания (serving через
│   │                            PROXY от demux — реальный IP клиента)
│   └── install.sh             — установка в /etc/nginx/conf.d/ VPS (с откатом)
├── router/
│   ├── apply-split-dns.sh     — OpenWrt: split-DNS трёх зон на VPS (с бэкапом)
│   └── rollback-split-dns.sh  — откат сплит-DNS на роутере
├── acl-manager/               — веб-морда :53 ACL (whitelist клиентских IP):
│   │                            самообслуживание / + админка /admin
│   │                            («кнопка — и твой IP добавлен», TTL 7 дней)
│   ├── app.py                 — Flask-приложение (gunicorn: 1 воркер, 8 потоков)
│   ├── acl_backend.py         — бэкенды: dryrun (локально) / ipset (VPS) /
│   │                            firewalld (legacy-откат)
│   ├── templates/             — index.html (админка), allow.html (публичная)
│   ├── data/whitelist.json    — источник истины (IP + срок действия)
│   ├── Dockerfile
│   ├── run-local.sh           — локальный запуск (Docker, dry-run)
│   └── README.md              — подробности: самообслуживание, TTL, rate limit, деплой
└── docs/
    ├── domains.md             — какие зоны подменяются, зачем и как пропускаются
    ├── architecture.md        — подробная архитектура и потоки трафика
    └── troubleshooting.md     — диагностика TOAD/TAPIR, грабли, проверки
```

## Развёртывание

### Фаза 0 — предусловия
- VPS с публичным IP (в этом решении — `203.0.113.10`, Нидерланды), Docker +
  docker compose v2+, firewalld.
- Роутер OpenWrt (с dnsmasq) — либо ручная установка DNS на каждом клиенте.
- IP VPS зашит в `dnsmasq/dnsmasq.conf` и `router/*.sh`. При смене — обновить в
  обоих местах (и в `router/apply-split-dns.sh` передать новый IP аргументом).

### Фаза 1 — DNS на VPS (нулевой риск)
```bash
cd /opt/smart-dns-proxy        # или каталог репозитория на VPS
docker compose up -d dns
# проверка подмены:
docker exec sdp-dns nslookup deadorbit.net 127.0.0.1        # -> 203.0.113.10
docker exec sdp-dns nslookup bungie.net 127.0.0.1           # -> настоящий IP (напрямую)
```
:443 не трогает, сайт продолжает работать как раньше.

### Фаза 2 — тест ретранслятора (необязательно, безопасно)
```bash
docker compose --profile cutover build demux
# прогон тест-конфига на :10443, прод не поднимается:
docker run --rm --network host \
  -v "$PWD/demux/nginx-test.conf:/etc/nginx/nginx.conf:ro" sdp/demux:local
# (для проверки с другой машины временно открыть порт:
#  firewall-cmd --add-port=10443/tcp, потом --remove-port=10443/tcp)
# с другой машины проверить обе ветки (игровой SNI и сайт):
echo | openssl s_client -connect <VPS>:10443 -servername www7.signon2.deadorbit.net 2>/dev/null | openssl x509 -noout -subject
```

### Фаза 3 — кат-овер :443
```bash
./cutover.sh
```
Скрипт: бэкапит `/etc/nginx` → переводит хостовый nginx на `127.0.0.1:8443`
(+PROXY protocol) → поднимает demux на :443 → проверяет сайт и Bungie-SNI.
При сбое — авто-откат. Окно даунтайма ~1–3 c.

### Фаза 4 — HTTP-прокси :80 (фикс TOAD)
```bash
./host-nginx/install.sh
```
Копирует `game-cdn-proxy.conf` в `/etc/nginx/conf.d/`, гоняет `nginx -t`, reload.
Сайт не затрагивается. При неудачном `nginx -t` — авто-откат.

### Фаза 5 — split-DNS на роутере (чтобы клиенты не менять)
На роутере OpenWrt (запускать с машины, имеющей доступ к роутеру):
```bash
scp router/apply-split-dns.sh root@192.168.1.1:/tmp/
ssh root@192.168.1.1 /tmp/apply-split-dns.sh            # VPS_IP по умолчанию 203.0.113.10
# или с другим IP:  /tmp/apply-split-dns.sh 1.2.3.4
```
Скрипт добавляет три зоны в dnsmasq роутера (форвард на VPS), с бэкапом и идемпотентностью.
Откат: `router/rollback-split-dns.sh`.

### Фаза 6 — ACL на :53 (безопасность + самообслуживание) — выполнена

:53 закрыт для всех, кроме IP из whitelist. Реализация — `acl-manager` с
**ipset-бэкендом** (ядровой сет `ipset sdp_whitelist` + direct-правила
firewalld в `INPUT_direct`, проверяются до правил зон; атомарный
restore+swap при каждом применении, per-element timeout для TTL-записей):

**A. Веб-морда `acl-manager` (основной путь):** whitelist клиентских IP с
главной страницей самообслуживания `/` — человек открывает **`http://203.0.113.10/`**
(голый IP, DNS не нужен — важно, когда :53 под ACL) и жмёт кнопку,
его IP сразу добавляется в whitelist и в ядровой сет (с TTL и rate-limitом).
Админка — `/admin` (только с личного wg-VPN egress, иначе SSH-туннель).
Запуск и подробности — в [acl-manager/README.md](acl-manager/README.md).
Для наружной доступности главной страницы нужен nginx-фрагмент из
[host-nginx/acl-allow.conf](host-nginx/acl-allow.conf).

**B. Вручную (с VPS):**
```bash
./update-acl.sh <домашний_IP>   # POST в самообслуживание acl-manager на loopback
```

### Харденинг под нагрузкой (P1, 2026-12-07)

Продакшн-нагрузка: тысячи пользователей, 1 ядро / 2 ГБ RAM, соседи
(postgres/rabbitmq/prometheus/почта). Что сделано (всё и на VPS, и в
репозитории — `vps-hardening/`, `host-nginx/00-hardening.conf`):

| Что | Изменение | Зачем |
|---|---|---|
| nginx | `worker_rlimit_nofile 8192`, `worker_connections 4096`, `server_tokens off` | дефолты рассчитаны на 1024 fd — на игровом :80 (тысячи коротких сессий манифестов) упирался в лимит; версия скрыта |
| nginx, игровой :80 | `limit_conn 6` на IP + `limit_rate_after 1m` + `limit_rate 2m` | одна сессия не выжигает 100 Мбит канала и ядро на conntrack |
| conntrack | `nf_conntrack_max 262144`, `tcp ESTABLISHED 7200с` (+ sysctl.d, modules-load.d, oneshot-юнит после firewalld) | дефолтных 65536 хватало впритык при пиках; таблица переполняется — дроп пакетов у всех |
| dnsmasq | `cache-size=20000`, `dns-forward-max=1500` | кэш игровых зон переживает пики; дефолтных 150 записей не хватало |
| demux | `worker_connections 4096` + `worker_rlimit_nofile 8192` | то же, что nginx, на :443 |
| docker | `mem_limit`: dns 128m, demux 384m | OOM-killer придушит контейнер, а не соседние сервисы / всю машину |
| acl-manager | gunicorn `-w 1 --threads 8` (был `python app.py`), janitor на уровень модуля | rate-limit и janitor in-process → воркер обязан быть один; gunicorn — нормальный сервер вместо dev-сервера Flask |
| ACL :53 | ipset-бэкенд вместо rich rules (см. выше) | rich rules — O(N) вызовов D-Bus + reload; ipset — O(1) в ядре. nft-таблица не сработала: accept в nft не прерывает iptables-legacy цепочки firewalld (подробно в acl-manager/README.md) |
| firewalld | удалён открытый сервис `dns`, per-IP rich rules :53 удалены | :53 только через ipset sdp_whitelist; SSH-правило (3388, wg-egress) не тронуто |

Бэкапы всех изменений — `/root/sdp-backups/<TS>-*/` на VPS.
Откаты — в таблице «Откат» ниже и в `acl-manager/README.md`.

## Полезные команды

```bash
cd /opt/smart-dns-proxy
docker compose ps                                         # статус контейнеров
docker compose logs -f dns                                # логи dnsmasq
docker compose --profile cutover logs -f demux            # логи demux

# С VPS:
docker exec sdp-dns nslookup www7.signon2.deadorbit.net 127.0.0.1   # -> IP VPS (подмена)

# Манифест через :80-прокси (ожидается не 404):
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'Host: cdn.deadorbit.net' \
  'http://127.0.0.1/D2_ProdRetail/content_manifest/Steam/Russian/Digital/<...>/<...>.pb'

# Passthrough Bungie-SNI (ожидается сертификат Destiny CA):
echo | openssl s_client -connect 127.0.0.1:443 -servername www7.signon2.deadorbit.net 2>/dev/null \
  | openssl x509 -noout -subject -issuer

# Сайт через demux->8443 (ожидается 200):
curl -sk -o /dev/null -w '%{http_code}\n' https://site.example.com/

# Здоровье и бэкапы (на VPS):
systemctl start sdp-healthcheck && systemctl status sdp-healthcheck --no-pager | head -3
journalctl -t sdp-healthcheck -p err -n 5          # ошибки проверок (пусто = всё здорово)
systemctl start sdp-backup && ls -lh /root/sdp-backups/daily/ | tail -2
systemctl list-timers 'sdp-*' --no-pager           # все таймеры проекта
```

## Безопасность

**:53 — под ACL (с 2026-12-07).** Открытый сервис `dns` в firewalld убран;
:53 (udp/tcp) пропускается только для IP из ядрового сета `ipset
sdp_whitelist` (direct-правила в `INPUT_direct`, проверяются до правил зон;
ACCEPT там терминален для filter-таблицы). Пустой сет = fail-closed: никто,
кроме whitelist. Управление — `acl-manager` (см. выше и
[acl-manager/README.md](acl-manager/README.md)):

1. **Самообслуживание**: человек сам добавляет свой IP кнопкой на
   `http://203.0.113.10/` — с TTL (по умолчанию 7 дней, per-element
   timeout живёт в ядре — даже если сервис мёртв, запись истечёт сама)
   и rate-limitом (5 добавлений/сутки на IP, nginx `limit_req` до приложения).
2. **Админка `/admin`**: allow только с личного wg-VPN egress (203.0.113.53)
   + `deny all`; с других машин — SSH-туннель `ssh -L 18053:127.0.0.1:8053
   vps`. **Второй уровень — токен** (`ACL_ADMIN_TOKEN` в
   `/etc/sdp-acl.env` на VPS): без входа на `/admin/login` панель не
   откроется. Ручное добавление/удаление IP и CIDR (в т.ч. бессрочных),
   кнопка «Применить» (полная сверка whitelist с сетом), строка
   «последний apply» (когда/кто/результат).
3. **Альтернатива (надёжнее)**: пусть роутер сам отвечает на игровые зоны
   (`address=/зона/IP_VPS` прямо в dnsmasq роутера, а не форвард на VPS).
   Тогда :53 на VPS вообще не нужен публичным — остаются только :443/:80.
   подробнее в [docs/architecture.md](docs/architecture.md#вариант-роутер-отвечает-сам).

dnsmasq защищён `domain-needed` / `bogus-priv` (не открытый резолвер для
произвольных зон), но апстрим-форвард на 1.1.1.1/8.8.8.8 всё равно делал бы
его пригодным для DNS-амплификации — поэтому ACL обязателен и теперь закрыт.

Прочее: `server_tokens off` (версии nginx не раскрываются), mem_limit у контейнеров
(OOM-killer вместо смерти машины), conntrack 262144 (пиковые нагрузки),
SSH только с wg-egress (rich rule 3388).

## Откат

| Слой | Как откатить |
|---|---|
| Кат-овер :443 | `cp -a /root/sdp-backups/<TS>/nginx-etc /etc/nginx && nginx -t && systemctl reload nginx`, затем `docker compose --profile cutover rm -sf demux` |
| HTTP-прокси :80 | `rm /etc/nginx/conf.d/game-cdn-proxy.conf && nginx -t && systemctl reload nginx` (install.sh делает бэкап) |
| Сплит-DNS роутера | `router/rollback-split-dns.sh` (или восстановление из `/root/sdp-router-backup/`) |
| DNS на VPS | `docker compose down` — но тогда зоны больше не подменяются |
| ACL на :53 (ipset) | `sed -i 's/ACL_BACKEND=ipset/ACL_BACKEND=firewalld/' /etc/systemd/system/sdp-acl-manager.service && systemctl daemon-reload && systemctl restart sdp-acl-manager`, затем «Применить» в админке — вернёт rich rules. Полностью: `systemctl disable --now sdp-acl-manager` (:53 останется закрытым — это и есть fail-closed) |
| Харденинг (nginx/conntrack/лимиты) | бэкапы в `/root/sdp-backups/<TS>-*/` на VPS (nginx-etc, и пр.); sysctl: `rm /etc/sysctl.d/99-sdp-hardening.conf && sysctl --system`; mem_limit: убрать из docker-compose.yml и пересоздать контейнеры |

## Ограничения / грабли

- SNI-демукс перехватывает только TLS с SNI на :443/tcp. Захардкоженные IP, UDP/QUIC —
  мимо (сейчас игра их для авторизации не использует, но проверять при смене версии игры).
- `play.gravityshavings.net` в публичном DNS — NXDOMAIN, но wildcard dnsmasq отдаёт на
  него IP VPS → demux не может его зарезолвить → ошибка. Если игра начнёт его использовать —
  см. [docs/troubleshooting.md](docs/troubleshooting.md#playgravityshavingsnet--nxdomain).
- signon2 использует приватный CA Bungie (Tiger Root Authority). Passthrough прозрачен,
  игру приватный корень не беспокоит (он вшит в игру). `curl` к signon2 покажет
  `unknown CA` — это **нормально**, не ошибка.
- Формально — нарушение ToS Bungie. Возможны account-level ограничения для RU-аккаунтов;
  для PS5 нужен нероссийский PSN-аккаунт.
- После кат-овера реальный IP клиента в логах хостового nginx сохраняется через PROXY
  protocol. Если в `access.log` виден `127.0.0.1` — PROXY-prot рассогласован, см. логи demux.
- `certbot renew` работает: :80 хостового nginx не заблокирован (ACME HTTP-01), а игровой
  :80-прокси матчится только на три игровые зоны и не мешает Let's Encrypt.

## Статус (на 2026-12-07)

- [x] **Фаза 1** (DNS на VPS) — развёрнута.
- [x] **Фаза 3** (кат-овер :443) — сделан, сайт и Bungie-passthrough проверены.
- [x] **Фаза 4** (HTTP-прокси :80, фикс TOAD) — развёрнут, манифест через VPS отдаётся (206).
- [x] **Фаза 5** (split-DNS роутера) — применён (три зоны форвардятся на VPS).
- [x] **Фаза 6** (ACL на :53) — **выполнена на VPS (2026-12-07), обновлено
       после харденинга**: открытый сервис `dns` убран, :53 разрешён только
       whitelist-IP через ядровой сет `ipset sdp_whitelist` + direct-правила
       firewalld в `INPUT_direct` (атомарный restore+swap, O(1); per-IP rich
       rules удалены как немасштабируемые; nft-таблица не подошла — accept в
       nft не прерывает iptables-legacy цепочки, подробности в
       acl-manager/README.md). `sdp-acl-manager`: systemd-юнит, нативный venv +
       gunicorn (1 воркер, 8 потоков), loopback :8053, `ACL_BACKEND=ipset`,
       startup-apply из whitelist.json; startup-юнит `sdp-ipset-prepare`
       создаёт пустой сет до firewalld. Публичная страница самообслуживания —
       **http://203.0.113.10/** (nginx `default_server` на :80 → 8053,
       `/admin` — allow только wg-egress 203.0.113.53 + deny all).
       E2E-тест кнопки пройден (добавление → сет → удаление). ВНИМАНИЕ:
       домашний эгресс динамический — при его смене игровые DNS-запросы
       перестанут проходить; лечится открытием http://203.0.113.10/ с
       любого устройства дома (кнопка добавит текущий эгресс),
       `./update-acl.sh <IP>` на VPS или `/admin` через SSH-туннель.
- [x] **Харденинг под нагрузкой (P1, 2026-12-07)** — выполнен: nginx
       (worker_rlimit_nofile/worker_connections, server_tokens off,
       limit_conn + limit_rate на игровом :80), conntrack 262144/ESTABLISHED
       7200с (+ юниты), dnsmasq cache 20k / forward-max 1500, demux
       worker_connections 4096, mem_limit контейнеров (dns 128m / demux 384m),
       gunicorn для acl-manager, ipset-бэкенд ACL. Всё и на VPS, и в репо;
       бэкапы — `/root/sdp-backups/`.
- [ ] Игровая проверка TOAD — манифест отдаётся (206), нужно подтвердить в самой игре,
      что логин проходит без TOAD.
- [x] **P2 (надёжность, 2026-12-07)** — выполнено:
      ежедневный бэкап (`sdp-backup.timer`, 04:30 UTC, `/root/sdp-backups/daily/`,
      хранение 14 дней: whitelist, ipset-бэкап, nginx/firewalld/sysctl-конфиги,
      юниты, compose);
      healthcheck каждые 5 минут (`sdp-healthcheck.timer`: сервисы, контейнеры,
      порты :53/:443/:80/:8053, ipset, conntrack<80%, диск<90%, память —
      только journal, без алертов — решение пользователя);
      токен на `/admin` (`ACL_ADMIN_TOKEN` в `/etc/sdp-acl.env`, chmod 600,
      вход через `/admin/login` — токен не светится в URL/логах) — второй
      уровень поверх wg-only.
      fail2ban осознанно пропущен: SSH и /admin уже только с wg-egress.
      CGNAT-нюанс задокументирован в acl-manager/README.md.
- [x] Опенсорс-подготовка: README только на русском; лицензия **MIT**
      (`LICENSE`); донат — ЮMoney fundraise (виджет и ссылка на публичной
      странице самообслуживания + `.github/FUNDING.yml`); игровые зоны
      описаны в [docs/domains.md](docs/domains.md). Публикация — свежим
      репозиторием одним коммитом.
