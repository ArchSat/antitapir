# acl-manager — :53 ACL: whitelist клиентских IP + страница «кнопка — и ты в whitelist»

Две роли в одном сервисе:

1. **Самообслуживание `/`** — публичная главная страница: человек открывает URL,
   видит свой IP и жмёт «Добавить мой IP» — и его IP **сразу** попадает в
   whitelist и в firewall (:53 открыт для него). Ничего устанавливать не нужно.
   Записи живут ограниченный срок (TTL, по умолчанию 7 дней), потом чистятся
   автоматически.

2. **Админка `/admin`** — полный список, ручное добавление/удаление IP и CIDR,
   кнопка «Применить к firewall». Выставляется наружу только с личного wg-VPN
   egress (nginx: `allow 203.0.113.53` + `deny all`), остальным — 403; запасной
   путь — SSH-туннель на 8053. **Второй уровень — токен** (`ACL_ADMIN_TOKEN`,
   на VPS в `/etc/sdp-acl.env`): вход через `/admin/login` (токен в POST-форме,
   не в URL — не попадает в access-логи nginx); после входа — сессионная кука.
   Если переменная не задана (локальная разработка), панель открыта.
   Вверху — строка **«последний apply»**: время, успех/ошибка, инициатор
   (админка / самообслуживание / janitor / startup) и результат бэкенда;
   запись хранится в `data/last_apply.json` (переживает рестарты — видно,
   когда firewall применялся в последний раз).

Единый источник истины — `data/whitelist.json`.

## Страница самообслуживания

Основной адрес для друзей — **голый IP, без домена**: `http://203.0.113.10/`.

Также работают домены: `http://antitapir.example.com/` и `http://dns.example.com/`
каждый даёт 301 на свой https (один сертификат Let's Encrypt на оба имени,
автопродление); голый IP на :80 остаётся основным адресом и отдаётся напрямую,
без редиректа. На HTTPS цепочка такая: demux :443 (PROXY с реальным IP клиента) →
хостовый nginx :8443 → acl-manager: IP берётся из `$proxy_protocol_addr`, кнопка
самообслуживания работает. Панель `/admin` по HTTPS проверяет wg-egress по
PROXY-адресу (по этой цепочке `$remote_addr` всегда loopback, allow/deny по нему
не годится). Подробности — в [host-nginx/acl-https.conf](../host-nginx/acl-https.conf)
и [demux/nginx.conf](../demux/nginx.conf).

Почему не домен: если у человека DNS VPS единственный и на :53 включён ACL
(фаза 6), запрос к `dns.example.com` сам заблокирован — курица и яйцо. Голый IP
не требует ни DNS, ни сертификата; :80 на VPS уже открыт (там же игровой прокси),
отдельный порт не нужен.

```
Друг:  http://203.0.113.10/        (прямое подключение к host nginx :80)
         │
         ▼
   server listen 80 default_server → proxy_pass http://127.0.0.1:8053
   proxy_set_header X-Real-IP $remote_addr;   (на :80 всё прямо, без PROXY protocol)
         │
         ▼
   acl-manager: берёт IP из X-Real-IP (доверяет только запросам от
   loopback/приватных адресов — т.е. только локальному nginx),
   проверяет rate-limit, добавляет запись с TTL и СРАЗУ применяет
   к firewall (атомарный restore+swap ядрового сета ipset sdp_whitelist;
   direct-правило firewalld в INPUT_direct пропускает :53 только для
   адресов из сета)
```

После успешного добавления страница показывает «следующий шаг»: поставить
DNS-сервером `hint_dns` (из whitelist.json) — клиенту больше ничего не нужно.

Фрагменты nginx (limit_req_zone + server-блок с `location /admin { allow
<wg-egress>; deny all; }`) — в `host-nginx/acl-allow.conf`; там же опциональный
вариант с TLS-поддоменом. Публичная страница `/` наружу — для всех; `/admin` —
только с wg-VPN egress.

## Защита от злоупотреблений

Страница публичная — любой, кто узнает URL, может добавить свой IP. Это by design
(умный DNS для друзей), но нужны ограничения:

- **TTL** (`ttl_days` в whitelist.json, дефолт 7): запись живёт ограниченное
  время. Janitor-поток (раз в 6 ч, `ACL_JANITOR_SECS`) сам чистит просрочку
  и синхронизирует firewall — даже если никто не нажимает кнопки.
- **Rate limit**: не более `ACL_RATE_LIMIT` (дефолт 5) добавлений в сутки
  с одного IP. In-memory — после рестарта счётчики обнуляются.
- **Только публичные IP**: приватные/loopback/link-local отвергаются
  (главная страница без внятного публичного адреса — например через SSH-туннель —
  покажет подсказку, а не добавит мусор).
- **Лимит на nginx** (рекомендуется, см. `host-nginx/acl-allow.conf`):
  `limit_req zone=... rate=1r/s` — режет флуд до приложения.
- CGNAT-нюанс: если у человека оператор за CGNAT, в firewall попадёт публичный
  IP его NAT-шлюза — доступ получат все, кто за этим же NAT. Для умного DNS
  это нормально, но учитывать.

## Бэкенды

| Бэкенд | Где | Что делает |
|---|---|---|
| `dryrun` (по умолчанию) | локально | показывает команды, которые были бы выполнены; firewall НЕ трогает |
| `ipset` (VPS, рекомендуется) | VPS | ядровой сет `ipset sdp_whitelist` (hash:net): apply — атомарный `restore` во временный сет + `swap` (миллисекунды при любом числе IP, reload не нужен); direct-правила firewalld в `INPUT_direct` (проверяются ДО правил зон) пропускают :53 только для адресов из сета; per-element `timeout` для TTL-записей живёт в ядре. Fail-closed: пустой/отсутствующий сет = никого не пропускает |
| `firewalld` (legacy/аварийный откат) | VPS | `firewall-cmd`: убирает открытый сервис `dns`, добавляет rich-rule :53 для каждого IP whitelist, удаляет правила для отсутствующих, `--reload`. На большом whitelist деградирует (по вызову firewall-cmd на IP×протокол + полный reload, линейный перебор цепочки) |

Выбор: `ACL_BACKEND=dryrun|ipset|firewalld`.

**Почему ipset, а не rich rules / nft-таблица.** Rich rules — O(N) вызовов
D-Bus + reload на каждый apply и линейный перебор правил на пакет; на тысячах
IP это минуты и CPU. Отдельная nft-таблица с set не сработала: при firewalld
на iptables-legacy-бэкенде вердикт `accept` в nft-цепочке (NF_ACCEPT) не
прерывает последующие iptables-цепочки — пакет шёл дальше, в зону, где :53
закрыт, и дропался (проверено эмпирично: счётчик nft растёт, ответа нет).
Терминален только `drop`, но «перевёрнутая» схема (firewalld открывает :53
всем, nft дропает не-белым) — fail-open. ipset+direct fail-closed и
мгновенный.

**Инструменты в Docker.** ipset-бэкенду нужны бинари `ipset`, `firewall-cmd`,
`iptables` и ядровой доступный сет — в образе python:alpine их нет. На VPS
поэтому сервис запускается **нативно** (venv + gunicorn, см. ниже). Для
«пока только локально» это не нужно — локально работает dryrun.

## Запуск (Docker, локально)

```bash
cd acl-manager
./run-local.sh          # -> http://127.0.0.1:8053
```

Скрипт сам определяет движок:
- **Docker Desktop (WSL2)**: host-net — это VM, loopback из WSL не виден,
  поэтому bridge + публикация порта;
- **нативный движок (VPS/сервер)**: `--network host` + бинд строго на
  `127.0.0.1`.

`data/` монтируется в контейнер как `/data` (целый каталог, а не файл —
нужен для атомарной записи `.tmp` + rename). Контейнер работает от твоего
uid, чтобы `whitelist.json` не стал root-овым.

Стоп: `docker stop sdp-acl-manager`.

В рамках общего стека — через compose (на VPS):

```bash
docker compose up -d acl-manager     # dryrun по умолчанию
ACL_BACKEND=ipset docker compose up -d acl-manager   # на VPS — но там нужны
                                     # ipset/firewall-cmd в образе; см. «На VPS» ниже
```

Сервис в compose слушает только `127.0.0.1:8053` (network_mode: host,
`ACL_HOST=127.0.0.1`). С внешней машины: `ssh -L 8053:127.0.0.1:8053 vps`.

## На VPS (развёрнуто 2026-12-07, обновлено после hardening)

Запущено **нативно** (не в Docker): ipset-бэкенду нужны `ipset`,
`firewall-cmd`, `iptables` хоста. Под **gunicorn** (один воркер, 8 потоков —
rate-limit и janitor in-process):

- **Гонка одновременных нажатий закрыта локом**: gunicorn многопоточен, а
  цикл «прочитать whitelist → изменить → записать» без защиты терял бы
  обновления при параллельных POST-ах (два человека нажали кнопку в одну
  секунду — один IP молча пропал бы из файла). Вся транзакция (включая
  применение к firewall) сериализуется одним `_wl_lock`; janitor-поток и
  startup-apply идут через него же. Проверено: 20 одновременных добавлений
  → 20 записей в файле, ни одной потеряно.

- каталог: `/opt/smart-dns-proxy/acl-manager` (+ venv `.venv` с flask/gunicorn);
- юнит: `/etc/systemd/system/sdp-acl-manager.service` (в репозитории —
  `acl-manager/sdp-acl-manager.service`), `ACL_BACKEND=ipset`,
  `ACL_HOST=127.0.0.1`, `ACL_PORT=8053`, `Restart=always`, enabled на старт;
- токен админки: `EnvironmentFile=-/etc/sdp-acl.env` в юните
  (`ACL_ADMIN_TOKEN=...`, chmod 600). Генерация/смена:
  `printf 'ACL_ADMIN_TOKEN=%s\n' "$(openssl rand -hex 32)" > /etc/sdp-acl.env
  && chmod 600 /etc/sdp-acl.env && systemctl restart sdp-acl-manager`.
  Нет файла — панель открыта без токена (локальная разработка). Токен в
  access-логи не попадает: вход через POST-форму `/admin/login`, дальше
  сессионная кука; для curl — заголовок `X-Admin-Token`;
- startup-юнит `sdp-ipset-prepare` (`vps-hardening/sdp-ipset-prepare.service`,
  `Before=firewalld`): создаёт пустой сет `sdp_whitelist` ДО firewalld —
  без него direct-правило `-m set --match-set sdp_whitelist` при загрузке
  firewalld не вставится (ядро требует существования сета). Пустой сет =
  fail-closed, наполняет startup-apply сервиса из whitelist.json;
- nginx: `conf.d/acl-public.conf` (default_server :80 → proxy 8053, `/admin` —
  allow только wg-egress 203.0.113.53 + deny all) +
  `conf.d/acl-limitreq.conf` (limit_req_zone) +
  `conf.d/00-hardening.conf` (server_tokens off, зона limit_conn);
  фрагменты и обоснование — в `host-nginx/acl-allow.conf`;
- публичный URL: **http://203.0.113.10/** (голый IP — DNS клиенту не нужен);
- ACL на :53 (фаза 6 + hardening 2026-12-07): открытый сервис `dns` в
  firewalld убран; :53 пропускается только для IP из `ipset sdp_whitelist`
  (direct-правила udp/tcp в `INPUT_direct`, проверяются до правил зон);
  per-IP rich rules удалены (не масштабируются); TTL-записи имеют
  per-element timeout в ядре (страховка, если сервис мёртв);
- E2E-тест кнопки пройден (добавление IP → сет → удаление через админку →
  исчезновение из сета); split-DNS для игровых зон с роутера работает (запросы
  от домашнего эгресса проходят ACL, счётчик direct-правила растёт).

Откат / аварийные пути:
```bash
# Возврат к rich rules (legacy-бэкенд, рабочий механизм прошлых фаз):
sed -i 's/ACL_BACKEND=ipset/ACL_BACKEND=firewalld/' /etc/systemd/system/sdp-acl-manager.service
systemctl daemon-reload && systemctl restart sdp-acl-manager
# (в админке нажать «Применить» — firewalld-бэкенд пересоздаст rich rules)

# Полностью выключить сервис:
systemctl disable --now sdp-acl-manager
```

Внимание: домашний эгресс динамический. При его смене игровые DNS-запросы
перестанут проходить ACL — лечится открытием http://203.0.113.10/ с любого
устройства дома (кнопка добавит текущий эгресс), `./update-acl.sh <IP>` на
VPS или `/admin` через SSH-туннель.

## Эндпоинты

| Путь | Метод | Кто | Что делает |
|---|---|---|---|
| `/` | GET | публично | твой IP + кнопка «Добавить мой IP» |
| `/` | POST | публично | добавить свой IP (TTL) + сразу применить |
| `/admin/login` | GET/POST | admin | вход по токену (кука `sdp_admin`) |
| `/admin` | GET | admin | полный whitelist |
| `/admin/add`, `/admin/remove` | POST | admin | ручное управление записями (бессрочными) |
| `/admin/apply` | POST | admin | синхронизация firewall + чистка просрочки |
| `/admin/api/whitelist` | GET | admin* | whitelist как JSON |

\* формально открыт, но `/admin*` доступен только с wg-VPN egress (nginx
allow/deny) или через loopback/туннель — см. «Безопасность».

## Безопасность

- Порты: сервис слушает `127.0.0.1` (host-net) или публикуется только в
  loopback/VM. Наружу через nginx выставляется публичная страница (`/`) — для
  всех; `/admin` и `/admin/api/whitelist` — только с личного wg-VPN egress
  (nginx `allow 203.0.113.53` + `deny all`), остальным 403.
- X-Real-IP доверяется только от loopback/приватных source (локальный nginx).
- Whitelist принимает IPv4 и CIDR; самообслуживание `/` — только одиночные
  публичные IPv4.

## Связь с update-acl.sh

`update-acl.sh` (корень репозитория) — тонкая обёртка над самообслуживанием:
шлёт POST `/` с `X-Real-IP` на локальный acl-manager и проверяет результат в
`ipset list`. Полноценное управление — через веб-морду: whitelist + TTL +
rate limit + janitor + сверка всего списка при каждом apply (добавляет
недостающие в сет, убирает лишние).
