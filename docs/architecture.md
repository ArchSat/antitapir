# Архитектура

## Компоненты

| Компонент | Где работает | Порт | Роль |
|---|---|---|---|
| **dnsmasq** (`sdp-dns`) | контейнер на VPS (host-net) | 53/tcp+udp | DNS-подмена: три игровые зоны → IP VPS |
| **demux** (`sdp-demux`) | контейнер на VPS (host-net) | 443 | SNI-демукс: игровые зоны → stripper → passthrough; прочее → хостовый nginx (PROXY с реальным IP) |
| **host nginx** | хост VPS | 8443 (loopback) + 80 | Исходный сайт (site/mail) + приём трафика от demux через PROXY protocol |
| **game-cdn-proxy** | хостовый nginx (`conf.d/`) | 80 | HTTP reverse-proxy игровых зон → настоящий origin (Akamai) |
| **dnsmasq роутера** | OpenWrt | 53 (LAN) | Split-DNS: игровые зоны → VPS; прочее → stubby (DoT) |

Три игровые зоны, которые подменяются везде:
- `deadorbit.net`
- `gravityshavings.net`
- `steamserver.net`

Во все них входят и apex, и любые поддомены (`www1.signon2.deadorbit.net`,
`cdn.deadorbit.net`, `p2p-sto1.discovery.steamserver.net`, `stun101.signon.deadorbit.net` и т.д.).

## Потоки трафика

### 1. DNS — резолв игровых зон

```
Клиент (DNS = роутер или VPS)
   │  query: www1.signon2.deadorbit.net A?
   ▼
Роутер (OpenWrt dnsmasq, :53)
   │  зона .deadorbit.net -> server=/deadorbit.net/203.0.113.10  (форвард на VPS)
   │  всё остальное       -> server=127.0.0.1#5453 (stubby, DoT на Yandex/Cloudflare)
   ▼
VPS dnsmasq (sdp-dns, :53)
   │  address=/deadorbit.net/203.0.113.10
   ▼
Ответ клиенту: 203.0.113.10   (для ЛЮБОЙ зоны deadorbit/gravityshavings/steamserver)
```

Двухходовка: роутер не отвечает сам, а форвардит игровые зоны на VPS, а VPS отдаёт свой IP.
Зато всё управление подменой — в одном месте (`dnsmasq.conf` на VPS), роутер трогать не надо
при смене IP VPS (только в `address=`).

Альтернатива — пусть роутер отвечает сам (см. ниже «Вариант: роутер отвечает сам»).

### 2. TLS :443 — логин (signon2), P2P, matchmaking

```
Клиент
   │  connect 203.0.113.10:443
   │  TLS ClientHello, SNI = www7.signon2.deadorbit.net
   ▼
demux (nginx-stream, :443, ssl_preread on, proxy_protocol on)
   │  map $ssl_preread_server_name $dest:
   │    ~*(^|\.)deadorbit\.net$   -> 127.0.0.1:9444   (stripper)
   │    (то же для gravityshavings/steamserver)
   │    default                   -> 127.0.0.1:8443   (хостовый nginx)
   ▼
stripper (127.0.0.1:9444): разбирает PROXY-заголовок (отбрасывает), ssl_preread on
   │  резолв www7.signon2.deadorbit.net через resolver 1.1.1.1/8.8.8.8 -> реальный IP (напр. 205.209.23.5)
   │  proxy_pass $ssl_preread_server_name:443 — чистый TCP, без PROXY
   ▼
Реальный сервер Bungie :443   (TLS НЕ расшифровывался — сертификат доехал end-to-end)
```

Ключевые детали:
- `ssl_preread on` — nginx читает только SNI из ClientHello, сам TLS не терминирует.
  Сертификат Bungie (в т.ч. приватный CA Tiger Root Authority) проходит насквозь.
- `resolver 1.1.1.1 8.8.8.8` — явный публичный резольв, чтобы demux НЕ резолвил игровые
  зоны через собственный dnsmasq (тот вернул бы IP VPS → петля).
- :443-листнер ВСЕГДА шлёт PROXY protocol (реальный IP клиента) — он нужен local-ветке
  (хостовый nginx :8443 берёт реальный IP из `$proxy_protocol_addr`). Игровой ветке
  PROXY напрямую получить нельзя: префикс перед ClientHello сломал бы TLS-passthrough.
  Поэтому игровая ветка идёт через **stripper** (127.0.0.1:9444): разбирает PROXY-заголовок
  (отбрасывает), сам читает SNI и уходит на реальный сервер чистым TCP без PROXY.

### 3. HTTP :80 — манифесты контента/конфигов (это чинит TOAD)

Destiny 2 качает манифесты контента по **чистому HTTP** (не TLS) с `cdn.deadorbit.net`.
Пример реального запроса из лога:

```
GET /D2_ProdRetail/content_manifest/Steam/Russian/Digital/245298-0-11505334/<build>.pb?d=<...> HTTP/1.1
Host: cdn.deadorbit.net
```

Без :80-прокси этот запрос попадает в дефолтный сайт VPS → `404` → игра не может скачать
манифест → **TOAD** («не удалось загрузить файлы конфигурации»).

```
Клиент
   │  connect 203.0.113.10:80
   │  GET /D2_ProdRetail/content_manifest/...  Host: cdn.deadorbit.net
   ▼
host nginx :80 (game-cdn-proxy.conf)
   │  server_name ~^(?<gamehost>.+\.(?:deadorbit|gravityshavings|steamserver)\.net)$
   │  resolver 1.1.1.1 8.8.8.8   (в обход локального sdp-dns, иначе петля)
   │  proxy_pass http://$gamehost   -> резолв cdn.deadorbit.net -> CNAME a1165.g.akamai.net -> 2.18.121.x
   ▼
Реальный Akamai origin :80   (отдаёт манифест, 200/206)
```

Проверено: настоящий origin отдаёт манифест по HTTP :80 (`206`), а по HTTPS :443 — не
отвечает (`000`). Поэтому игра и использует именно :80, и проксируется он по HTTP.

### 4. Всё прочее (сайт, самообслуживание, сканеры) — ветка default demux

```
Клиент/сканер -> VPS:443, SNI не из игровых зон (или нет SNI)
   ▼
demux: default -> 127.0.0.1:8443   (PROXY-заголовок с РЕАЛЬНЫМ IP клиента)
   ▼
host nginx :8443 (proxy_protocol ssl)   — сайты site.example.com / mail.example.com
                                           + страница самообслуживания (antitapir)
```

PROXY protocol добавляется прямо на :443-листнере, поэтому хостовый nginx видит
реальный IP клиента в `$proxy_protocol_addr` (TCP-соединение приходит от воркера
demux по loopback, поэтому `$remote_addr` там — `127.0.0.1`). Игровая ветка PROXY
не получает — она идёт через stripper (см. раздел 2).

Страница самообслуживания (acl-manager) берёт IP из заголовка `X-Real-IP` (nginx
проставляет его из `$proxy_protocol_addr` на :8443 и из `$remote_addr` на :80) —
IP реален и по HTTP, и по HTTPS.

## Почему это не VPN / не туннель

- Клиент **не** создаёт туннель, **не** меняет маршрут по умолчанию.
- Единственное изменение — DNS-сервер (клиента или роутера) на `203.0.113.10`
  (или сплит-DNS на роутере, тогда клиент вообще не меняется).
- VPS acting как прозрачный DNS + SNI/HTTP-релей, а не как шлюз. Весь остальной трафик
  клиента (неигровые домены) идёт мимо VPS обычным путём.
- Эгресс в Bungie — с VPS (Нидерланды), а не с домашнего IP (Россия). В этом и суть обхода
  гео-блока: Bungie/Akamai видят нидерландский IP вместо российского.

## Защита от петли (важно)

И VPS dnsmasq, и хостовый nginx резолвят игровые зоны. Если они будут резолвить их через
**собственный** split-DNS (dnsmasq на :53 вернёт IP VPS), получится петля:
`cdn.deadorbit.net -> 203.0.113.10 -> (снова) cdn.deadorbit.net -> ...`.

Поэтому везде, где нужен **настоящий** IP игровых зон, явно указан публичный резольв:
- `demux/nginx.conf`: `resolver 1.1.1.1 8.8.8.8 valid=300s ipv6=off;`
- `host-nginx/game-cdn-proxy.conf`: `resolver 1.1.1.1 8.8.8.8 valid=60s ipv6=off;`

Оба резолвят через 1.1.1.1/8.8.8.8 в обход локального sdp-dns.

## Вариант: роутер отвечает сам

Сейчас роутер **форвардит** игровые зоны на VPS (`server=/зона/VPS_IP`), и VPS :53 должен
быть публичным. Альтернатива — пусть роутер **сам отвечает** на игровые зоны:

```bash
# На роутере вместо list server '/зона/VPS':
uci add_list dhcp.@dnsmasq[0].address='/deadorbit.net/203.0.113.10'
uci add_list dhcp.@dnsmasq[0].address='/gravityshavings.net/203.0.113.10'
uci add_list dhcp.@dnsmasq[0].address='/steamserver.net/203.0.113.10'
uci commit dhcp && /etc/init.d/dnsmasq restart
```

Плюсы:
- VPS :53 не нужен публичным — можно полностью закрыть (остаётся только :443/:80-релей).
- Меньше задержка (роутер отвечает локально, без похода на VPS за DNS).

Минусы:
- Подмена живёт в двух местах (роутер + dnsmasq.conf VPS) — при смене IP VPS обновлять оба.
- Нет логирования DNS-запросов игры на VPS (для отладки удобнее форвард).

Текущая конфигурация использует форвард на VPS (удобнее для отладки и центральной правки).
