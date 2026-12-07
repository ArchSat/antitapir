# Troubleshooting

Диагностика обхода региональной блокировки Bungie (Destiny 2): коды ошибок, грабли,
команды для проверки и методика локализации проблем.

## Коды ошибок Bungie

### TAPIR — региональная блокировка

**Симптом:** игра не пускает, «Bungie.net service unavailable» / гео-блок.

**Причина:** игра резолвит зоны авторизации (`*.signon2.deadorbit.net` и т.п.) в настоящие
IP и коннектится напрямую. Эгресс — российский, Bungie режет по гео.

**Решение:** DNS-подмена зон на VPS + SNI-ретрансляция :443. Игра резолвит зоны в VPS,
а VPS (нитерландский эгресс) ретранслирует на настоящие серверы Bungie.

**Проверка, что путь до Bungie живой:**
```bash
# В дампе на VPS должно быть: inbound SYN от клиента -> VPS:443 (SNI=*.signon2.*),
# затем outbound VPS -> реальный IP signon2 (напр. 172.97.59.4 / 205.209.23.x),
# полный TLS 1.3, чистый FIN (без RST/ретрансляций к настоящему IP).
```

### TOAD — не удалось загрузить файлы конфигурации

**Симптом:** ошибка «Не удалось загрузить файлы конфигурации с серверов Bungie» (TOAD).
При этом логин (signon2) может проходить — игра доходит до стадии загрузки configs.

**Причина (найденная и исправленная):** Destiny 2 качает манифесты контента/конфигов по
**чистому HTTP** (порт 80, не TLS) с `cdn.deadorbit.net`. Сплит-DNS отправляет эту зону на
VPS, но на VPS :80 занимал дефолтный сайт, у которого пути `/D2_ProdRetail/...` нет →
**404 Not Found** на каждый манифест → игра не получает конфиг → TOAD.

Реальный запрос из лога хостового nginx (до фикса):
```
203.0.113.53 - - "GET /D2_ProdRetail/content_manifest/Steam/Russian/Digital/245298-0-11505334/<build>.pb?d=<...> HTTP/1.1" 404 154
```

**Решение:** HTTP reverse-proxy на :80 для трёх игровых зон (`host-nginx/game-cdn-proxy.conf`).
Теперь запрос с `Host: cdn.deadorbit.net` проксируется на настоящий Akamai origin и получает
реальный манифест (`200/206` вместо `404`).

**Проверка:**
```bash
# Манифест через VPS :80 (Host: cdn.deadorbit.net) — ожидается не 404:
curl -s -o /dev/null -w '%{http_code}\n' \
  -H 'Host: cdn.deadorbit.net' \
  'http://127.0.0.1/D2_ProdRetail/content_manifest/Steam/Russian/Digital/245298-0-11505334/<build>.pb'
# -> 200 или 206 (раньше было 404)

# Эталон — сравнение с настоящим origin (в обход VPS):
# 1) резолв cdn.deadorbit.net через DoH -> реальный Akamai IP
# 2) curl по :80 напрямую на этот IP с Host: cdn.deadorbit.net
```

**Почему это не было видно сразу:** все ранние дампы на VPS снимались с фильтром `port 443`
(и `udp/icmp`). Манифест игра качает по :80/tcp — в этих дампах его просто не было.
Увиделось только в `access.log` хостового nginx. Урок: при диагностике игрового трафика
не фильтровать только по 443.

## Грабли (проверено на себе)

### signon2 — приватный CA (Tiger Root Authority)

Зоны `*.signon2.deadorbit.net` закрыты **приватным CA Bungie**:
`Tiger Root Authority` → `Destiny Secure Server Authority 1` → leaf `*.signon2.*`.

Этот корень **не в публичном trust store**, поэтому:
```bash
curl -v https://www1.signon2.deadorbit.net/   # -> "unknown CA" / ssl-ошибка
```
**Это НОРМАЛЬНО** и НЕ ошибка passthrough. Игра не использует системный trust store —
корень Tiger Root Authority вшит в сам клиент/платформу. Passthrough прозрачен: сертификат
доезжает до клиента end-to-end без расшифровки, и игра его принимает.

Проверка именно passthrough (а не валидности CA):
```bash
echo | openssl s_client -connect 127.0.0.1:443 -servername www1.signon2.deadorbit.net 2>/dev/null \
  | openssl x509 -noout -subject -issuer
# -> subject=CN=*.signon2.deadorbit.net, issuer=...Destiny Secure Server Authority 1...
```

### play.gravityshavings.net — NXDOMAIN

`play.gravityshavings.net` в публичном DNS — **NXDOMAIN** (публично не резолвится). Но:

- wildcard dnsmasq `address=/gravityshavings.net/203.0.113.10` отвечает на **любой**
  поддомен этой зоны, включая `play.gravityshavings.net` → отдаёт IP VPS.
- Если игра подключится с SNI=`play.gravityshavings.net`, demux попробует его зарезолвить
  через `resolver 1.1.1.1` → получит NXDOMAIN → ошибка `could not be resolved` → коннект умрёт.

Сейчас это не manifests (игра его не использует — в дампах ошибок по нему не было, кроме
ручных curl-тестов). Но если игра начнёт его дёргать и появится ошибка — нужно либо исключить
этот хост из подмены, либо добавить особую обработку в demux.

Латентно-слабое место wildcard-подмены: она отвечает на ВСЕ поддомены зоны, включая те, что
публично NXDOMAIN. Держать в уме.

### :53 — под ACL (risk амплификации закрыт 2026-12-07)

dnsmasq на VPS слушает :53 и форвардит неигровые зоны на 1.1.1.1/8.8.8.8. Если :53 открыт
всем — VPS становится **open DNS resolver**, пригодным для DNS-амплификационных DDoS.

Защита (с 2026-12-07 — активна):
- `domain-needed` / `bogus-priv` в dnsmasq.conf (не рекурсивно для приватных/странных зон).
- **:53 закрыт для всех, кроме whitelist**: ядровой сет `ipset sdp_whitelist` +
  direct-правила firewalld в `INPUT_direct` (проверяются до правил зон). Пустой сет =
  fail-closed. Управление — `acl-manager` (кнопка самообслуживания, TTL, rate-limit;
  см. `update-acl.sh` и README «Безопасность»).

### Резолв-петля (почему явный resolver 1.1.1.1)

И demux, и хостовый nginx резолвят игровые зоны. Если резолвить их через **локальный**
sdp-dns (он вернёт IP VPS для игровых зон), получится петля:
`cdn.deadorbit.net -> 203.0.113.10 -> снова cdn.deadorbit.net -> ...`.

Поэтому в `demux/nginx.conf` и `host-nginx/game-cdn-proxy.conf` явно указан
`resolver 1.1.1.1 8.8.8.8` — публичный резольв в обход локального split-DNS.

### wg NAT — источник игрового TCP на VPS

В этой конкретной топологии игровая машина гонит трафик к VPS через WireGuard-туннель на
внешний wg-сервер (`203.0.113.53`). Поэтому на VPS игровой TCP приходит с источником
`203.0.113.53` (NAT wg-сервера), а не с домашнего эгресса. DNS при этом идёт напрямую
через роутер (источник — домашний эгресс, напр. `203.0.113.99`).

Это не баг и не помеха: путь `игрок -> wg (транзит) -> VPS (NL) -> Bungie` рабочий,
эгресс в Bungie — нидерландский (VPS). wg-сервер — только реле. Но учитывать при чтении дампов:
игровой TCP и DNS могут приходить с РАЗНЫХ source IP.

### log-queries — временная отладка

В `sdp-dns` можно временно добавить `log-queries` в `/etc/dnsmasq.conf` (внутри контейнера),
чтобы видеть все DNS-запросы игры. **Важно:** правки внутри контейнера переживают
`docker restart`, но **теряются при `docker compose build`** (образ пересобирается из
`dnsmasq/dnsmasq.conf` репозитория, где `log-queries` НЕТ — он там намеренно отсутствует).

Для постоянного логирования — добавить `log-queries` в `dnsmasq/dnsmasq.conf` репозитория
и пересобрать. Для разовой отладки — читать `docker logs sdp-dns` (dnsmasq пишет в stdout).

## Команды диагностики

### DNS-цепочка (от клиента до VPS)
```bash
# На VPS — что отвечает sdp-dns:
docker exec sdp-dns nslookup www1.signon2.deadorbit.net 127.0.0.1   # -> 203.0.113.10
docker exec sdp-dns nslookup cdn.deadorbit.net 127.0.0.1             # -> 203.0.113.10
docker exec sdp-dns nslookup bungie.net 127.0.0.1                    # -> настоящий IP (не подмена)

# Настоящий IP игровых зон (в обход split-DNS), через DoH:
curl -s 'https://1.1.1.1/dns-query?name=cdn.deadorbit.net&type=A' -H 'accept: application/dns-json'

# На роутере — что отвечает dnsmasq для игровой зоны vs неигровой:
nslookup www1.signon2.deadorbit.net 127.0.0.1    # -> 203.0.113.10 (подмена)
nslookup bungie.net 127.0.0.1                    # -> настоящий IP (через stubby)
```

### Перехват трафика на VPS
```bash
# ВАЖНО: не фильтровать только по 443 — манифест идёт по :80!
# Полный захват от игровых source IP (все порты):
tcpdump -ni any 'host <игровой_source_IP>' -w /tmp/game.pcap
# или шире:
tcpdump -ni any 'tcp port 80 or tcp port 443 or udp' -w /tmp/game.pcap

# Логи demux (ошибки резолва, коннекты):
docker logs sdp-demux 2>&1 | tail -50
```

### Проверка :80-прокси (манифест)
```bash
# Через VPS (как игра):
curl -s -o /dev/null -w '%{http_code} %{size_download}\n' \
  -H 'Host: cdn.deadorbit.net' \
  'http://127.0.0.1/D2_ProdRetail/content_manifest/Steam/Russian/Digital/<...>/<...>.pb'
# -> 200/206 = прокси работает; 404 = прокси не применился

# Прямиком к origin (эталон):
# 1) резолв cdn.deadorbit.net через DoH -> Akamai IP
# 2) curl -H 'Host: cdn.deadorbit.net' http://<akamai_ip>/D2_ProdRetail/...
```

### Проверка :443 passthrough
```bash
echo | openssl s_client -connect 127.0.0.1:443 -servername www7.signon2.deadorbit.net 2>/dev/null \
  | openssl x509 -noout -subject -issuer
# -> CN=*.signon2.deadorbit.net, issuer Destiny CA (passthrough)

# Сайт через demux->8443:
curl -sk -o /dev/null -w '%{http_code}\n' https://site.example.com/   # -> 200
```

### Логи
```bash
docker compose logs -f dns          # dnsmasq (если log-queries — все запросы)
docker compose --profile cutover logs -f demux   # demux (ошибки резолва, коннекты)
tail -f /var/log/nginx/access.log   # хостовый сайт + :80-прокси (игровые манифесты видны здесь)
tail -f /var/log/nginx/error.log
```

## Методика локализации (когда снова что-то не работает)

1. **DNS резолвится в VPS?** `docker exec sdp-dns nslookup <зона> 127.0.0.1` → должен быть IP VPS.
   Если нет — проблема в dnsmasq / сплит-DNS роутера.
2. **Трафик доходит до VPS?** Дамп на VPS **без фильтра по порту** (:80 и :443 и udp).
   Если SYN есть, а ответа нет — смотреть firewalld / demux / nginx.
3. **Какой port/protocol?** Игровой трафик может быть не только :443: манифесты — :80/tcp,
   возможен QUIC — :443/udp. Фильтровать по одному порту = пропустить часть трафика.
4. **Куда demux/nginx роутит?** Логи demux + `access.log` хостового nginx. Игровые запросы
   к :80 видны в access.log с `Host: cdn.deadorbit.net` и кодом (404 = не проксируется,
   200/206 = проксируется).
5. **Сравнить с настоящим origin.** Зарезолвить зону через DoH (в обход split-DNS), сходить
   напрямую к настоящему IP — убедиться, что origin вообще отдаёт нужный ресурс и на каком порту.
