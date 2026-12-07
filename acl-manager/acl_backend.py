#!/usr/bin/env python3
"""Бэкенды ACL: применение whitelist клиентских IP к firewall.

Цель — открыть :53 только для IP из whitelist, всё остальное на :53 закрыть
(т.е. убрать открытый сервис `dns` в firewalld и оставить доступ только
«белым» IP).

Бэкенды:
- DryRunBackend (по умолчанию, ЛОКАЛЬНО): только печатает, что было бы
  выполнено; firewall НЕ трогает. Для локальной разработки/проверки.
- IpsetBackend (VPS, рекомендуется): ядровой set `ipset sdp_whitelist` +
  по одному firewalld direct-правилу на протокол в цепочке INPUT_direct
  (проверяется ДО зон, а ACCEPT там завершает всю traversal таблицы
  filter). Apply — атомарный restore+swap сета (миллисекунды при любом
  числе IP), поиск O(1), per-element timeout для TTL-записей живёт в
  ядре. Fail-closed: пустой/отсутствующий set = никого не пропускает.
- FirewalldBackend (VPS, legacy/аварийный откат): rich rules через
  firewall-cmd. На большом whitelist деградирует (по вызову firewall-cmd
  на IP × протокол плюс полный reload, линейный перебор цепочки).

Почему НЕ отдельная таблица nft с set (первая гипотеза, опровергнута
эмпирично): если firewalld работает на iptables-legacy-бэкенде, вердикт
accept в nft-цепочке (NF_ACCEPT) НЕ прерывает последующие iptables-цепочки
— пакет идёт дальше, в зону firewalld, где :53 закрыт, и дропается
(счётчик в nft растёт, а ответа нет). Терминален только NF_DROP, но
«перевёрнутая» схема (firewalld открывает :53 всем, nft дропает не-белым)
fail-open: потеря таблицы открывает :53 для всех. ipset+direct не имеет
этого минуса.

Запускать IpsetBackend/FirewalldBackend только на VPS и только за nginx + auth.
"""
import re
import shutil
import subprocess
import threading
from datetime import date

# Шаблон rich-rule firewalld: разрешить :53 (udp/tcp) для source address.
RICH_RULE = (
    'rule family="ipv4" source address="{ip}" '
    'port port="{port}" protocol="{proto}" accept'
)

# --- параметры ipset-бэкенда ---
IPSET_NAME = "sdp_whitelist"
IPSET_TMP = "sdp_whitelist_tmp"
IPSET_TYPE = "hash:net"      # умеет CIDR (например 192.0.2.0/24)
IPSET_FAMILY = "inet"        # IPv4
IPSET_MAXELEM = 262144       # потолок записей (~13 МБ в худшем случае)
IPSET_BACKUP_PATH = "/etc/sdp-acl.ipset"  # бэкап для ручного восстановления

# Apply может приходить из потоков gunicorn и из janitor-потока одновременно;
# lock сериализует restore+swap внутри процесса (один gunicorn-воркер).
_apply_lock = threading.Lock()


def _run(cmd):
    """Выполнить команду, вернуть (rc, stdout+stderr). Не бросать при ненулевом rc."""
    p = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    return p.returncode, (p.stdout + p.stderr).strip()


def _ipset_adds(entries, set_name):
    """Строки `add <set> <addr> [timeout N]` для ipset-restore.

    Записи без expires — бессрочные; с expires — per-element timeout
    (оставшиеся дни + сутки запаса; дата expires включительно). Per-element
    timeout — штатная возможность ipset (в отличие от nft-сетов на ядре VPS,
    где он отваливается с EINVAL).
    """
    today = date.today()
    lines = []
    for e in entries:
        addr = e["address"]
        exp = e.get("expires")
        if not exp:
            lines.append(f"add {set_name} {addr}")
            continue
        try:
            d = date.fromisoformat(exp)
        except ValueError:
            d = today
        secs = max((d - today).days + 1, 0) * 86400
        lines.append(f"add {set_name} {addr} timeout {secs}")
    return lines


class DryRunBackend:
    """Локальный бэкенд: печатает, что БЫЛО бы выполнено, ничего не меняя."""

    name = "dry-run (локально — firewall не трогается)"

    def apply(self, ips, port=53, protocols=("udp", "tcp"), entries=None, ttl_days=7):
        if entries is None:
            entries = [{"address": ip} for ip in ips]
        adds = _ipset_adds(entries, IPSET_NAME)
        lines = [
            "# ===== что было бы выполнено на VPS (ipset + firewalld direct) =====",
            "# 1) ядровой set whitelist-IP (создаётся startup-юнитом"
            " sdp-ipset-prepare и подстраховочно на каждом apply):",
            f"ipset create {IPSET_NAME} {IPSET_TYPE} family {IPSET_FAMILY}"
            f" timeout 0 maxelem {IPSET_MAXELEM}",
            "# 2) direct-правила firewalld (INPUT_direct — ДО правил зон; ACCEPT"
            " там завершает traversal filter-таблицы):",
        ]
        for proto in protocols:
            rule = (
                f"-m set --match-set {IPSET_NAME} src -p {proto} "
                f"--dport {port} -j ACCEPT"
            )
            lines.append(f"firewall-cmd --direct --add-rule ipv4 filter INPUT_direct 0 {rule}")
            lines.append(f"firewall-cmd --permanent --direct --add-rule ipv4 filter INPUT_direct 0 {rule}")
        lines += [
            "# 3) атомарное обновление сета (в restore во временный сет, потом swap;",
            "#    reload firewall НЕ нужен — изменения ipset в ядре мгновенны):",
            f"ipset destroy {IPSET_TMP}; ipset restore < script; "
            f"ipset swap {IPSET_NAME} {IPSET_TMP}; ipset destroy {IPSET_TMP}",
            "",
            "# элементы сета:",
        ]
        lines += [f"#   {a}" for a in adds]
        n_perm = sum(1 for e in entries if not e.get("expires"))
        lines.append(
            f"# whitelist: {len(entries)} записей "
            f"({n_perm} бессрочных, {len(entries) - n_perm} с TTL)"
        )
        return "\n".join(lines)

    def current(self):
        return "(dry-run: живой ipset не читается)"


class IpsetBackend:
    """Бэкенд VPS: ipset-сет + firewalld direct-правила (fail-closed).

    Механика (проверено на VPS: firewalld 2.4.3 / iptables-legacy /
    ipset 7.22 / ядро 6.12):
    - цепочка INPUT: ... -> INPUT_direct -> INPUT_POLICIES (зоны) -> REJECT;
      direct-правила в INPUT_direct проверяются ДО зон, ACCEPT завершает
      всю filter-таблицу (в отличие от nft — здесь вердикт терминален);
    - вставка `-m set`-правила при отсутствующем сете ПАДАЕТ — поэтому
      startup-юнит sdp-ipset-prepare (Before=firewalld) создаёт пустой сет,
      а startup-apply сервиса наполняет его из whitelist;
    - пока на сет ссылается правило, ядро запрещает его destroy — защита
      от случайного сноса;
    - apply — полный атомарный rebuild: restore в tmp-сет + swap на имя
      цели (проще инкрементального diff, при тысячах IP всё равно
      миллисекунды; swap атомарен — нет окна с пустым сетом);

    Откат на rich rules: ACL_BACKEND=firewalld (см. FirewalldBackend).
    """

    name = f"ipset {IPSET_NAME} + firewalld direct (VPS)"

    def _require(self):
        for binary in ("ipset", "firewall-cmd"):
            if not shutil.which(binary):
                raise RuntimeError(
                    f"{binary} не найден — бэкенд запускается только на VPS "
                    f"с ipset/firewalld"
                )

    def _ensure_set(self):
        """Создать сет, если его нет. Пустой сет = fail-closed (никого не
        пропускает), наполнение — сразу следующим шагом apply."""
        _run(
            f"ipset create {IPSET_NAME} {IPSET_TYPE} family {IPSET_FAMILY} "
            f"timeout 0 maxelem {IPSET_MAXELEM} 2>/dev/null"
        )

    def _ensure_direct_rules(self, port, protocols):
        """Гарантировать presence direct-правил (runtime + permanent).

        Идемпотентно: правило уже в INPUT_direct (iptables -C) — пропуск.
        Возвращает список добавленных протоколов (для отчёта).
        """
        added = []
        for proto in protocols:
            if proto not in ("udp", "tcp"):
                continue
            rule = (
                f"-m set --match-set {IPSET_NAME} src -p {proto} "
                f"--dport {port} -j ACCEPT"
            )
            rc, _ = _run(f"iptables -C INPUT_direct {rule}")
            if rc == 0:
                continue
            _run(f"firewall-cmd --direct --add-rule ipv4 filter INPUT_direct 0 {rule}")
            _run(
                f"firewall-cmd --permanent --direct --add-rule ipv4 filter "
                f"INPUT_direct 0 {rule}"
            )
            added.append(proto)
        return added

    def current(self):
        self._require()
        _rc, out = _run(f"ipset list {IPSET_NAME}")
        _rc2, rules = _run("iptables -S INPUT_direct")
        return f"ipset {IPSET_NAME}:\n{out or '(сета нет)'}\n\ndirect-правила:\n{rules}"

    def apply(self, ips, port=53, protocols=("udp", "tcp"), entries=None, ttl_days=7):
        self._require()
        if entries is None:
            entries = [{"address": ip} for ip in ips]
        with _apply_lock:
            self._ensure_set()
            added = self._ensure_direct_rules(port, protocols)

            script = "\n".join(
                [f"create {IPSET_TMP} {IPSET_TYPE} family {IPSET_FAMILY} "
                 f"timeout 0 maxelem {IPSET_MAXELEM}"]
                + _ipset_adds(entries, IPSET_TMP)
            ) + "\n"
            _run(f"ipset destroy {IPSET_TMP} 2>/dev/null")
            p = subprocess.run(
                ["ipset", "restore"], input=script, capture_output=True, text=True,
            )
            if p.returncode != 0:
                raise RuntimeError(
                    f"ipset restore не удался: {(p.stdout + p.stderr).strip()}\n"
                    f"Скрипт:\n{script}"
                )
            _run(f"ipset swap {IPSET_NAME} {IPSET_TMP}")
            _run(f"ipset destroy {IPSET_TMP}")

            # Бэкап только add-строк (create-линия не нужна: сет всегда
            # существует — startup-юнит + _ensure_set). Ручное восстановление:
            #   ipset restore < /etc/sdp-acl.ipset
            try:
                with open(IPSET_BACKUP_PATH, "w", encoding="utf-8") as f:
                    f.write("\n".join(_ipset_adds(entries, IPSET_NAME)) + "\n")
            except OSError:
                pass  # бэкап не критичен — startup apply наполнит сет сам

        n_perm = sum(1 for e in entries if not e.get("expires"))
        msg = (
            f"ipset: {IPSET_NAME} атомарно обновлён (restore+swap): "
            f"{n_perm} бессрочных + {len(entries) - n_perm} с TTL, порт {port}"
        )
        if added:
            msg += f"; direct-правила добавлены: {','.join(added)}"
        return msg


class FirewalldBackend:
    """LEGACY/аварийный откат: firewalld rich rules (идемпотентная сверка).

    Оставлен на случай, если ipset-бэкенд где-то не устроит:
    ACL_BACKEND=firewalld. На большом whitelist деградирует (по вызову
    firewall-cmd на IP×протокол плюс полный reload).
    """

    name = "firewalld (VPS, legacy)"

    def _require(self):
        if not shutil.which("firewall-cmd"):
            raise RuntimeError(
                "firewall-cmd не найден — бэкенд запускается только на VPS с firewalld"
            )

    def current(self):
        self._require()
        _rc, out = _run("firewall-cmd --list-rich-rules")
        return out or "(rich rules нет)"

    def apply(self, ips, port=53, protocols=("udp", "tcp"), entries=None, ttl_days=7):
        self._require()
        log = []
        want = set(ips)

        # 1) закрыть открытый :53 (иначе whitelist бессмысленен)
        rc, out = _run("firewall-cmd --permanent --remove-service=dns")
        log.append(f"[1] remove-service=dns        -> rc={rc} {out}")

        # 2) добавить rich rules для каждого IP whitelist
        for ip in ips:
            for proto in protocols:
                rule = RICH_RULE.format(ip=ip, port=port, proto=proto)
                rc, out = _run(f"firewall-cmd --permanent --add-rich-rule='{rule}'")
                log.append(f"[2] add {ip}/{proto}{' ' * max(1, 18 - len(ip) - len(proto))}-> rc={rc} {out}")

        # 3) удалить :53 rich rules для IP, которых нет в whitelist
        _rc, listing = _run("firewall-cmd --list-rich-rules")
        for line in listing.splitlines():
            if f'port port="{port}"' not in line:
                continue
            m = re.search(r'source address="([^"]+)"', line)
            if not m:
                continue
            src = m.group(1)
            if src not in want:
                rc2, out2 = _run(f"firewall-cmd --permanent --remove-rich-rule='{line}'")
                log.append(f"[3] remove stale {src} -> rc={rc2} {out2}")

        # 4) применить
        rc, out = _run("firewall-cmd --reload")
        log.append(f"[4] reload                    -> rc={rc} {out}")
        return "\n".join(log)
