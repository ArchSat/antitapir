#!/usr/bin/env python3
"""AntiTapir — менеджер ACL на :53 (whitelist клиентских IP).

Две части:

1. Самообслуживание (`/`) — «нажал кнопку и твой IP добавлен».
   Любой, кто знает URL, добавляет СВОЙ IP с ограниченным сроком (TTL).
   Наружу выставляется через nginx (см. host-nginx/acl-allow.conf),
   реальный IP берётся из X-Real-IP (доверяется только при запросе
   с loopback — то есть от локального nginx).

2. Админ-морда (`/admin`) — полный whitelist, ручное добавление/удаление,
   «Применить к firewall». Только loopback / SSH-туннель; через nginx
   префикс /admin БЕЗ авторизации не проксировать.

Бэкенды:
- dryrun    (по умолчанию, локально) — firewall НЕ трогает, только показывает команды;
- ipset     (VPS, рекомендуется) — ядровой set `ipset sdp_whitelist` +
            firewalld direct-правила в INPUT_direct (проверяются ДО зон):
            атомарный restore+swap (O(1) при любом числе IP), per-element
            timeout для TTL-записей живёт в ядре, fail-closed;
- firewalld (VPS, legacy/аварийный откат) — rich rules через firewall-cmd.

Единый источник истины — data/whitelist.json (путь настраивается
переменной ACL_WHITELIST_PATH; в Docker каталог data/ монтируется в /data).
"""
import hmac
import ipaddress
import json
import os
import re
import threading
import time
from datetime import date, datetime, timedelta, timezone

from flask import (
    Flask, make_response, render_template, request, redirect, url_for, jsonify,
)

from acl_backend import DryRunBackend, FirewalldBackend, IpsetBackend

HERE = os.path.dirname(os.path.abspath(__file__))
# Путь настраивается (в Docker монтируется каталог data/ -> /data, чтобы
# атомарная запись .tmp+rename работала: каталог должен быть записываемым).
WHITELIST_PATH = os.environ.get(
    "ACL_WHITELIST_PATH", os.path.join(HERE, "data", "whitelist.json")
)
# Рантайм-состояние: результат ПОСЛЕДНЕГО применения к firewall (когда,
# успех/ошибка, инициатор, сообщение бэкенда, число записей). Показывается
# строкой «последний apply» в админке. Лежит рядом с whitelist.json.
LAST_APPLY_PATH = os.environ.get(
    "ACL_LAST_APPLY_PATH",
    os.path.join(os.path.dirname(WHITELIST_PATH) or ".", "last_apply.json"),
)

app = Flask(__name__)

CIDR_RE = re.compile(r"^(\d{1,3}\.){3}\d{1,3}(/\d{1,2})?$")

# Простейший rate-limit самообслуживания: не более RATE_LIMIT добавлений
# в сутки с одного IP. In-memory (после рестарта счётчики обнуляются).
RATE_LIMIT = int(os.environ.get("ACL_RATE_LIMIT", "5"))
_rate = {}  # ip -> [count, "YYYY-MM-DD"]

# Глобальная блокировка whitelist-транзакций. Gunicorn — один воркер, но
# 8 потоков: одновременные нажатия кнопки (ссылку кинули в чат — все жмут)
# могут переплести цикл «прочитать → изменить → записать»: кто записал
# позже, затрёт изменения другого, и один IP молча пропадёт из файла.
# Лок сериализует ВСЮ транзакцию вместе с применением к firewall (порядок
# всегда этот лок -> _apply_lock внутри бэкенда, обратного порядка нет —
# дедлока нет). Janitor-поток и startup-apply идут через тот же лок.
_wl_lock = threading.Lock()


# ---------- whitelist: чтение/запись ----------

def load_whitelist():
    with open(WHITELIST_PATH, encoding="utf-8") as f:
        return json.load(f)


def save_whitelist(data):
    tmp = WHITELIST_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(tmp, WHITELIST_PATH)


def load_last_apply():
    """Запись о последнем применении к firewall (None — ещё не было)."""
    try:
        with open(LAST_APPLY_PATH, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def record_apply(ok, trigger, message, entries=0):
    """Зафиксировать результат применения в data/last_apply.json.

    Вызывается из apply_backend ПОД _wl_lock. Сбой записи не должен ронять
    запрос (это справочная информация, а не данные whitelist) — OSError
    проглатываем.
    """
    data = {
        "at": utc_stamp(),
        "ok": bool(ok),
        "trigger": trigger,
        "message": (message or "")[:300],
        "entries": entries,
    }
    try:
        tmp = LAST_APPLY_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
            f.write("\n")
        os.replace(tmp, LAST_APPLY_PATH)
    except OSError:
        pass


def valid_ip(s):
    """Принимает одиночный IPv4 или CIDR (например 203.0.113.0/24)."""
    if not CIDR_RE.match(s):
        return False
    ip, _, mask = s.partition("/")
    try:
        if not all(0 <= int(p) <= 255 for p in ip.split(".")):
            return False
        if mask and not (0 <= int(mask) <= 32):
            return False
    except ValueError:
        return False
    return True


def utc_stamp(dt=None):
    """Метка времени в том же формате, что и audit-лог: 'YYYY-MM-DD HH:MM:SS UTC'."""
    return (dt or datetime.now(timezone.utc)).strftime("%Y-%m-%d %H:%M:%S UTC")


def entry_active(entry, today=None):
    """Запись актуальна, если нет срока или срок ещё не истёк."""
    exp = entry.get("expires")
    if not exp:
        return True
    return exp >= (today or date.today()).isoformat()


# ---------- реальный IP клиента ----------

def _is_trusted_proxy(ip_str):
    """Пришёл ли запрос от локального/внутреннего прокси (nginx, туннель).

    Доверяем X-Real-IP, если источник — loopback или приватный адрес
    (в Docker bridge это gateway контейнера). Приложение в проде слушает
    только 127.0.0.1 (host-net на VPS), так что подделка заголовка снаружи
    невозможна.
    """
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def client_ip():
    """Реальный IP клиента.

    X-Real-IP доверяется только запросам от доверенного прокси (см. выше).
    Иначе берём IP из сокета.
    """
    ip = request.remote_addr or ""
    if _is_trusted_proxy(ip):
        hdr = (request.headers.get("X-Real-IP") or "").strip()
        if hdr:
            return hdr
    return ip


def is_global_ip(ip):
    """Публичный ли IP (не loopback, не приватный, не link-local).

    Для самообслуживания: если человек за tunnels/NAT-локалкой — добавлять
    его «IP» бессмысленно (это будет 127.0.0.1 или 192.168.x.x).
    """
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ---------- бэкенд ----------

def get_backend():
    n = os.environ.get("ACL_BACKEND", "dryrun").lower()
    if n == "ipset":
        return IpsetBackend()
    if n in ("firewalld", "fw"):
        return FirewalldBackend()
    return DryRunBackend()


def apply_backend(wl, trigger="apply"):
    """Синхронизировать firewall с актуальными записями whitelist.

    Результат (успех/ошибка) фиксируется в data/last_apply.json — строку
    «последний apply» видно в админке. trigger — кто инициатор (админка /
    самообслуживание / janitor / startup).
    """
    entries = [x for x in wl["ips"] if entry_active(x)]
    ips = [x["address"] for x in entries]
    protos = tuple(wl.get("protocols", ["udp", "tcp"]))
    try:
        result = get_backend().apply(
            ips, wl.get("port", 53), protos,
            entries=entries, ttl_days=wl.get("ttl_days", 7),
        )
    except Exception as e:  # noqa: BLE001
        record_apply(False, trigger, str(e), len(entries))
        raise
    record_apply(True, trigger, result, len(entries))
    return result


# ---------- токен админки (defense in depth) ----------

# Первый уровень защиты /admin — nginx (allow только wg-egress + deny all).
# Токен — второй уровень: даже если nginx/firewall-конфиг когда-то изменится,
# без токена админка не откроется. Если ACL_ADMIN_TOKEN НЕ задан, панель
# открыта (локальная разработка, dryrun). На VPS токен лежит в
# /etc/sdp-acl.env (EnvironmentFile в юните, chmod 600; генерация:
# openssl rand -hex 32). Токен читается при старте — смена требует рестарта.
ADMIN_TOKEN = os.environ.get("ACL_ADMIN_TOKEN", "").strip()
ADMIN_COOKIE = "sdp_admin"


def admin_authorized():
    """Авторизован ли доступ к админке.

    Токен принимается:
    - заголовком X-Admin-Token (curl / API);
    - кукой sdp_admin (ставит POST /admin/login — чтобы токен НЕ светился
      в URL и в access-логах nginx).
    ACL_ADMIN_TOKEN не задан -> True (панель открыта, локальная разработка).
    """
    if not ADMIN_TOKEN:
        return True
    hdr = request.headers.get("X-Admin-Token", "").strip()
    if hdr and hmac.compare_digest(hdr, ADMIN_TOKEN):
        return True
    cookie = request.cookies.get(ADMIN_COOKIE, "")
    return bool(cookie) and hmac.compare_digest(cookie, ADMIN_TOKEN)


@app.before_request
def guard_admin():
    """Токен-проверка для всех /admin*, кроме страницы логина."""
    if not request.path.startswith("/admin"):
        return None
    if request.path == "/admin/login":
        return None
    if not admin_authorized():
        return redirect(url_for("admin_login"))
    return None


@app.route("/admin/login", methods=["GET", "POST"])
def admin_login():
    """Вход в админку по токену.

    POST с токеном -> кука sdp_admin (httponly, сессии) -> редирект на /admin.
    Токен в форме, не в URL — не попадает в логи nginx.
    """
    if admin_authorized():
        return redirect(url_for("admin_page"))
    if request.method == "POST":
        token = (request.form.get("token") or "").strip()
        if ADMIN_TOKEN and hmac.compare_digest(token, ADMIN_TOKEN):
            resp = make_response(redirect(url_for("admin_page")))
            resp.set_cookie(ADMIN_COOKIE, token, httponly=True,
                            samesite="Strict", path="/")
            return resp
        return render_template("admin_login.html", error="Неверный токен"), 403
    return render_template("admin_login.html", error=None)


# ---------- janitor: чистка просроченных записей ----------

def cleanup_expired():
    """Убрать записи с истёкшим сроком. Возвращает (было ли что-то удалено)."""
    wl = load_whitelist()
    fresh = [x for x in wl["ips"] if entry_active(x)]
    if len(fresh) == len(wl["ips"]):
        return False
    wl["ips"] = fresh
    save_whitelist(wl)
    return True


def janitor_loop():
    """Периодически чистит просрочку и синхронизирует firewall.

    Чтобы истёкшие правила убивались даже когда никто не нажимает кнопки.
    """
    interval = int(os.environ.get("ACL_JANITOR_SECS", str(6 * 3600)))
    while True:
        time.sleep(interval)
        try:
            with _wl_lock:
                if cleanup_expired():
                    apply_backend(load_whitelist(), trigger="janitor")
        except Exception:  # noqa: BLE001 — janitor не должен ронять процесс
            app.logger.exception("janitor: ошибка очистки/применения")


# Janitor стартует при ИМПОРТЕ модуля, а не в __main__: под gunicorn блок
# __main__ не выполняется. При gunicorn -w 1 janitor ровно один (in-process);
# счётчики rate-limit тоже in-process, поэтому воркер должен быть ОДИН.
if os.environ.get("ACL_JANITOR", "1") != "0":
    threading.Thread(target=janitor_loop, name="acl-janitor", daemon=True).start()


# ---------- startup: сверка firewall при старте сервиса ----------

def startup_apply():
    """Применить whitelist к firewall при старте сервиса.

    Нужно, чтобы после перезагрузки VPS «белые» IP не остались без :53:
    ipset-сет летучий (живёт в памяти ядра до перезагрузки), а до первого
    нажатия кнопки или janitor-цикла (6 часов) доступа не было бы. Apply
    идемпотентен — пересоздаёт сет текущим содержимым whitelist.
    """
    try:
        with _wl_lock:
            wl = load_whitelist()
            if cleanup_expired():
                wl = load_whitelist()
            apply_backend(wl, trigger="startup")
        app.logger.info("startup: whitelist применён к firewall")
    except Exception:  # noqa: BLE001 — старт сервиса не должен падать
        app.logger.exception("startup: применить whitelist не вышло")


if os.environ.get("ACL_STARTUP_APPLY", "1") != "0":
    startup_apply()


# ---------- rate limit (самообслуживание) ----------

def rate_ok(ip):
    today = date.today().isoformat()
    rec = _rate.get(ip)
    if not rec or rec[1] != today:
        rec = [0, today]
        _rate[ip] = rec
    if rec[0] >= RATE_LIMIT:
        return False
    rec[0] += 1
    return True


# ---------- страницы ----------

def render_admin(wl, backend, apply_result=None, error=None):
    return render_template(
        "index.html",
        ips=wl["ips"],
        port=wl.get("port", 53),
        protocols=wl.get("protocols", ["udp", "tcp"]),
        ttl_days=wl.get("ttl_days", 7),
        backend=backend.name,
        backend_dryrun=isinstance(backend, DryRunBackend),
        apply_result=apply_result,
        error=error,
        last_apply=load_last_apply(),
    )


@app.route("/admin")
def admin_page():
    return render_admin(load_whitelist(), get_backend())


@app.route("/admin/add", methods=["POST"])
def admin_add():
    ip = (request.form.get("ip") or "").strip()
    comment = (request.form.get("comment") or "").strip()
    backend = get_backend()
    with _wl_lock:
        wl = load_whitelist()
        if not valid_ip(ip):
            return render_admin(wl, backend, error=f"некорректный IP/CIDR: {ip!r}")
        if any(x["address"] == ip for x in wl["ips"]):
            return redirect(url_for("admin_page"))
        wl["ips"].append({"address": ip, "comment": comment, "added": utc_stamp()})
        wl["ips"].sort(key=lambda x: x["address"])
        save_whitelist(wl)
    return redirect(url_for("admin_page"))


@app.route("/admin/remove", methods=["POST"])
def admin_remove():
    ip = (request.form.get("ip") or "").strip()
    with _wl_lock:
        wl = load_whitelist()
        wl["ips"] = [x for x in wl["ips"] if x["address"] != ip]
        save_whitelist(wl)
    return redirect(url_for("admin_page"))


@app.route("/admin/apply", methods=["POST"])
def admin_apply():
    backend = get_backend()
    try:
        with _wl_lock:
            wl = load_whitelist()
            if cleanup_expired():
                wl = load_whitelist()
            result = apply_backend(wl, trigger="админка")
        error = None
    except Exception as e:  # noqa: BLE001 — показываем ошибку в UI
        result = None
        error = f"apply не удался: {e}"
    return render_admin(wl, backend, apply_result=result, error=error)


@app.route("/")
def allow_page():
    """Публичная страница самообслуживания: «нажал кнопку — твой IP в whitelist»."""
    ip = client_ip()
    wl = load_whitelist()
    entry = next((x for x in wl["ips"] if x["address"] == ip), None)
    if entry and not entry_active(entry):
        entry = None
    return render_template(
        "allow.html",
        ip=ip,
        entry=entry,
        ttl_days=wl.get("ttl_days", 7),
        hint_dns=wl.get("hint_dns"),
        is_global=is_global_ip(ip),
        backend=get_backend().name,
        backend_dryrun=isinstance(get_backend(), DryRunBackend),
        apply_result=None,
        error=None,
    )


@app.route("/", methods=["POST"])
def allow_add():
    """Добавить СВОЙ IP (с TTL) и сразу применить к firewall."""
    ip = client_ip()
    wl = load_whitelist()
    ttl = int(wl.get("ttl_days", 7))
    backend = get_backend()
    ctx = dict(
        ip=ip,
        entry=None,
        ttl_days=ttl,
        hint_dns=wl.get("hint_dns"),
        is_global=is_global_ip(ip),
        backend=backend.name,
        backend_dryrun=isinstance(backend, DryRunBackend),
        apply_result=None,
        error=None,
    )

    if not ctx["is_global"]:
        ctx["error"] = (
            "Это не твой публичный IP (локальный/туннельный адрес). "
            "Открой страницу по публичному адресу сайта, а не через SSH-туннель."
        )
        return render_template("allow.html", **ctx)

    with _wl_lock:
        if not rate_ok(ip):
            ctx["error"] = f"Слишком много попыток с этого IP (лимит {RATE_LIMIT}/сутки). Попробуй завтра."
            return render_template("allow.html", **ctx)

        # просроченные записи — прочь
        cleanup_expired()
        wl = load_whitelist()

        # бессрочную (ручную, админскую) запись НЕ понижаем до TTL — иначе через
        # ttl_days DNS тихо отвалится у того, кто просто нажал кнопку повторно
        existing = next((x for x in wl["ips"] if x["address"] == ip), None)
        if existing and not existing.get("expires"):
            ctx["entry"] = existing
            return render_template("allow.html", **ctx)

        wl["ips"] = [x for x in wl["ips"] if x["address"] != ip]
        now = datetime.now(timezone.utc)
        entry = {
            "address": ip,
            "comment": "самообслуживание (/)",
            "added": utc_stamp(now),
            "expires": utc_stamp(now + timedelta(days=ttl)),
        }
        wl["ips"].append(entry)
        wl["ips"].sort(key=lambda x: x["address"])
        save_whitelist(wl)

        try:
            ctx["apply_result"] = apply_backend(wl, trigger="самообслуживание")
        except Exception as e:  # noqa: BLE001
            ctx["error"] = f"IP добавлен в whitelist, но применить к firewall не вышло: {e}"

        ctx["entry"] = entry
    return render_template("allow.html", **ctx)


@app.route("/admin/api/whitelist")
def api_whitelist():
    return jsonify(load_whitelist())


if __name__ == "__main__":
    # Локальный запуск (python app.py); в проде — gunicorn (см.
    # sdp-acl-manager.service). Janitor уже запущен при импорте модуля.
    app.run(
        host=os.environ.get("ACL_HOST", "127.0.0.1"),
        port=int(os.environ.get("ACL_PORT", "8053")),
        debug=False,
    )
