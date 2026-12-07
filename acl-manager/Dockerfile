# acl-manager — веб-морда управления :53 ACL (whitelist клиентских IP).
# Образ для локального запуска (dry-run). На VPS сервис работает нативно
# (venv + gunicorn): ipset-бэкенду нужны ipset/firewall-cmd/iptables хоста —
# см. README.md и vps-hardening/.
FROM python:3.12-alpine

# Не пишем __pycache__ (tom bind-mount от другого uid не даст писать каталог)
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check -r requirements.txt

# Код и шаблоны. whitelist.json в образ НЕ кладём — это состояние, монтируется томом.
COPY app.py acl_backend.py ./
COPY templates/ templates/

EXPOSE 8053

CMD ["python", "app.py"]
