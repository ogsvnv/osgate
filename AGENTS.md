# AGENTS.md

Инструкция для AI-агентов при работе с репозиторием. Подробности — в `README.md` (33 КБ, читать разделы по задаче) и `CHANGELOG.md`. Память проекта — в `MEMORY.md` (читать при начале работы).

## Проект

**OSGate 1.0.0** — SOCKS5-шлюз, открывающий целевые TCP-соединения **исключительно через SSH `direct-tcpip`** (AsyncSSH). Локальный интернет вместо SSH не используется; при отсутствии исправного SSH возвращается ошибка SOCKS5, никакого прямого подключения.

## Структура

- `osgate/` — `app.py` (FastAPI `Runtime`/`create_app`), `socks5.py`, `ssh.py`, `routing.py`, `database.py` (SQLite), `settings_store.py`, `web.py`/`web_v1.py`, `telegram_ui.py`, `ssh_banner_proxy.py`, `hostkey_trust.py`, `healthcheck.py`, `cli.py`.
- `deploy/` — установщик (`wizard.py`), `bootstrap.sh`, `install.sh`.
- `tests/` — pytest, включая `tests/integration/` (реальный OpenSSH-сервер `park`).

## Команды

```bash
python3 -m venv .venv && .venv/bin/pip install -e '.[dev]'
.venv/bin/python -m pytest -q
# установка на новую машину:
curl -fsSL https://raw.githubusercontent.com/ogsvnv/osgate/main/bootstrap.sh | bash
# или: git clone ... && sudo ./install.sh
```

## Архитектура: ключевые факты

- Цепочка: `Приложение → SOCKS5:1080 (авторизация RFC1929) → OSGate → AsyncSSH → SSH direct-tcpip → хост:порт`. Требуется Python 3.12+ и OpenSSH Server на удалённом узле (`AllowTcpForwarding yes`); `ssh -D` не нужен.
- При потере соединения действующие TCP-сеансы завершаются; новые используют резервный маршрут. Переключение — только для **новых** TCP-соединений. Маршрут выбирается отдельно для каждого нового подключения: `pinned_server_id` имеет преимущество, `allow_fallback` работает только для новых соединений.
- Поддерживается только SOCKS5 CONNECT/TCP. BIND и UDP ASSOCIATE не поддерживаются (возвращается `0x07`). `socks5h://` передаёт домен на прокси, тогда как `socks5://` в curl может разрешить домен локально.
- Админ-порт 5812 — только на loopback. Публикация SOCKS5 на всех интерфейсах требует отдельного подтверждения и обязательной авторизации клиентов. Установщик не меняет firewall; мастер установки читает ввод из `/dev/tty`.

## Правила

- Python 3.12+, PEP 8, существующий стиль проекта.
- Секреты (SSH-ключи, пароли, токены Telegram) — только в `/etc/osgate/` и окружении systemd, не в shell history и не в Git.
- Не выполнять деплой/установку на production без явного указания пользователя.
- Работать в отдельной ветке от `main`, оформлять PR. Активная feature-ветка: `feat/ssh-banner-proxy-fallback` — перед работой сверяться с `git status`.
