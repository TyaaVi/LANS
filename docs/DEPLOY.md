# Развёртывание LANS-сервера на VPS

Сервер `lans-server` совмещает две вещи в одном процессе:
- **HTTP API лобби** на `--http` (по умолчанию `127.0.0.1:8080`);
- **UDP-релей** на `--udp` (по умолчанию `0.0.0.0:40000`).

Наружу должны быть открыты:
- `443/tcp` (и `80/tcp` для ACME) — HTTPS-доступ к лобби через Caddy;
- `40000/udp` — релей.

## 0. Быстрый вариант: Docker Compose на VPS (Linux)

Нужен VPS с публичным IPv4 и установленными Docker + Compose; домен (A-запись) направлен на IP VPS; открыты `80/tcp`, `443/tcp`, `40000/udp`.

```bash
git clone <repo> LANS && cd LANS/deploy
cat > .env <<'EOF'
DOMAIN=vpn.example.com
PUBLIC_RELAY=vpn.example.com:40000
EOF
docker compose up -d --build
```

Получится: Caddy автоматически берёт HTTPS-сертификат для `vpn.example.com` и проксирует лобби на `lans:8080`; UDP-релей опубликован на `40000/udp`; состояние лобби хранится в volume `lans-data` (`/data/state.json`). Клиенты указывают сервер `https://vpn.example.com` (или просто `vpn.example.com` — GUI сам подставит `https://`).

Для обновления: `git pull && docker compose up -d --build`.

## 1. Сборка бинарника

На Linux-машине (или в WSL/контейнере с Rust):

```bash
cargo build --release -p lans-server
```

Готовый файл: `target/release/lans-server`. Скопируйте его на VPS в `/usr/local/bin/lans-server`.

## 2. Systemd-юнит

Скопируйте `deploy/lans-server.service` в `/etc/systemd/system/` и замените `YOUR_PUBLIC_IP` на публичный IPv4 VPS:

```bash
sudo cp deploy/lans-server.service /etc/systemd/system/
sudo nano /etc/systemd/system/lans-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now lans-server
sudo systemctl status lans-server
```

## 3. HTTPS для лобби через Caddy

Caddy сам получит сертификат Let's Encrypt. Установите Caddy и используйте `deploy/Caddyfile`:

```bash
sudo cp deploy/Caddyfile /etc/caddy/Caddyfile
sudo nano /etc/caddy/Caddyfile   # укажите домен, направленный A-записью на VPS
sudo systemctl reload caddy
```

Проверка:

```bash
curl https://game.example.com/health
# {"ok":true}
curl https://game.example.com/stats
# {"ok":true,"uptime_secs":...,"networks":...,"members":...,"banned":...,"relay_forwarded":...,"relay_dropped":...,"max_networks":1000,"max_members":8}
```

`/stats` и `/health` не ограничиваются rate-limit'ом; `/stats` отдаёт только агрегированные счётчики без имён/токенов/кодов.

Клиенты указывают `--server https://game.example.com`.


## 4. Фаервол

```bash
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 40000/udp
sudo ufw enable
```

`--public-relay` в юните должен указывать на адрес, доступный клиентам: `PUBLIC_IP:40000` (или `game.example.com:40000`). Именно этот адрес сервер сообщает клиентам в ответе лобби.

## 4b. Windows-служба (если сервер на Windows)

Вместо консольного запуска сервер можно поставить как автоматическую службу `LANSServer` (PowerShell/CMD от администратора):

```powershell
lans-server.exe --install-service --http 0.0.0.0:8080 --udp 0.0.0.0:40000 --public-relay 192.168.1.100:40000 --state-file C:\ProgramData\LANS\state.json
lans-server.exe --service-status
net stop LANSServer
net start LANSServer
lans-server.exe --uninstall-service
```

Все флаги конфигурации сохраняются как аргументы службы; относительный `--state-file` преобразуется в абсолютный. Служба работает от LocalSystem и стартует при загрузке; не забудь правила Windows Firewall для TCP 8080 и UDP 40000. При установке/обновлении через `LANS-Setup` установщик останавливает установленную службу перед заменой exe и снова запускает её после установки; при деинсталляции — останавливает и удаляет.

## 5. Использование с клиента

```powershell
lans-cli host --server https://game.example.com --name "Terraria" --node-name Host --password secret
# на другом ПК:
lans-cli connect --server https://game.example.com <SHARE_CODE> --node-name Friend --password secret
```

На клиенте нужен драйвер TAP-Windows6; CLI требует прав администратора (`host`/`connect`). GUI работает с обычными правами, а привилегированный worker запускает служба `LANSHelper` (при её недоступности — резервный UAC-запрос). На Linux нужен `CAP_NET_ADMIN`.

## Ограничения текущего MVP

- Без `--state-file` состояние лобби хранится **в памяти** — после перезапуска сервера сети и токены сбрасываются. С `--state-file` сети/участники/баны сохраняются атомарно (через временный файл и rename) и загружаются при старте.
- HTTP-лобби без встроенного TLS: обязательно ставьте Caddy (или другой TLS-прокси) перед `--http`.
- Релей пересылает только зашифрованные E2E полезные нагрузки; но регистрация на релее идёт по UDP без TLS (используется производный `relay_token`, не session token).
- На релее включены лимиты: `Data` — per-node token bucket (`--relay-rate`, по умолчанию 2000/с; `--relay-burst`, 4000), `Register` — per-IP bucket 50/с (burst 100). Число сетей ограничено `--max-networks` (1000), пароль — до 128 символов, повторный `join` с занятым `node_id` отклоняется.
- HTTP-API лобби имеет per-IP rate-limit: общий 200/с (burst 400, `--http-rate`/`--http-burst`) и строгий для создания сети/входа 10/с (burst 20, `--http-auth-rate`/`--http-auth-burst`). За Caddy запускайте сервер с `--trust-proxy`, чтобы лимит считался по `X-Forwarded-For` (при этом `--http` должен быть доступен только локально/прокси). Дополнительно можно ограничить запросы средствами Caddy.
- Кик/бан участников хостом поддерживается (`DELETE /api/v1/networks/{code}/members/{node_id}`). Административной CLI/панели для сетей и банов пока нет — только HTTP API и файл состояния.
- Сборка не подписана Authenticode, поэтому SmartScreen может предупреждать. Автообновление реализовано: тег `v*` запускает GitHub Actions, публикует установщик, `latest.json` и Ed25519-подпись; клиент проверяет подпись и SHA-256, скачивает обновление и предлагает установить его.
