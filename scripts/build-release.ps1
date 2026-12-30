param(
    [string]$Version = "1.0.0",
    [string]$OutputDir = "dist",
    [switch]$Portable
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

# Local release builds must also auto-update; the public key is not a secret.
if (-not $env:LANS_UPDATE_REPO) { $env:LANS_UPDATE_REPO = "TyaaVi/LANS" }
if (-not $env:LANS_UPDATE_PUBLIC_KEY) {
    $env:LANS_UPDATE_PUBLIC_KEY = "074e86459b49e01b80666d4b5ed414a22a0687f5c949b2e4c0b56d2d07c15326"
}

$targetRoot = if ($env:CARGO_TARGET_DIR) {
    [IO.Path]::GetFullPath((Join-Path $root $env:CARGO_TARGET_DIR))
} else {
    Join-Path $root "target"
}
$releaseDir = Join-Path $targetRoot "release"
Write-Host "Building LANS $Version (release)..."
cargo build --release -p lans-cli -p lans-app -p lans-server
if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }

$stage = Join-Path $root "$OutputDir\LANS-$Version-win64"
if (Test-Path $stage) { Remove-Item -Recurse -Force $stage }
New-Item -ItemType Directory -Path $stage | Out-Null

Copy-Item (Join-Path $releaseDir "lans-cli.exe") $stage
Copy-Item (Join-Path $releaseDir "LANS.exe") $stage
Copy-Item (Join-Path $releaseDir "lans-server.exe") $stage
# Steamworks runtime DLL for the experimental Steam transport.
$steamDll = Join-Path $releaseDir "steam_api64.dll"
if (-not (Test-Path $steamDll)) {
    $built = Get-ChildItem (Join-Path $releaseDir "build") -Recurse -Filter "steam_api64.dll" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($built) { $steamDll = $built.FullName }
}
if (Test-Path $steamDll) {
    Copy-Item $steamDll (Join-Path $stage "steam_api64.dll")
} else {
    Write-Warning "steam_api64.dll not found; Steam transport will be unavailable"
}
Copy-Item "README.md" (Join-Path $stage "README.md")
Copy-Item -Recurse "docs" (Join-Path $stage "docs")
# Local-only planning notes are excluded from release installers.
Remove-Item (Join-Path $stage "docs\DEFERRED.md") -ErrorAction SilentlyContinue
Copy-Item -Recurse "deploy" (Join-Path $stage "deploy")
Copy-Item -Recurse "third_party" (Join-Path $stage "third_party")

@"
LANS $Version (Windows x64)
================================================

1. Драйвер TAP-Windows6 (tap0901) устанавливается установщиком автоматически
   (из папки third_party\tap-windows6). Если установщик не запускался,
   установите драйвер вручную из third_party\tap-windows6\amd64.
2. Запустите LANS.exe обычным способом (без прав администратора): при первом
   создании/входе в сеть Windows запросит UAC для служебного процесса сессии
   (TAP-адаптер, правила фаервола и сама сессия).
3. На обоих ПК выберите транспорт:
   - «Свой сервер» — укажите адрес лобби-сервера (например,
     http://127.0.0.1:8080 или https://vpn.example.com);
   - «Steam» (экспериментально) — отдельный сервер не нужен, но на обоих ПК
     должен быть запущен и авторизован Steam (AppID 480).
4. Хост создаёт сеть, копирует код кнопкой «Скопировать код» и передаёт его
   друзьям. Гости вставляют код в поле «Код приглашения» (кнопка «Вставить из
   буфера») и подключаются. Для своего сервера в форме также задаются
   название сети, имя, пароль (необязательно) и лимит участников.

Локальный сервер: если держать сервер отдельно не хочется, нажмите в форме
«Локальный сервер» — LANS.exe запустит lans-server.exe из той же папки на
127.0.0.1:8080 / UDP 40000 в фоне. Для игры через интернет нужен доступный
всем участникам сервер (VPS или проброс портов):
  lans-server.exe --http 0.0.0.0:8080 --udp 0.0.0.0:40000 --public-relay <IP>:40000

В окне также есть журнал, настройки (язык, тема, автоподключение, фоновый
пинг, запуск в трей, действие при закрытии), попап статуса (канал, P2P,
адаптер, MTU), пинг участников и копирование IP. Хост может исключить
участника через контекстное меню. Закрытие окна по умолчанию сворачивает
LANS в трей; полный выход — «Выход» в меню трея.

CLI (из окна администратора):
  lans-cli.exe host --server http://127.0.0.1:8080 --name "My LAN" --node-name Host
  lans-cli.exe connect --server http://127.0.0.1:8080 <SHARE_CODE> --node-name Player
  lans-cli.exe autostart enable|status|disable

Если подключение не поднимается:

- подтвердите запрос UAC для служебного процесса сессии;
- проверьте драйвер TAP-Windows6 (tap0901) в Диспетчере устройств;
- посмотрите журнал в окне приложения и окно сервера.

Подробности: docs\ARCHITECTURE.md, docs\DEPLOY.md.

ВАЖНО: сборка не подписана; Windows SmartScreen может предупредить.
"@ | Set-Content -Encoding UTF8 (Join-Path $stage "RUNNING.txt")

if ($Portable) {
    # Internal-only portable archive for developers/testers. Public releases
    # ship only the NSIS installer.
    $zip = Join-Path $root "$OutputDir\LANS-$Version-win64.zip"
    if (Test-Path $zip) { Remove-Item -Force $zip }
    Compress-Archive -Path (Join-Path $stage "*") -DestinationPath $zip
    Write-Host "Internal portable archive: $zip"
} else {
    Write-Host "Staging directory ready for installer: $stage"
}
