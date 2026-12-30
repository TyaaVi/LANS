//! Russian/English localization. Russian is the source language; English is
//! checked in tests to cover exactly the same keys.

use crate::settings::Language;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    Ru,
    En,
}

/// Resolve the UI language. "System" is Russian for Russian system locales and
/// English for every other locale.
pub fn resolve_language(language: Language) -> Lang {
    match language {
        Language::Ru => Lang::Ru,
        Language::En => Lang::En,
        Language::System => {
            if system_locale_is_russian(system_locale().as_deref()) {
                Lang::Ru
            } else {
                Lang::En
            }
        }
    }
}

pub fn system_locale_is_russian(locale: Option<&str>) -> bool {
    locale
        .map(|locale| {
            locale
                .trim()
                .split(['-', '_'])
                .next()
                .is_some_and(|primary| primary.eq_ignore_ascii_case("ru"))
        })
        .unwrap_or(false)
}

#[cfg(windows)]
fn system_locale() -> Option<String> {
    use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
    let mut buffer = [0u16; 85];
    let len = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
    if len <= 1 {
        return None;
    }
    Some(String::from_utf16_lossy(&buffer[..(len - 1) as usize]))
}

#[cfg(not(windows))]
fn system_locale() -> Option<String> {
    for key in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(value) = std::env::var(key)
            && !value.trim().is_empty()
        {
            return Some(value);
        }
    }
    None
}

pub fn tr(lang: Lang, key: &str) -> &'static str {
    let table = match lang {
        Lang::Ru => RU,
        Lang::En => EN,
    };
    table
        .iter()
        .find(|(name, _)| *name == key)
        .map(|(_, value)| *value)
        .or_else(|| {
            RU.iter()
                .find(|(name, _)| *name == key)
                .map(|(_, value)| *value)
        })
        .unwrap_or("")
}

pub fn fmt(lang: Lang, key: &str, args: &[(&str, &str)]) -> String {
    let template = tr(lang, key);
    let mut out = String::with_capacity(template.len() + 16);
    let mut rest = template;
    while let Some(open) = rest.find('{') {
        out.push_str(&rest[..open]);
        let after = &rest[open + 1..];
        if let Some(close) = after.find('}') {
            let name = &after[..close];
            if let Some((_, value)) = args.iter().find(|(key, _)| *key == name) {
                out.push_str(value);
                rest = &after[close + 1..];
                continue;
            }
        }
        out.push('{');
        rest = after;
    }
    out.push_str(rest);
    out
}

pub const RU: &[(&str, &str)] = &[
    ("tooltip.journal", "Журнал"),
    ("tooltip.leaveNetwork", "Выйти из сети"),
    ("tooltip.settings", "Настройки"),
    ("tooltip.retry", "Переподключиться"),
    ("tooltip.closeTray", "Свернуть в трей"),
    ("tooltip.closeExit", "Выйти из LANS"),
    ("copyCode", "Скопировать код"),
    ("copied", "Скопировано"),
    ("copyJournal", "Скопировать журнал"),
    ("participants", "Участники"),
    ("you", "Вы"),
    ("guest", "гость"),
    ("host", "хост"),
    ("ping.unit", "мс"),
    ("ping.noResponse", "Нет ответа"),
    ("context.ping", "Пинг"),
    ("context.copyIp", "Скопировать IP"),
    ("context.kick", "Исключить"),
    ("context.transferHost", "Передать хост"),
    ("context.copied", "Скопировано"),
    ("session.lost", "Соединение потеряно"),
    ("status.running", "Сеть запущена"),
    ("status.connecting", "Подключение…"),
    ("status.awaitingApproval", "Ожидание подтверждения хоста"),
    ("status.reconnecting", "Переподключение…"),
    ("status.stopped", "Сессия остановлена"),
    ("popover.channel", "Канал"),
    ("popover.p2p", "P2P"),
    ("popover.adapter", "Адаптер"),
    ("popover.mtu", "MTU"),
    ("popover.ready", "готов"),
    ("popover.relay", "через релей"),
    ("popover.direct", "напрямую · {n}"),
    ("journal", "Журнал"),
    ("loading.row", "Подключение к сети…"),
    ("loading.awaitingApproval", "Ожидание подтверждения хоста…"),
    ("transport", "Транспорт"),
    ("transport.steam", "Steam"),
    ("steam.online", "Steam запущен"),
    ("steam.offline", "Steam не запущен или вход не выполнен"),
    ("transport.server", "Свой сервер"),
    ("steamFriends.tooltip", "Сети друзей"),
    ("steamFriends.emptyTitle", "Открытых сетей друзей пока нет"),
    (
        "steamFriends.emptyHint",
        "Запусти сеть в Steam — друзья увидят её здесь",
    ),
    ("steamFriends.host", "Хост: {name}"),
    ("steamFriends.password", "пароль"),
    ("steamFriends.approval", "подтверждение"),
    ("steamFriends.and", "и"),
    ("steamFriends.steamOffline", "Steam не запущен"),
    (
        "steamFriends.offlineHint",
        "Запусти Steam — или используй код приглашения",
    ),
    ("steamFriends.loading", "Загрузка…"),
    (
        "steamFriends.loadFailed",
        "Не удалось получить список сетей друзей",
    ),
    ("steamFriends.networkClosed", "Сеть уже недоступна"),
    ("network.name", "Название сети"),
    ("your.name", "Ваше имя"),
    ("password", "Пароль"),
    ("approveGuests", "Подтверждать гостей"),
    ("joinRequest.pending", "Ожидает"),
    ("server.address", "Адрес сервера"),
    ("local.server", "Локальный сервер"),
    ("localServer.thisPc", "Этот ПК"),
    ("localServer.lan", "Вся LAN"),
    ("localServer.start", "Запустить"),
    ("server.title", "Сервер"),
    ("server.localServer", "Локальный сервер"),
    ("server.access", "Доступ"),
    ("server.httpAddress", "HTTP-адрес"),
    ("server.udpRelay", "UDP relay"),
    ("server.statusRunning", "Запущен"),
    ("server.statusStopped", "Остановлен"),
    ("server.copyAddress", "Скопировать адрес"),
    ("server.copyCode", "Скопировать код"),
    ("server.code", "Код сети"),
    ("server.network", "Сеть"),
    ("server.members", "участников"),
    (
        "server.friendsHint",
        "Друзьям: Create / Connect → Custom server → вставить адрес.",
    ),
    ("start.background", "Запустить в фоне"),
    ("stop", "Остановить"),
    ("server.running", "запущен"),
    ("invite.code", "Код приглашения"),
    ("paste", "Вставить"),
    ("createNetwork", "Создать сеть"),
    ("connect", "Подключиться"),
    ("loading.creating", "Создание…"),
    ("loading.connecting", "Подключение…"),
    ("error.serverAddress", "Укажите адрес лобби-сервера."),
    ("error.networkName", "Введите название сети."),
    ("error.inviteCode", "Введите код приглашения."),
    ("error.inviteShort", "Код приглашения слишком короткий."),
    ("error.name", "Введите имя."),
    ("error.worker", "Не удалось запустить служебный процесс."),
    (
        "error.localServer",
        "Не удалось запустить локальный сервер (проверьте lans-server.exe)",
    ),
    (
        "error.localServerPort",
        "Порты 8080/40000 заняты — возможно, остался старый lans-server.exe",
    ),
    (
        "error.localServerAddress",
        "Некорректный адрес сервера (пример: http://192.168.1.10:8080)",
    ),
    ("error.wrongPassword", "Неверный пароль сети."),
    (
        "error.inviteNotFound",
        "Сеть не найдена — проверьте код приглашения.",
    ),
    ("error.joinDenied", "Хост отклонил запрос на подключение."),
    ("error.approvalTimeout", "Хост не подтвердил подключение."),
    ("error.networkFull", "Сеть заполнена."),
    (
        "error.hostUnreachable",
        "Не удалось подключиться к хосту. Проверьте код и Steam.",
    ),
    ("error.connectFailed", "Не удалось подключиться к сети."),
    (
        "placeholder.server",
        "vpn.example.com или 192.168.1.100:8080",
    ),
    ("placeholder.optional", "Необязательно"),
    (
        "form.insecureHttp",
        "HTTP без шифрования: пароль и токен может перехватить сторонний в сети. Используйте HTTPS/Caddy.",
    ),
    ("settings.title", "Настройки"),
    ("settings.language", "Язык"),
    ("settings.system", "Системный"),
    ("settings.russian", "Русский"),
    ("settings.english", "English"),
    ("settings.theme", "Тема"),
    ("settings.themeSystem", "Системная"),
    ("settings.dark", "Тёмная"),
    ("settings.light", "Светлая"),
    ("settings.autoconnect", "Автоподключение"),
    ("settings.off", "Выкл"),
    ("settings.on", "Вкл"),
    ("settings.ping", "Фоновый пинг"),
    ("ping.10s", "10с"),
    ("ping.30s", "30с"),
    ("ping.1m", "1м"),
    ("settings.notifications", "Уведомления"),
    ("settings.startTray", "Запуск в трей"),
    ("settings.minimizeToTray", "Сворачивать в трей"),
    ("settings.about", "О приложении"),
    ("done", "Готово"),
    ("about.version", "Версия {version}"),
    (
        "about.description",
        "Виртуальная локальная сеть для игры по LAN.",
    ),
    ("about.features", "Адаптер LANS · P2P и релей · Steam LAN"),
    ("about.exportDiagnostics", "Экспорт диагностики"),
    ("close", "Закрыть"),
    (
        "notify.reconnecting",
        "Соединение потеряно — переподключение…",
    ),
    ("notify.reconnected", "Соединение восстановлено"),
    ("notify.hostChanged", "{name} стал новым хостом"),
    ("notify.hostChangedGeneric", "Хост сети изменился"),
    ("notify.becameHost", "Вы стали новым хостом"),
    ("notify.connected", "Вы подключились к сети"),
    ("notify.joined", "{name} подключился к сети"),
    ("notify.left", "{name} вышел из сети"),
    ("tooltip.diagnosticsFolder", "Открыть папку диагностики"),
    ("update.dialogTitle", "Доступно обновление {version}"),
    ("update.dialogText", "Новая версия LANS готова к установке."),
    (
        "update.dialogDownloading",
        "Новая версия LANS загружается автоматически…",
    ),
    ("update.disabled", "Автообновление не настроено"),
    ("update.idle", "Проверьте наличие новой версии"),
    ("update.check", "Проверить обновления"),
    ("update.checking", "Проверка обновлений…"),
    ("update.upToDate", "Установлена последняя версия"),
    ("update.available", "Доступна версия {version}"),
    ("update.download", "Скачать обновление"),
    ("update.downloading", "Загрузка обновления…"),
    ("update.ready", "Обновление загружено и проверено"),
    ("update.install", "Установить и перезапустить"),
    ("update.error", "Ошибка обновления: {err}"),
    ("joinRequest.title", "Запрос на подключение"),
    ("joinRequest.text", "{name} просит подключиться к сети"),
    ("joinRequest.approve", "Принять"),
    ("joinRequest.deny", "Отклонить"),
    ("log.joinApproved", "Гость допущен: {name}"),
    ("log.joinDenied", "Гостю отказано: {name}"),
    ("modal.quitTitle", "Выйти из LANS?"),
    ("modal.quitText", "Активная сеть будет остановлена."),
    ("modal.stay", "Остаться"),
    ("modal.exit", "Выйти"),
    ("toast.tray", "Свёрнуто в трей"),
    ("toast.closed", "LANS закрыт"),
    ("network.defaultSteam", "Steam LAN"),
    ("tray.open", "Открыть LANS"),
    ("tray.copyCode", "Скопировать код"),
    ("tray.stopNetwork", "Остановить сеть"),
    ("tray.exit", "Выход"),
    ("log.created", "Сеть «{name}» создана/найдена: {code}"),
    (
        "log.adapter",
        "Адаптер LANS готов: MAC {mac}, IP {ip}, MTU {mtu}, релей {relay}",
    ),
    (
        "log.join",
        "+ участник: {name} ({ip}) · отпечаток {fingerprint}",
    ),
    (
        "log.newPeer",
        "Новый участник: {name} ({ip}) · отпечаток {fingerprint} — сверьте его с другом",
    ),
    ("log.left", "- участник вышел: {name}"),
    (
        "log.p2p",
        "Прямое P2P-соединение установлено (пиров: {peers})",
    ),
    ("log.p2pLost", "Прямой путь потерян, трафик через релей"),
    ("log.codeCopied", "Код скопирован"),
    ("log.copiedIp", "Скопировано: {ip}"),
    ("log.pingOk", "Пинг {name}: {ms} мс"),
    ("log.pingNoResponse", "Пинг {name}: нет ответа"),
    ("log.kicked", "Исключён: {name}"),
    ("log.kickFailed", "Не удалось исключить {name}: {error}"),
    ("log.reconnecting", "Повторное подключение к сети…"),
    ("log.cancelled", "Подключение отменено"),
    ("log.sessionStopped", "Сессия остановлена"),
    ("log.sessionLost", "Соединение потеряно"),
    (
        "log.becameHost",
        "Хост покинул сеть — вы стали новым хостом. Новый код: {code}",
    ),
    ("log.hostChanged", "Хост сети изменился, новый код: {code}"),
    ("log.transferStarted", "Передача хоста: {name}…"),
    ("log.transferFailed", "Не удалось передать хост: {message}"),
    ("log.diagnosticsSaved", "Диагностика сохранена: {path}"),
    (
        "log.diagnosticsFailed",
        "Не удалось сохранить диагностику: {err}",
    ),
    ("log.leftNetwork", "Вы вышли из сети"),
    (
        "log.localServerStarted",
        "Локальный сервер запущен в фоне: {url}",
    ),
    ("log.localServerStopped", "Локальный сервер остановлен"),
    (
        "log.localServerMissing",
        "Не удалось запустить локальный сервер: lans-server не найден.",
    ),
    (
        "log.localServerFailed",
        "Не удалось запустить локальный сервер: {err}",
    ),
    ("log.localServerExited", "Локальный сервер завершил работу"),
    ("log.creatingNetwork", "Создание сети…"),
    ("log.connectingNetwork", "Подключение к сети…"),
    ("log.exiting", "Выход из LANS"),
    ("log.tray", "Окно свёрнуто в трей"),
    ("log.empty", "Пока пусто"),
    ("log.pasted", "Код приглашения вставлен в форму."),
    ("log.pasteFailed", "В буфере нет кода приглашения LANS."),
    (
        "log.steamFriendsFailed",
        "Не удалось получить список сетей друзей: {err}",
    ),
    (
        "log.clipboardError",
        "Не удалось прочитать буфер обмена: {err}",
    ),
    (
        "log.networkChanged",
        "Сеть изменилась ({from} → {to}), переподключение…",
    ),
    ("log.warning", "Предупреждение: {message}"),
    ("log.error", "Ошибка: {message}"),
    ("log.workerStart", "Запуск служебного процесса…"),
    ("log.uac", "Подтвердите запрос прав администратора (UAC)…"),
    (
        "log.workerFailed",
        "Не удалось запустить служебный процесс с правами администратора: {err}",
    ),
    (
        "log.workerUnavailable",
        "Служебный процесс недоступен, повторите попытку",
    ),
    ("log.workerDisconnected", "Служебный процесс завершился"),
    ("log.autoconnect", "Автоподключение к последней сети…"),
    (
        "log.noLastSession",
        "Нет сохранённой сети для автоподключения",
    ),
    ("log.awaitingApproval", "Ожидание подтверждения хоста…"),
    ("log.rehosting", "Хост недоступен — запускаю ту же сеть…"),
];

pub const EN: &[(&str, &str)] = &[
    ("tooltip.journal", "Journal"),
    ("tooltip.leaveNetwork", "Leave network"),
    ("tooltip.settings", "Settings"),
    ("tooltip.retry", "Reconnect"),
    ("tooltip.closeTray", "Minimize to tray"),
    ("tooltip.closeExit", "Exit LANS"),
    ("copyCode", "Copy code"),
    ("copied", "Copied"),
    ("copyJournal", "Copy journal"),
    ("participants", "Participants"),
    ("you", "You"),
    ("guest", "guest"),
    ("host", "host"),
    ("ping.unit", "ms"),
    ("ping.noResponse", "No response"),
    ("context.ping", "Ping"),
    ("context.copyIp", "Copy IP"),
    ("context.kick", "Kick"),
    ("context.transferHost", "Transfer host"),
    ("context.copied", "Copied"),
    ("session.lost", "Connection lost"),
    ("status.running", "Network running"),
    ("status.connecting", "Connecting…"),
    ("status.awaitingApproval", "Waiting for host approval"),
    ("status.reconnecting", "Reconnecting…"),
    ("status.stopped", "Session stopped"),
    ("popover.channel", "Channel"),
    ("popover.p2p", "P2P"),
    ("popover.adapter", "Adapter"),
    ("popover.mtu", "MTU"),
    ("popover.ready", "ready"),
    ("popover.relay", "via relay"),
    ("popover.direct", "direct · {n}"),
    ("journal", "Journal"),
    ("loading.row", "Connecting to network…"),
    ("loading.awaitingApproval", "Waiting for host approval…"),
    ("transport", "Transport"),
    ("transport.steam", "Steam"),
    ("steam.online", "Steam is running"),
    ("steam.offline", "Steam is not running or not signed in"),
    ("transport.server", "Custom server"),
    ("steamFriends.tooltip", "Friend networks"),
    ("steamFriends.emptyTitle", "No open friend networks yet"),
    (
        "steamFriends.emptyHint",
        "Start a network in Steam — friends will see it here",
    ),
    ("steamFriends.host", "Host: {name}"),
    ("steamFriends.password", "password"),
    ("steamFriends.approval", "approval"),
    ("steamFriends.and", "and"),
    ("steamFriends.steamOffline", "Steam is not running"),
    (
        "steamFriends.offlineHint",
        "Start Steam or use an invite code",
    ),
    ("steamFriends.loading", "Loading…"),
    ("steamFriends.loadFailed", "Could not load friend networks"),
    (
        "steamFriends.networkClosed",
        "This network is no longer available",
    ),
    ("network.name", "Network name"),
    ("your.name", "Your name"),
    ("password", "Password"),
    ("approveGuests", "Approve guests"),
    ("joinRequest.pending", "Waiting"),
    ("server.address", "Server address"),
    ("local.server", "Local server"),
    ("localServer.thisPc", "This PC"),
    ("localServer.lan", "LAN"),
    ("localServer.start", "Start"),
    ("server.title", "Server"),
    ("server.localServer", "Local server"),
    ("server.access", "Access"),
    ("server.httpAddress", "HTTP address"),
    ("server.udpRelay", "UDP relay"),
    ("server.statusRunning", "Running"),
    ("server.statusStopped", "Stopped"),
    ("server.copyAddress", "Copy address"),
    ("server.copyCode", "Copy code"),
    ("server.code", "Network code"),
    ("server.network", "Network"),
    ("server.members", "members"),
    (
        "server.friendsHint",
        "For friends: Create / Connect → Custom server → paste the address.",
    ),
    ("start.background", "Start in background"),
    ("stop", "Stop"),
    ("server.running", "running"),
    ("invite.code", "Invite code"),
    ("paste", "Paste"),
    ("createNetwork", "Create network"),
    ("connect", "Connect"),
    ("loading.creating", "Creating…"),
    ("loading.connecting", "Connecting…"),
    ("error.serverAddress", "Enter the lobby server address."),
    ("error.networkName", "Enter a network name."),
    ("error.inviteCode", "Enter an invite code."),
    ("error.inviteShort", "Invite code is too short."),
    ("error.name", "Enter your name."),
    (
        "error.worker",
        "Could not start the privileged helper process.",
    ),
    (
        "error.localServer",
        "Could not start the local server (check lans-server.exe)",
    ),
    (
        "error.localServerPort",
        "Ports 8080/40000 are in use — a stale lans-server.exe may be running",
    ),
    (
        "error.localServerAddress",
        "Invalid server address (example: http://192.168.1.10:8080)",
    ),
    ("error.wrongPassword", "Wrong network password."),
    (
        "error.inviteNotFound",
        "Network not found — check the invite code.",
    ),
    ("error.joinDenied", "The host declined your join request."),
    (
        "error.approvalTimeout",
        "The host did not approve the join request.",
    ),
    ("error.networkFull", "The network is full."),
    (
        "error.hostUnreachable",
        "Could not reach the host. Check the code and Steam.",
    ),
    ("error.connectFailed", "Could not connect to the network."),
    (
        "placeholder.server",
        "vpn.example.com or 192.168.1.100:8080",
    ),
    ("placeholder.optional", "Optional"),
    (
        "form.insecureHttp",
        "Unencrypted HTTP: passwords and tokens can be intercepted on the network. Use HTTPS/Caddy.",
    ),
    ("settings.title", "Settings"),
    ("settings.language", "Language"),
    ("settings.system", "System"),
    ("settings.russian", "Russian"),
    ("settings.english", "English"),
    ("settings.theme", "Theme"),
    ("settings.themeSystem", "System"),
    ("settings.dark", "Dark"),
    ("settings.light", "Light"),
    ("settings.autoconnect", "Auto-connect"),
    ("settings.off", "Off"),
    ("settings.on", "On"),
    ("settings.ping", "Background ping"),
    ("ping.10s", "10s"),
    ("ping.30s", "30s"),
    ("ping.1m", "1m"),
    ("settings.notifications", "Notifications"),
    ("settings.startTray", "Start in tray"),
    ("settings.minimizeToTray", "Minimize to tray"),
    ("settings.about", "About"),
    ("done", "Done"),
    ("about.version", "Version {version}"),
    ("about.description", "Virtual local network for LAN gaming."),
    ("about.features", "LANS adapter · P2P and relay · Steam LAN"),
    ("about.exportDiagnostics", "Export diagnostics"),
    ("close", "Close"),
    ("notify.reconnecting", "Connection lost — reconnecting…"),
    ("notify.reconnected", "Connection restored"),
    ("notify.hostChanged", "{name} is the new host"),
    ("notify.hostChangedGeneric", "The network host changed"),
    ("notify.becameHost", "You are the new host"),
    ("notify.connected", "You joined the network"),
    ("notify.joined", "{name} joined the network"),
    ("notify.left", "{name} left the network"),
    ("tooltip.diagnosticsFolder", "Open diagnostics folder"),
    ("update.dialogTitle", "Update {version} available"),
    (
        "update.dialogText",
        "A new LANS version is ready to install.",
    ),
    (
        "update.dialogDownloading",
        "Downloading the new LANS version automatically…",
    ),
    ("update.disabled", "Auto-update is not configured"),
    ("update.idle", "Check for a new version"),
    ("update.check", "Check for updates"),
    ("update.checking", "Checking for updates…"),
    ("update.upToDate", "You have the latest version"),
    ("update.available", "Version {version} is available"),
    ("update.download", "Download update"),
    ("update.downloading", "Downloading update…"),
    ("update.ready", "Update downloaded and verified"),
    ("update.install", "Install and restart"),
    ("update.error", "Update error: {err}"),
    ("joinRequest.title", "Join request"),
    ("joinRequest.text", "{name} wants to join the network"),
    ("joinRequest.approve", "Allow"),
    ("joinRequest.deny", "Deny"),
    ("log.joinApproved", "Guest allowed: {name}"),
    ("log.joinDenied", "Guest denied: {name}"),
    ("modal.quitTitle", "Exit LANS?"),
    ("modal.quitText", "The active network will be stopped."),
    ("modal.stay", "Stay"),
    ("modal.exit", "Exit"),
    ("toast.tray", "Minimized to tray"),
    ("toast.closed", "LANS closed"),
    ("network.defaultSteam", "Steam LAN"),
    ("tray.open", "Open LANS"),
    ("tray.copyCode", "Copy code"),
    ("tray.stopNetwork", "Stop network"),
    ("tray.exit", "Exit"),
    ("log.created", "Network \"{name}\" created/found: {code}"),
    (
        "log.adapter",
        "LANS adapter ready: MAC {mac}, IP {ip}, MTU {mtu}, relay {relay}",
    ),
    (
        "log.join",
        "+ participant: {name} ({ip}) · fingerprint {fingerprint}",
    ),
    (
        "log.newPeer",
        "New participant: {name} ({ip}) · fingerprint {fingerprint} — verify it with your friend",
    ),
    ("log.left", "- participant left: {name}"),
    (
        "log.p2p",
        "Direct P2P connection established (peers: {peers})",
    ),
    (
        "log.p2pLost",
        "Direct path lost, traffic goes through the relay",
    ),
    ("log.codeCopied", "Code copied"),
    ("log.copiedIp", "Copied: {ip}"),
    ("log.pingOk", "Ping {name}: {ms} ms"),
    ("log.pingNoResponse", "Ping {name}: no response"),
    ("log.kicked", "Kicked: {name}"),
    ("log.kickFailed", "Could not kick {name}: {error}"),
    ("log.reconnecting", "Reconnecting to the network…"),
    ("log.cancelled", "Connection cancelled"),
    ("log.sessionStopped", "Session stopped"),
    ("log.sessionLost", "Connection lost"),
    (
        "log.becameHost",
        "The host left the network — you are the new host. New code: {code}",
    ),
    (
        "log.hostChanged",
        "The network host changed, new code: {code}",
    ),
    ("log.transferStarted", "Transferring host role: {name}…"),
    (
        "log.transferFailed",
        "Could not transfer host role: {message}",
    ),
    ("log.diagnosticsSaved", "Diagnostics saved: {path}"),
    ("log.diagnosticsFailed", "Could not save diagnostics: {err}"),
    ("log.leftNetwork", "Left the network"),
    (
        "log.localServerStarted",
        "Local server started in background: {url}",
    ),
    ("log.localServerStopped", "Local server stopped"),
    (
        "log.localServerMissing",
        "Could not start the local server: lans-server was not found.",
    ),
    (
        "log.localServerFailed",
        "Could not start the local server: {err}",
    ),
    ("log.localServerExited", "Local server exited unexpectedly"),
    ("log.creatingNetwork", "Creating network…"),
    ("log.connectingNetwork", "Connecting to network…"),
    ("log.exiting", "Exiting LANS"),
    ("log.tray", "Window minimized to tray"),
    ("log.empty", "No entries yet"),
    ("log.pasted", "Invite code pasted into the form."),
    ("log.pasteFailed", "No LANS invite code in the clipboard."),
    (
        "log.steamFriendsFailed",
        "Could not load friend networks: {err}",
    ),
    ("log.clipboardError", "Could not read the clipboard: {err}"),
    (
        "log.networkChanged",
        "Network changed ({from} → {to}), reconnecting…",
    ),
    ("log.warning", "Warning: {message}"),
    ("log.error", "Error: {message}"),
    ("log.workerStart", "Starting the privileged helper…"),
    ("log.uac", "Confirm the administrator request (UAC)…"),
    (
        "log.workerFailed",
        "Could not start the privileged helper: {err}",
    ),
    (
        "log.workerUnavailable",
        "The privileged helper is unavailable, please try again",
    ),
    (
        "log.workerDisconnected",
        "The privileged helper process exited",
    ),
    ("log.autoconnect", "Auto-connecting to the last network…"),
    ("log.noLastSession", "No saved network to auto-connect to"),
    ("log.awaitingApproval", "Waiting for host approval…"),
    (
        "log.rehosting",
        "Host is unreachable — starting the same network…",
    ),
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn english_covers_every_russian_key() {
        let ru: BTreeSet<&str> = RU.iter().map(|(key, _)| *key).collect();
        let en: BTreeSet<&str> = EN.iter().map(|(key, _)| *key).collect();
        assert_eq!(ru.len(), RU.len(), "duplicate Russian keys");
        assert_eq!(en.len(), EN.len(), "duplicate English keys");
        let missing: Vec<_> = ru.difference(&en).collect();
        let extra: Vec<_> = en.difference(&ru).collect();
        assert!(missing.is_empty(), "missing English keys: {missing:?}");
        assert!(extra.is_empty(), "extra English keys: {extra:?}");
    }

    #[test]
    fn placeholders_match_between_languages() {
        fn placeholders(text: &str) -> BTreeSet<String> {
            let mut out = BTreeSet::new();
            let mut rest = text;
            while let Some(open) = rest.find('{') {
                let after = &rest[open + 1..];
                let Some(close) = after.find('}') else {
                    break;
                };
                out.insert(after[..close].to_owned());
                rest = &after[close + 1..];
            }
            out
        }
        for (key, ru) in RU {
            let en = tr(Lang::En, key);
            assert_eq!(
                placeholders(ru),
                placeholders(en),
                "placeholder mismatch for {key}"
            );
        }
    }

    #[test]
    fn no_empty_translations_and_formatting_works() {
        for (key, _) in RU {
            assert!(!tr(Lang::Ru, key).is_empty(), "empty ru {key}");
            assert!(!tr(Lang::En, key).is_empty(), "empty en {key}");
        }
        assert_eq!(
            fmt(Lang::Ru, "log.pingOk", &[("name", "Black"), ("ms", "18")]),
            "Пинг Black: 18 мс"
        );
        assert_eq!(
            fmt(Lang::En, "log.pingOk", &[("name", "Black"), ("ms", "18")]),
            "Ping Black: 18 ms"
        );
        assert_eq!(fmt(Lang::Ru, "log.unknownKey", &[]), "");
    }

    #[test]
    fn system_locale_russian_detection() {
        assert!(system_locale_is_russian(Some("ru-RU")));
        assert!(system_locale_is_russian(Some("ru")));
        assert!(system_locale_is_russian(Some("ru_UA")));
        assert!(!system_locale_is_russian(Some("en-US")));
        assert!(!system_locale_is_russian(Some("de-DE")));
        assert!(!system_locale_is_russian(None));
        assert_eq!(resolve_language(Language::Ru), Lang::Ru);
        assert_eq!(resolve_language(Language::En), Lang::En);
    }
}
