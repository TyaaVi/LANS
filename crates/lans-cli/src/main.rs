//! LANS command line entry point.

use std::process::ExitCode;

use clap::{Args, Parser, Subcommand, ValueEnum};
use lans_client::{
    CreateNetworkRequest, Identity, JoinNetworkRequest, LobbyClient, SessionConfig, SessionError,
    SessionInfo, run_live,
};
use lans_core::{
    Destination, EthernetFrame, MacAddr, Message, NetworkId, NodeId, PROTOCOL_VERSION, Switch,
    WIRE_VERSION,
};
use lans_platform::{BACKEND_NAME, DEFAULT_MTU};

const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Parser)]
#[command(
    name = "lans-cli",
    version,
    about = "LANS — виртуальный LAN для игр (рабочее название)"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Показать версию, платформу и состояние бэкенда
    Status,
    /// Прогнать встроенную проверку ядра (протокол, кадры, коммутатор)
    Selftest,
    /// Создать сеть и получить share-код (без виртуального адаптера)
    Create(CreateArgs),
    /// Подключиться к сети по share-коду (без виртуального адаптера)
    Join(JoinArgs),
    /// Создать сеть и запустить виртуальный LAN
    Host(HostArgs),
    /// Подключиться к сети и запустить виртуальный LAN
    Connect(ConnectArgs),
    /// Автозапуск GUI при входе в Windows (от имени администратора)
    Autostart(AutostartArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum AutostartAction {
    Enable,
    Disable,
    Status,
}

#[derive(Debug, Args)]
struct AutostartArgs {
    /// enable — включить, disable — выключить, status — проверить
    #[arg(value_enum)]
    action: AutostartAction,
}

#[derive(Debug, Args)]
struct CreateArgs {
    /// Адрес лобби-сервера
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    /// Название сети
    #[arg(long, default_value = "My LAN")]
    name: String,
    /// Ваше имя в сети
    #[arg(long, default_value = "Host")]
    node_name: String,
    /// Необязательный пароль сети
    #[arg(long)]
    password: Option<String>,
    /// Максимум участников (2–8 в бесплатной версии)
    #[arg(long, default_value_t = 8)]
    max_members: u8,
}

#[derive(Debug, Args)]
struct JoinArgs {
    /// Адрес лобби-сервера
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    /// Share-код сети
    code: String,
    /// Ваше имя в сети
    #[arg(long, default_value = "Player")]
    node_name: String,
    /// Пароль сети, если задан
    #[arg(long)]
    password: Option<String>,
}

#[derive(Debug, Args)]
struct HostArgs {
    /// Адрес лобби-сервера
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    /// Название сети
    #[arg(long, default_value = "My LAN")]
    name: String,
    /// Ваше имя в сети
    #[arg(long, default_value = "Host")]
    node_name: String,
    /// Необязательный пароль сети
    #[arg(long)]
    password: Option<String>,
    /// Максимум участников (2–8 в бесплатной версии)
    #[arg(long, default_value_t = 8)]
    max_members: u8,
    /// Имя виртуального адаптера в системе
    #[arg(long, default_value = "LANS")]
    adapter_name: String,
}

#[derive(Debug, Args)]
struct ConnectArgs {
    /// Адрес лобби-сервера
    #[arg(long, default_value = "http://127.0.0.1:8080")]
    server: String,
    /// Share-код сети
    code: String,
    /// Ваше имя в сети
    #[arg(long, default_value = "Player")]
    node_name: String,
    /// Пароль сети, если задан
    #[arg(long)]
    password: Option<String>,
    /// Имя виртуального адаптера в системе
    #[arg(long, default_value = "LANS")]
    adapter_name: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        None => {
            print_help();
            ExitCode::SUCCESS
        }
        Some(Command::Status) => {
            print_status();
            ExitCode::SUCCESS
        }
        Some(Command::Selftest) => cmd_selftest(),
        Some(Command::Create(args)) => run_create(args).await,
        Some(Command::Join(args)) => run_join(args).await,
        Some(Command::Host(args)) => run_host(args).await,
        Some(Command::Connect(args)) => run_connect(args).await,
        Some(Command::Autostart(args)) => run_autostart(args.action),
    }
}

fn run_autostart(action: AutostartAction) -> ExitCode {
    #[cfg(not(target_os = "windows"))]
    {
        let _ = action;
        eprintln!("lans-cli: автозапуск через планировщик Windows доступен только на Windows.");
        ExitCode::FAILURE
    }
    #[cfg(target_os = "windows")]
    {
        let exe = match autostart_target() {
            Some(path) => path,
            None => {
                eprintln!("lans-cli: не удалось определить путь к LANS.exe / lans-cli.exe");
                return ExitCode::FAILURE;
            }
        };
        let task_name = "LANS";
        let mut command = std::process::Command::new("schtasks");
        match action {
            AutostartAction::Enable => {
                command.args([
                    "/Create",
                    "/TN",
                    task_name,
                    "/TR",
                    &format!("\"{}\"", exe.display()),
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "LIMITED",
                    "/F",
                ]);
            }
            AutostartAction::Disable => {
                command.args(["/Delete", "/TN", task_name, "/F"]);
            }
            AutostartAction::Status => {
                command.args(["/Query", "/TN", task_name, "/FO", "LIST"]);
            }
        }
        match command.output() {
            Ok(output) if output.status.success() => {
                match action {
                    AutostartAction::Enable => {
                        println!(
                            "Автозапуск включён (задача планировщика «{task_name}»): {}",
                            exe.display()
                        );
                        println!(
                            "При следующем входе в Windows GUI запустится в трее с обычными правами \
                             (права администратора запросятся через UAC при первом запуске сети)."
                        );
                    }
                    AutostartAction::Disable => {
                        println!("Автозапуск выключен (задача «{task_name}» удалена).")
                    }
                    AutostartAction::Status => {
                        let text = String::from_utf8_lossy(&output.stdout);
                        println!("Задача «{task_name}» найдена:\n{text}");
                    }
                }
                ExitCode::SUCCESS
            }
            Ok(output) => {
                let stdout = String::from_utf8_lossy(&output.stdout);
                let stderr = String::from_utf8_lossy(&output.stderr);
                if matches!(action, AutostartAction::Status) {
                    println!("Задача «{task_name}» не найдена или недоступна.");
                } else {
                    eprintln!(
                        "lans-cli: schtasks завершился с ошибкой (нужны права администратора): {}\n{stdout}{stderr}",
                        output.status
                    );
                }
                ExitCode::FAILURE
            }
            Err(err) => {
                eprintln!("lans-cli: не удалось запустить schtasks: {err}");
                ExitCode::FAILURE
            }
        }
    }
}

#[cfg(target_os = "windows")]
fn autostart_target() -> Option<std::path::PathBuf> {
    let current = std::env::current_exe().ok()?;
    let gui = current.with_file_name("LANS.exe");
    if gui.exists() {
        Some(gui)
    } else {
        Some(current)
    }
}

fn print_help() {
    println!(
        "\
lans-cli {VERSION} — виртуальный LAN для игр (рабочее название)

Использование:
  lans-cli <команда>

Команды:
  status     показать версию, платформу и состояние бэкенда
  selftest   прогнать встроенную проверку ядра (протокол, кадры, коммутатор)
  create     создать сеть и получить share-код (только лобби)
  join       подключиться к сети по share-коду (только лобби)
  host       создать сеть и запустить виртуальный LAN
  connect    подключиться к сети и запустить виртуальный LAN

Запустите `lans-cli <команда> --help` для подробностей.
"
    );
}

fn print_status() {
    println!("lans-cli {VERSION}");
    println!(
        "platform: {}/{}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!("adapter backend: {BACKEND_NAME}");
    println!("default MTU: {DEFAULT_MTU}");
    println!("wire protocol: v{WIRE_VERSION}, app protocol: v{PROTOCOL_VERSION}");
    println!("stage: 3 (live TAP + encrypted relay; direct P2P is next)");
}

async fn create_session(
    client: &LobbyClient,
    identity: &Identity,
    name: String,
    node_name: String,
    password: Option<String>,
    max_members: u8,
) -> Result<SessionInfo, String> {
    let request = CreateNetworkRequest {
        network_name: name,
        node_name,
        node_id: identity.node_id().to_string(),
        password,
        max_members: Some(max_members),
    };
    client
        .create_network(&request)
        .await
        .map_err(|err| err.to_string())
}

async fn join_session(
    client: &LobbyClient,
    identity: &Identity,
    code: &str,
    node_name: String,
    password: Option<String>,
) -> Result<SessionInfo, String> {
    let request = JoinNetworkRequest {
        node_name,
        node_id: identity.node_id().to_string(),
        password,
    };
    client
        .join_network(code, &request)
        .await
        .map_err(|err| err.to_string())
}

async fn run_create(args: CreateArgs) -> ExitCode {
    let client = LobbyClient::new(&args.server);
    let identity = Identity::generate();
    match create_session(
        &client,
        &identity,
        args.name,
        args.node_name,
        args.password,
        args.max_members,
    )
    .await
    {
        Ok(session) => {
            print_session(&session);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lans-cli: не удалось создать сеть: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_join(args: JoinArgs) -> ExitCode {
    let client = LobbyClient::new(&args.server);
    let identity = Identity::generate();
    match join_session(
        &client,
        &identity,
        &args.code,
        args.node_name,
        args.password,
    )
    .await
    {
        Ok(session) => {
            print_session(&session);
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("lans-cli: не удалось подключиться: {err}");
            ExitCode::FAILURE
        }
    }
}

async fn run_host(args: HostArgs) -> ExitCode {
    let client = LobbyClient::new(&args.server);
    let identity = Identity::generate();
    let session = match create_session(
        &client,
        &identity,
        args.name,
        args.node_name,
        args.password,
        args.max_members,
    )
    .await
    {
        Ok(session) => session,
        Err(err) => {
            eprintln!("lans-cli: не удалось создать сеть: {err}");
            return ExitCode::FAILURE;
        }
    };
    print_session(&session);
    println!();
    let config = SessionConfig {
        adapter_name: args.adapter_name,
        ..SessionConfig::default()
    };
    finish_session(run_live(client, session, config, identity).await)
}

async fn run_connect(args: ConnectArgs) -> ExitCode {
    let client = LobbyClient::new(&args.server);
    let identity = Identity::generate();
    let session = match join_session(
        &client,
        &identity,
        &args.code,
        args.node_name,
        args.password,
    )
    .await
    {
        Ok(session) => session,
        Err(err) => {
            eprintln!("lans-cli: не удалось подключиться: {err}");
            return ExitCode::FAILURE;
        }
    };
    print_session(&session);
    println!();
    let config = SessionConfig {
        adapter_name: args.adapter_name,
        ..SessionConfig::default()
    };
    finish_session(run_live(client, session, config, identity).await)
}

fn finish_session(result: Result<(), SessionError>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(SessionError::Adapter(err)) => {
            eprintln!("lans-cli: не удалось открыть/использовать виртуальный адаптер: {err}");
            eprintln!(
                "Подсказка: запустите от имени администратора; на Windows нужен драйвер TAP-Windows6 (tap0901)."
            );
            ExitCode::FAILURE
        }
        Err(err) => {
            eprintln!("lans-cli: сессия завершилась с ошибкой: {err}");
            ExitCode::FAILURE
        }
    }
}

fn print_session(session: &SessionInfo) {
    println!("Сеть: {}", session.network_name);
    println!("Share-код: {}", session.share_code);
    println!("Network ID: {}", session.network_id);
    println!("Ваш node ID: {}", session.node_id);
    println!("Ваш IP: {}/24", session.virtual_ip);
    println!(
        "Роль: {}",
        if session.is_host {
            "хост"
        } else {
            "участник"
        }
    );
    println!("Релей: {}", session.relay);
    println!(
        "Участники ({} / {}):",
        session.members.len(),
        session.max_members
    );
    for member in &session.members {
        let role = if member.is_host { " [хост]" } else { "" };
        println!(
            "  {}  {}  {}{role}",
            member.virtual_ip, member.name, member.node_id
        );
    }
}

fn cmd_selftest() -> ExitCode {
    let mut ok = true;
    println!("lans selftest");

    // 1. Wire encoding round-trip.
    let network = NetworkId::from_bytes([0x42; 16]);
    let hello = Message::Hello {
        protocol_version: PROTOCOL_VERSION,
        network,
        name: "Player One".to_owned(),
    };
    let encoded = match hello.encode() {
        Ok(bytes) => bytes,
        Err(err) => {
            println!("  FAIL  hello encode: {err}");
            return ExitCode::FAILURE;
        }
    };
    let same = matches!(Message::decode(&encoded), Ok(decoded) if decoded == hello);
    ok &= check("wire: Hello round-trip", same);

    let ping = Message::Ping { nonce: 123456789 };
    let ping_ok = ping
        .encode()
        .ok()
        .and_then(|bytes| Message::decode(&bytes).ok())
        .is_some_and(|decoded| decoded == ping);
    ok &= check("wire: Ping round-trip", ping_ok);

    // 2. Three simulated participants: host, guest and a third player.
    let host = NodeId::from_bytes([0x11; 32]);
    let guest = NodeId::from_bytes([0x22; 32]);
    let third = NodeId::from_bytes([0x33; 32]);
    let host_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 1]);
    let guest_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 2]);
    let third_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 3]);

    let host_arp = make_frame(MacAddr::BROADCAST, host_mac);
    let third_arp = make_frame(MacAddr::BROADCAST, third_mac);
    let mut guest_switch = Switch::new(256);
    let flooded = guest_switch.on_frame(&host_arp, host) == Destination::Flood;
    ok &= check("switch: broadcast floods to all peers", flooded);
    let _ = guest_switch.on_frame(&third_arp, third);
    let learned_host = guest_switch.route(host_mac) == Destination::Unicast(host);
    ok &= check("switch: learned host MAC maps to host peer", learned_host);
    let learned_third = guest_switch.route(third_mac) == Destination::Unicast(third);
    ok &= check("switch: known unicast is not flooded", learned_third);

    // A guest's unicast reply reaches the host's table too.
    let arp_reply = make_frame(host_mac, guest_mac);
    let mut host_switch = Switch::new(256);
    let _ = host_switch.on_frame(&arp_reply, guest);
    let guest_known = host_switch.route(guest_mac) == Destination::Unicast(guest);
    ok &= check("switch: host learned guest MAC", guest_known);

    // 3. Frame validation.
    let short_ok = EthernetFrame::from_slice(&[0u8; 13]).is_err();
    ok &= check("frame: short frames are rejected", short_ok);

    if ok {
        println!("OK: all checks passed");
        ExitCode::SUCCESS
    } else {
        println!("FAILED");
        ExitCode::FAILURE
    }
}

fn make_frame(dst: MacAddr, src: MacAddr) -> EthernetFrame {
    let mut raw = Vec::with_capacity(14 + 28);
    raw.extend_from_slice(&dst.octets());
    raw.extend_from_slice(&src.octets());
    raw.extend_from_slice(&lans_core::frame::ETHERTYPE_ARP.to_be_bytes());
    raw.extend_from_slice(&[0u8; 28]);
    EthernetFrame::parse(raw).expect("static frame is valid")
}

fn check(name: &str, passed: bool) -> bool {
    if passed {
        println!("  ok    {name}");
    } else {
        println!("  FAIL  {name}");
    }
    passed
}
