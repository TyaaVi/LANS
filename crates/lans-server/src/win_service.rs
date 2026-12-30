//! Windows service integration for `lans-server`.
//!
//! `lans-server --install-service ...` registers an auto-start service
//! (`LANSServer`) with the same network/rate/persistence flags, starts it,
//! and the service host runs the normal serve loop. `--uninstall-service`
//! stops and deletes it; `--service-status` prints its state.

use std::ffi::{OsStr, OsString};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use lans_server::{AppState, ServerConfig};
use windows_service::service::{
    ServiceAccess, ServiceControl, ServiceControlAccept, ServiceErrorControl, ServiceExitCode,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "LANSServer";
const SERVICE_DISPLAY_NAME: &str = "LANS Server";

#[derive(Clone)]
struct RuntimeSettings {
    http: SocketAddr,
    udp: SocketAddr,
    config: ServerConfig,
}

static RUNTIME: OnceLock<RuntimeSettings> = OnceLock::new();

define_windows_service!(ffi_service_main, service_main);

fn service_main(_arguments: Vec<OsString>) {
    if let Err(err) = run_service() {
        eprintln!("lans-server: service error: {err}");
    }
}

fn status_for(state: ServiceState, exit_code: ServiceExitCode) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code,
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    }
}

fn run_service() -> Result<(), String> {
    let settings = RUNTIME
        .get()
        .cloned()
        .ok_or_else(|| "service runtime settings are missing".to_owned())?;

    let shutdown = Arc::new(tokio::sync::Notify::new());
    let shutdown_handler = Arc::clone(&shutdown);
    let event_handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            shutdown_handler.notify_one();
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, event_handler)
        .map_err(|err| format!("register service handler: {err}"))?;
    status_handle
        .set_service_status(status_for(ServiceState::Running, ServiceExitCode::NO_ERROR))
        .map_err(|err| format!("report running state: {err}"))?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|err| format!("create Tokio runtime: {err}"))?;
    let shutdown_signal = async move {
        shutdown.notified().await;
    };
    let result = runtime.block_on(crate::serve_until(
        settings.http,
        settings.udp,
        AppState::new(settings.config),
        shutdown_signal,
    ));
    let exit_code = if result.is_ok() {
        ServiceExitCode::NO_ERROR
    } else {
        ServiceExitCode::ServiceSpecific(1)
    };
    let _ = status_handle.set_service_status(status_for(ServiceState::Stopped, exit_code));
    result.map_err(|err| err.to_string())
}

/// Run under the Service Control Manager (`--service`).
pub fn run_dispatcher(
    http: SocketAddr,
    udp: SocketAddr,
    config: ServerConfig,
) -> Result<(), String> {
    let _ = RUNTIME.set(RuntimeSettings { http, udp, config });
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
        .map_err(|err| format!("could not start service dispatcher: {err}"))
}

pub fn launch_arguments(http: SocketAddr, udp: SocketAddr, config: &ServerConfig) -> Vec<String> {
    let mut args = vec![
        "--service".to_owned(),
        "--http".to_owned(),
        http.to_string(),
        "--udp".to_owned(),
        udp.to_string(),
        "--public-relay".to_owned(),
        config.public_relay.clone(),
        "--relay-rate".to_owned(),
        config.relay_rate.to_string(),
        "--relay-burst".to_owned(),
        config.relay_burst.to_string(),
        "--max-networks".to_owned(),
        config.max_networks.to_string(),
        "--http-rate".to_owned(),
        config.http_rate.to_string(),
        "--http-burst".to_owned(),
        config.http_burst.to_string(),
        "--http-auth-rate".to_owned(),
        config.http_auth_rate.to_string(),
        "--http-auth-burst".to_owned(),
        config.http_auth_burst.to_string(),
    ];
    if config.trust_proxy {
        args.push("--trust-proxy".to_owned());
    }
    if let Some(path) = &config.state_file {
        args.push("--state-file".to_owned());
        args.push(path.to_string_lossy().into_owned());
    }
    args
}

pub fn install(http: SocketAddr, udp: SocketAddr, config: &ServerConfig) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| format!("current_exe: {err}"))?;
    let info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe,
        launch_arguments: launch_arguments(http, udp, config)
            .into_iter()
            .map(OsString::from)
            .collect(),
        dependencies: Vec::new(),
        account_name: None,
        account_password: None,
    };
    let manager = ServiceManager::local_computer(
        None::<&OsStr>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|err| format!("open service manager (run as administrator): {err}"))?;
    let service = manager
        .create_service(&info, ServiceAccess::ALL_ACCESS)
        .map_err(|err| {
            format!("create service {SERVICE_NAME} (already installed or not elevated?): {err}")
        })?;
    let no_arguments: &[&str] = &[];
    service
        .start(no_arguments)
        .map_err(|err| format!("start service {SERVICE_NAME}: {err}"))?;
    println!("Служба {SERVICE_NAME} установлена (автозапуск) и запущена (http {http}, udp {udp}).");
    Ok(())
}

pub fn uninstall() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|err| format!("open service manager (run as administrator): {err}"))?;
    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
        )
        .map_err(|err| format!("open service {SERVICE_NAME}: {err}"))?;

    if let Ok(status) = service.query_status()
        && status.current_state != ServiceState::Stopped
    {
        service
            .stop()
            .map_err(|err| format!("stop service {SERVICE_NAME}: {err}"))?;
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let status = service
                .query_status()
                .map_err(|err| format!("query service status: {err}"))?;
            if status.current_state == ServiceState::Stopped {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!("service {SERVICE_NAME} did not stop in time"));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    service
        .delete()
        .map_err(|err| format!("delete service {SERVICE_NAME}: {err}"))?;
    println!("Служба {SERVICE_NAME} остановлена и удалена.");
    Ok(())
}

pub fn status() -> Result<(), String> {
    let manager = ServiceManager::local_computer(None::<&OsStr>, ServiceManagerAccess::CONNECT)
        .map_err(|err| format!("open service manager: {err}"))?;
    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::QUERY_STATUS)
        .map_err(|err| format!("service {SERVICE_NAME} not installed: {err}"))?;
    let status = service
        .query_status()
        .map_err(|err| format!("query service {SERVICE_NAME}: {err}"))?;
    println!("Служба {SERVICE_NAME}: {:?}", status.current_state);
    if let Some(pid) = status.process_id {
        println!("PID: {pid}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_arguments_roundtrip_all_settings() {
        let config = ServerConfig {
            public_relay: "203.0.113.5:40000".to_owned(),
            relay_rate: 1500,
            relay_burst: 3000,
            max_networks: 42,
            http_rate: 100,
            http_burst: 200,
            http_auth_rate: 5,
            http_auth_burst: 10,
            trust_proxy: true,
            state_file: Some("C:\\ProgramData\\LANS\\state.json".into()),
            ..ServerConfig::default()
        };
        let http: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        let udp: SocketAddr = "0.0.0.0:40000".parse().unwrap();
        let args = launch_arguments(http, udp, &config);
        assert_eq!(args[0], "--service");
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--http", "0.0.0.0:8080"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--udp", "0.0.0.0:40000"])
        );
        assert!(
            args.windows(2)
                .any(|pair| pair == ["--public-relay", "203.0.113.5:40000"])
        );
        assert!(args.windows(2).any(|pair| pair == ["--relay-rate", "1500"]));
        assert!(args.windows(2).any(|pair| pair == ["--max-networks", "42"]));
        assert!(args.iter().any(|arg| arg == "--trust-proxy"));
        assert!(
            args.windows(2)
                .any(|pair| pair[0] == "--state-file" && pair[1].ends_with("state.json"))
        );
    }

    #[test]
    fn launch_arguments_omit_optional_flags() {
        let config = ServerConfig::default();
        let http: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let udp: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let args = launch_arguments(http, udp, &config);
        assert!(!args.iter().any(|arg| arg == "--trust-proxy"));
        assert!(!args.iter().any(|arg| arg == "--state-file"));
    }
}
