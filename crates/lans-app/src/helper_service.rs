//! Windows service `LANSHelper`: accepts local requests over a named pipe and
//! launches the privileged worker inside the active user's session (with the
//! linked elevated token when available) so Steam and the TAP adapter keep the
//! user's context without a UAC prompt.

#![cfg(windows)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
use windows_sys::Win32::Security::{
    DuplicateTokenEx, GetTokenInformation, SECURITY_ATTRIBUTES, TOKEN_ELEVATION,
    TOKEN_LINKED_TOKEN, TokenElevation,
};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::Pipes::GetNamedPipeClientProcessId;
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSGetActiveConsoleSessionId, WTSQueryUserToken,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, OpenProcess,
    PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
    STARTUPINFOW,
};

pub const PIPE_NAME: &str = r"\\.\pipe\LANSHelper";
const SERVICE_NAME: &str = "LANSHelper";
const SERVICE_START_PENDING: u32 = 2;
const SERVICE_STOP_PENDING: u32 = 3;
const SERVICE_RUNNING: u32 = 4;
const SERVICE_STOPPED: u32 = 1;

static STOP: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

fn set_status(state: u32, controls: u32) {
    let raw = STATUS_HANDLE.load(Ordering::SeqCst);
    if raw == 0 {
        return;
    }
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 3000,
    };
    unsafe {
        SetServiceStatus(raw as SERVICE_STATUS_HANDLE, &status);
    }
}

unsafe extern "system" fn service_handler(
    control: u32,
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    if control == SERVICE_CONTROL_STOP || control == SERVICE_CONTROL_SHUTDOWN {
        STOP.store(true, Ordering::SeqCst);
        set_status(SERVICE_STOP_PENDING, 0);
    }
    0
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let name = wide(SERVICE_NAME);
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(service_handler), std::ptr::null())
    };
    STATUS_HANDLE.store(handle as isize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0);
    STOP.store(false, Ordering::SeqCst);
    set_status(
        SERVICE_RUNNING,
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build();
    if let Ok(rt) = runtime {
        let _ = rt.block_on(service_loop());
    }
    set_status(SERVICE_STOPPED, 0);
}

pub fn run_dispatcher() -> ! {
    let mut name = wide(SERVICE_NAME);
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: name.as_mut_ptr(),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: std::ptr::null_mut(),
            lpServiceProc: None,
        },
    ];
    unsafe {
        StartServiceCtrlDispatcherW(table.as_ptr());
    }
    std::process::exit(0);
}

fn create_pipe(first: bool) -> io::Result<NamedPipeServer> {
    let mut sddl = wide("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)");
    let mut sd: *mut c_void = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_mut_ptr(),
            1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .first_pipe_instance(first)
        .reject_remote_clients(true);
    let result = unsafe {
        options.create_with_security_attributes_raw(
            PIPE_NAME,
            &mut attrs as *mut SECURITY_ATTRIBUTES as *mut c_void,
        )
    };
    unsafe {
        LocalFree(sd);
    }
    result
}

async fn stop_requested() {
    loop {
        if STOP.load(Ordering::SeqCst) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

async fn service_loop() -> io::Result<()> {
    let mut server = create_pipe(true)?;
    loop {
        tokio::select! {
            _ = stop_requested() => break,
            connected = server.connect() => {
                if connected.is_err() {
                    if STOP.load(Ordering::SeqCst) { break; }
                    server = create_pipe(false)?;
                    continue;
                }
                let client = server;
                server = create_pipe(false)?;
                tokio::spawn(async move {
                    handle_client(client).await;
                });
            }
        }
    }
    Ok(())
}

fn same_executable_path(expected: &str, actual: &str) -> bool {
    let canonical = |path: &str| {
        std::fs::canonicalize(path)
            .map(|value| value.to_string_lossy().into_owned())
            .unwrap_or_else(|_| path.to_owned())
    };
    canonical(expected).eq_ignore_ascii_case(&canonical(actual))
}

/// Only the installed `LANS.exe` running in the active console session may ask
/// the service to launch a privileged worker.
fn authorize_client(pipe: &NamedPipeServer) -> Result<(), &'static str> {
    unsafe {
        let mut pid = 0u32;
        if GetNamedPipeClientProcessId(pipe.as_raw_handle() as HANDLE, &mut pid) == 0 || pid == 0 {
            return Err("no client pid");
        }
        let session = WTSGetActiveConsoleSessionId();
        let mut client_session = 0u32;
        if session == u32::MAX
            || ProcessIdToSessionId(pid, &mut client_session) == 0
            || client_session != session
        {
            return Err("client is not in the active session");
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err("cannot open client process");
        }
        let mut buffer = [0u16; 1024];
        let mut len = buffer.len() as u32;
        let ok = QueryFullProcessImageNameW(process, 0, buffer.as_mut_ptr(), &mut len);
        CloseHandle(process);
        if ok == 0 {
            return Err("cannot query client path");
        }
        let actual = String::from_utf16_lossy(&buffer[..len as usize]);
        let expected = std::env::current_exe()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_default();
        if !same_executable_path(&expected, &actual) {
            return Err("unauthorized client executable");
        }
    }
    Ok(())
}

async fn handle_client(pipe: NamedPipeServer) {
    if let Err(reason) = authorize_client(&pipe) {
        let (_, mut write) = tokio::io::split(pipe);
        let _ = write.write_all(format!("err {reason}\n").as_bytes()).await;
        let _ = write.flush().await;
        return;
    }
    let (read, mut write) = tokio::io::split(pipe);
    let mut reader = BufReader::new(read);
    let mut line = String::new();
    let result = tokio::time::timeout(Duration::from_secs(3), reader.read_line(&mut line)).await;
    let reply = match result {
        Ok(Ok(_)) => match parse_request(&line) {
            Some((addr, token)) => match launch_worker(&addr, &token) {
                Ok(()) => "ok\n".to_owned(),
                Err(err) => format!("err {err}\n"),
            },
            None => "err bad request\n".to_owned(),
        },
        _ => "err timeout\n".to_owned(),
    };
    let _ = write.write_all(reply.as_bytes()).await;
    let _ = write.flush().await;
}

fn parse_request(line: &str) -> Option<(String, String)> {
    let mut parts = line.split_whitespace();
    let addr = parts.next()?.to_owned();
    let token = parts.next()?.to_owned();
    if parts.next().is_some() {
        return None;
    }
    let parsed: std::net::SocketAddr = addr.parse().ok()?;
    if !parsed.ip().is_loopback() || parsed.port() == 0 {
        return None;
    }
    if !(16..=256).contains(&token.len())
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some((addr, token))
}

fn launch_worker(addr: &str, token: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|err| err.to_string())?;
    let command_line = format!("\"{}\" --worker {addr} {token}", exe.display());
    unsafe { launch_in_active_session(&exe, &command_line) }
}

unsafe fn launch_in_active_session(exe: &Path, command_line: &str) -> Result<(), String> {
    unsafe {
        let session = WTSGetActiveConsoleSessionId();
        if session == u32::MAX || session == 0 {
            return Err("no active user session".to_owned());
        }
        let mut user_token: HANDLE = std::ptr::null_mut();
        if WTSQueryUserToken(session, &mut user_token) == 0 {
            return Err(format!(
                "WTSQueryUserToken failed: {}",
                io::Error::last_os_error()
            ));
        }
        // Prefer the linked elevated token of an administrator with UAC; if UAC
        // is disabled or the user is already elevated, fall back to the user token.
        let mut linked = TOKEN_LINKED_TOKEN::default();
        let mut returned = 0u32;
        let linked_ok = GetTokenInformation(
            user_token,
            windows_sys::Win32::Security::TokenLinkedToken,
            &mut linked as *mut TOKEN_LINKED_TOKEN as *mut c_void,
            std::mem::size_of::<TOKEN_LINKED_TOKEN>() as u32,
            &mut returned,
        ) != 0;
        let source_token = if linked_ok && !linked.LinkedToken.is_null() {
            linked.LinkedToken
        } else {
            user_token
        };
        let mut elevation = TOKEN_ELEVATION::default();
        let mut elevation_returned = 0u32;
        let elevation_ok = GetTokenInformation(
            source_token,
            TokenElevation,
            &mut elevation as *mut TOKEN_ELEVATION as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut elevation_returned,
        ) != 0;
        if !elevation_ok || elevation.TokenIsElevated == 0 {
            if linked_ok && !linked.LinkedToken.is_null() {
                CloseHandle(linked.LinkedToken);
            }
            CloseHandle(user_token);
            return Err("administrator approval required".to_owned());
        }
        let mut primary: HANDLE = std::ptr::null_mut();
        let duplicated = DuplicateTokenEx(
            source_token,
            0x0200_0000, // MAXIMUM_ALLOWED
            std::ptr::null(),
            2, // SecurityImpersonation
            1, // TokenPrimary
            &mut primary,
        );
        if !linked_ok {
            CloseHandle(user_token);
        } else {
            CloseHandle(linked.LinkedToken);
            CloseHandle(user_token);
        }
        if duplicated == 0 {
            return Err(format!(
                "DuplicateTokenEx failed: {}",
                io::Error::last_os_error()
            ));
        }
        let mut env: *mut c_void = std::ptr::null_mut();
        let has_env = CreateEnvironmentBlock(&mut env, primary, 0) != 0;
        let mut desktop = wide("winsta0\\default");
        let mut startup: STARTUPINFOW = std::mem::zeroed();
        startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        startup.lpDesktop = desktop.as_mut_ptr();
        let mut process = PROCESS_INFORMATION::default();
        let mut cmd = wide(command_line);
        let mut exe_w = wide(&exe.to_string_lossy());
        let flags = CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW;
        let ok = CreateProcessAsUserW(
            primary,
            exe_w.as_mut_ptr(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            flags,
            if has_env { env } else { std::ptr::null() },
            std::ptr::null(),
            &startup,
            &mut process,
        );
        if has_env {
            DestroyEnvironmentBlock(env);
        }
        CloseHandle(primary);
        if ok == 0 {
            return Err(format!(
                "CreateProcessAsUser failed: {}",
                io::Error::last_os_error()
            ));
        }
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        Ok(())
    }
}

/// Ask the installed service to launch the worker. Returns true only when the
/// service replied `ok`.
pub fn request_worker(addr: &str, token: &str) -> bool {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(_) => return false,
    };
    runtime.block_on(async {
        use tokio::io::AsyncReadExt;
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let mut client =
                tokio::net::windows::named_pipe::ClientOptions::new().open(PIPE_NAME)?;
            client
                .write_all(format!("{addr} {token}\n").as_bytes())
                .await?;
            client.flush().await?;
            let mut buf = [0u8; 64];
            let n = client.read(&mut buf).await?;
            Ok::<_, io::Error>(buf[..n].starts_with(b"ok"))
        })
        .await;
        matches!(result, Ok(Ok(true)))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_only_loopback_requests_with_plausible_tokens() {
        let token = "a".repeat(64);
        assert!(parse_request(&format!("127.0.0.1:4567 {token}")).is_some());
        assert!(parse_request(&format!("[::1]:4567 {token}")).is_some());
        assert!(parse_request(&format!("192.168.1.10:4567 {token}")).is_none());
        assert!(parse_request(&format!("example.com:4567 {token}")).is_none());
        assert!(parse_request("127.0.0.1:4567 short").is_none());
        assert!(parse_request(&format!("127.0.0.1:4567 {token} extra")).is_none());
        assert!(parse_request(&format!("127.0.0.1:4567 {}!", "a".repeat(31))).is_none());
    }

    #[test]
    fn executable_path_check_is_case_insensitive() {
        assert!(same_executable_path(
            r"C:\Program Files\LANS\LANS.exe",
            r"c:\program files\lans\lans.exe"
        ));
        assert!(!same_executable_path(
            r"C:\Program Files\LANS\LANS.exe",
            r"C:\Temp\evil.exe"
        ));
    }
}
