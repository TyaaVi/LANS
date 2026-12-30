//! Hidden child-process bridge for Steam friends-lobby discovery.
//!
//! The GUI must not call `SteamAPI_Init` itself: Steam attaches its overlay to
//! the calling process, which would show the Spacewar overlay inside LANS.
//! The child runs the Steam Matchmaking watcher in a hidden process and
//! exchanges JSON lines over stdin/stdout.

use std::io::{self, BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use lans_client::{SteamLobbyUpdate, SteamLobbyWatcher};

const CHILD_ARG: &str = "--steam-lobby-watch";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Child-process entry point. Runs the watcher and speaks JSON lines.
pub fn run_child_process() {
    let (update_tx, update_rx) = mpsc::channel::<SteamLobbyUpdate>();
    let Ok(watcher) = SteamLobbyWatcher::start(update_tx) else {
        return;
    };
    let (command_tx, command_rx) = mpsc::channel::<String>();
    thread::spawn(move || {
        let stdin = io::stdin();
        for line in stdin.lock().lines() {
            let Ok(line) = line else {
                break;
            };
            if command_tx.send(line).is_err() {
                break;
            }
        }
    });

    let mut stdout = io::stdout().lock();
    loop {
        let mut closed = false;
        loop {
            match command_rx.try_recv() {
                Ok(command) => match command.trim() {
                    "fast" => watcher.set_fast(true),
                    "slow" => watcher.set_fast(false),
                    "refresh" => watcher.refresh(),
                    "quit" => return,
                    _ => {}
                },
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    closed = true;
                    break;
                }
            }
        }
        if closed {
            break;
        }
        while let Ok(update) = update_rx.try_recv() {
            let Ok(line) = serde_json::to_string(&update) else {
                continue;
            };
            if writeln!(stdout, "{line}").is_err() || stdout.flush().is_err() {
                return;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// GUI-side handle for the hidden Steam lobby watcher child process.
pub struct SteamLobbyProcess {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    updates: mpsc::Receiver<SteamLobbyUpdate>,
}

impl SteamLobbyProcess {
    pub fn start() -> Result<Self, String> {
        let exe = std::env::current_exe().map_err(|err| err.to_string())?;
        let mut command = Command::new(exe);
        command
            .arg(CHILD_ARG)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut child = command
            .spawn()
            .map_err(|err| format!("spawn Steam lobby watcher: {err}"))?;
        let stdin = child
            .stdin
            .take()
            .ok_or_else(|| "Steam lobby watcher stdin unavailable".to_owned())?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| "Steam lobby watcher stdout unavailable".to_owned())?;
        let (tx, updates) = mpsc::channel::<SteamLobbyUpdate>();
        thread::Builder::new()
            .name("lans-lobby-ipc".to_owned())
            .spawn(move || {
                let reader = BufReader::new(stdout);
                for line in reader.lines() {
                    let Ok(line) = line else {
                        break;
                    };
                    if line.trim().is_empty() {
                        continue;
                    }
                    let Ok(update) = serde_json::from_str::<SteamLobbyUpdate>(&line) else {
                        continue;
                    };
                    if tx.send(update).is_err() {
                        break;
                    }
                }
            })
            .map_err(|err| format!("spawn Steam lobby IPC reader: {err}"))?;
        Ok(Self {
            child: Some(child),
            stdin: Some(stdin),
            updates,
        })
    }

    pub fn set_fast(&mut self, fast: bool) {
        self.send(if fast { "fast" } else { "slow" });
    }

    pub fn refresh(&mut self) {
        self.send("refresh");
    }

    pub fn try_recv(&self) -> Result<SteamLobbyUpdate, mpsc::TryRecvError> {
        self.updates.try_recv()
    }

    fn send(&mut self, command: &str) {
        if let Some(stdin) = self.stdin.as_mut() {
            let _ = writeln!(stdin, "{command}");
            let _ = stdin.flush();
        }
    }
}

impl Drop for SteamLobbyProcess {
    fn drop(&mut self) {
        let _ = self.stdin.take();
        let Some(mut child) = self.child.take() else {
            return;
        };
        let deadline = Instant::now() + Duration::from_millis(300);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(10));
                }
                _ => break,
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
}
