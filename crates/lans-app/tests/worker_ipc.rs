use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[test]
fn worker_authenticates_and_exits_when_gui_disconnects() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let token = "test-worker-token";

    let mut child = Command::new(env!("CARGO_BIN_EXE_LANS"))
        .args(["--worker", &addr.to_string(), token])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn worker helper");

    let (mut stream, _) = listener.accept().expect("worker should connect back");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .expect("set read timeout");
    let mut reader = BufReader::new(stream.try_clone().expect("clone stream"));
    let mut line = String::new();
    reader.read_line(&mut line).expect("read auth line");
    assert_eq!(line.trim(), token);

    stream
        .write_all(b"{\"cmd\":\"stop\"}\n")
        .expect("send stop");
    stream.flush().expect("flush stop");
    drop(stream);
    drop(reader);

    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = child.try_wait().expect("worker status") {
            assert!(status.success(), "worker exited with {status}");
            break;
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            panic!("worker did not exit after GUI disconnected");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}
