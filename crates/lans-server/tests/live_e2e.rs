//! End-to-end live session test using a fake virtual adapter and the real
//! HTTP lobby + UDP relay. Verifies the whole frame path:
//! fake TAP -> LanNode -> relay -> LanNode -> fake TAP.

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use lans_client::{
    CreateNetworkRequest, Identity, JoinNetworkRequest, LobbyClient, SessionConfig, SessionEvent,
    run_with_adapter, run_with_adapter_events,
};
use lans_core::frame::ETHERTYPE_ARP;
use lans_core::{EthernetFrame, MacAddr};
use lans_platform::{AdapterError, VirtualAdapter};
use lans_server::{AppState, ServerConfig, build_router, run_relay};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc;

struct FakeAdapter {
    name: String,
    mac: MacAddr,
    mtu: u16,
    from_os: Mutex<mpsc::Receiver<Vec<u8>>>,
    to_os: mpsc::UnboundedSender<Vec<u8>>,
}

impl fmt::Debug for FakeAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FakeAdapter")
            .field("name", &self.name)
            .finish()
    }
}

impl VirtualAdapter for FakeAdapter {
    fn name(&self) -> &str {
        &self.name
    }

    fn mac(&self) -> MacAddr {
        self.mac
    }

    fn mtu(&self) -> u16 {
        self.mtu
    }

    fn read_frame(&self, buf: &mut [u8]) -> Result<usize, AdapterError> {
        let mut rx = self.from_os.lock().unwrap_or_else(|e| e.into_inner());
        match rx.blocking_recv() {
            Some(frame) if frame.len() <= buf.len() => {
                buf[..frame.len()].copy_from_slice(&frame);
                Ok(frame.len())
            }
            Some(_) => Err(AdapterError::InvalidFrame("test frame exceeds buffer")),
            None => Err(AdapterError::Io(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "test adapter closed",
            ))),
        }
    }

    fn write_frame(&self, frame: &[u8]) -> Result<(), AdapterError> {
        self.to_os
            .send(frame.to_vec())
            .map_err(|_| AdapterError::Io(io::Error::new(io::ErrorKind::BrokenPipe, "sink closed")))
    }

    fn shutdown(&self) -> Result<(), AdapterError> {
        Ok(())
    }
}

async fn start_server() -> (String, SocketAddr, AppState) {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let http_addr = tcp.local_addr().unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let state = AppState::new(ServerConfig {
        public_relay: udp_addr.to_string(),
        ..ServerConfig::default()
    });
    let relay_state = state.clone();
    tokio::spawn(async move {
        let _ = run_relay(relay_state, udp).await;
    });
    let app = build_router(state.clone());
    tokio::spawn(async move {
        let _ = axum::serve(tcp, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (format!("http://{http_addr}"), udp_addr, state)
}

fn arp_frame(dst: MacAddr, src: MacAddr) -> EthernetFrame {
    let mut raw = vec![0u8; 60];
    raw[..6].copy_from_slice(&dst.octets());
    raw[6..12].copy_from_slice(&src.octets());
    raw[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    EthernetFrame::parse(raw).unwrap()
}

#[tokio::test]
async fn live_sessions_exchange_ethernet_frames() {
    let (base_url, _relay_addr, _state) = start_server().await;
    let lobby = LobbyClient::new(&base_url);

    let host_identity = Identity::generate();
    let host_session = lobby
        .create_network(&CreateNetworkRequest {
            network_name: "Enshrouded".to_owned(),
            node_name: "Host".to_owned(),
            node_id: host_identity.node_id().to_string(),
            password: None,
            max_members: Some(8),
        })
        .await
        .unwrap();

    let guest_identity = Identity::generate();
    let guest_session = lobby
        .join_network(
            &host_session.share_code,
            &JoinNetworkRequest {
                node_name: "Guest".to_owned(),
                node_id: guest_identity.node_id().to_string(),
                password: None,
            },
        )
        .await
        .unwrap();

    let host_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 1]);
    let guest_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 2]);

    let (host_os_tx, host_os_rx) = mpsc::channel(64);
    let (host_net_tx, mut host_net_rx) = mpsc::unbounded_channel();
    let host_adapter: Arc<dyn VirtualAdapter> = Arc::new(FakeAdapter {
        name: "HostTAP".to_owned(),
        mac: host_mac,
        mtu: 1200,
        from_os: Mutex::new(host_os_rx),
        to_os: host_net_tx,
    });

    let (guest_os_tx, guest_os_rx) = mpsc::channel(64);
    let (guest_net_tx, mut guest_net_rx) = mpsc::unbounded_channel();
    let guest_adapter: Arc<dyn VirtualAdapter> = Arc::new(FakeAdapter {
        name: "GuestTAP".to_owned(),
        mac: guest_mac,
        mtu: 1200,
        from_os: Mutex::new(guest_os_rx),
        to_os: guest_net_tx,
    });

    let config = SessionConfig {
        poll_interval: Duration::from_millis(100),
        keepalive_interval: Duration::from_secs(5),
        direct_probe_interval: None,
        // Keep rotating ephemeral keys during the test so traffic has to
        // survive at least one rekey handshake.
        rekey_interval: Some(Duration::from_millis(250)),
        ..SessionConfig::default()
    };
    let host_task = tokio::spawn(run_with_adapter(
        lobby.clone(),
        host_session,
        config.clone(),
        host_adapter,
        host_identity,
    ));
    let guest_task = tokio::spawn(run_with_adapter(
        lobby.clone(),
        guest_session,
        config.clone(),
        guest_adapter,
        guest_identity,
    ));

    // The host learns about the guest through lobby polling; retry an ARP
    // broadcast until it arrives (normally the first attempt after <=100 ms).
    let arp_request = arp_frame(MacAddr::BROADCAST, host_mac);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        host_os_tx
            .send(arp_request.as_bytes().to_vec())
            .await
            .unwrap();
        match tokio::time::timeout(Duration::from_millis(150), guest_net_rx.recv()).await {
            Ok(Some(frame)) => {
                assert_eq!(frame, arp_request.as_bytes());
                break;
            }
            Ok(None) => panic!("guest adapter channel closed"),
            Err(_) if tokio::time::Instant::now() < deadline => continue,
            Err(_) => panic!("guest did not receive ARP broadcast through the relay"),
        }
    }

    // The guest now knows the host MAC and sends a unicast ARP reply.
    let arp_reply = arp_frame(host_mac, guest_mac);
    guest_os_tx
        .send(arp_reply.as_bytes().to_vec())
        .await
        .unwrap();
    let delivered = tokio::time::timeout(Duration::from_secs(2), host_net_rx.recv())
        .await
        .expect("host receives reply within timeout")
        .expect("host channel is open");
    assert_eq!(delivered, arp_reply.as_bytes());

    // A frame addressed to an unknown peer MAC is not delivered to us because
    // neither side owns it (guest's switch only floods outbound; host drops
    // frames not addressed to its MAC or multicast).
    let stray = arp_frame(MacAddr::from_octets([0x02, 9, 9, 9, 9, 9]), guest_mac);
    guest_os_tx.send(stray.as_bytes().to_vec()).await.unwrap();
    let stray_delivery = tokio::time::timeout(Duration::from_millis(400), host_net_rx.recv()).await;
    assert!(
        stray_delivery.is_err(),
        "stray unicast must not reach host TAP"
    );

    host_task.abort();
    guest_task.abort();
}

#[tokio::test]
async fn eight_client_mesh_delivers_host_broadcast() {
    let (base_url, _relay_addr, _state) = start_server().await;
    let lobby = LobbyClient::new(&base_url);

    let host_identity = Identity::generate();
    let host_session = lobby
        .create_network(&CreateNetworkRequest {
            network_name: "Mesh 8".to_owned(),
            node_name: "Host".to_owned(),
            node_id: host_identity.node_id().to_string(),
            password: None,
            max_members: Some(8),
        })
        .await
        .unwrap();

    let mut sessions = vec![host_session.clone()];
    let mut identities = vec![host_identity];
    for index in 2..=8 {
        let identity = Identity::generate();
        let session = lobby
            .join_network(
                &host_session.share_code,
                &JoinNetworkRequest {
                    node_name: format!("Guest {index}"),
                    node_id: identity.node_id().to_string(),
                    password: None,
                },
            )
            .await
            .unwrap();
        sessions.push(session);
        identities.push(identity);
    }

    let mut os_txs = Vec::new();
    let mut net_rxs = Vec::new();
    let mut tasks = Vec::new();
    let config = SessionConfig {
        poll_interval: Duration::from_millis(50),
        keepalive_interval: Duration::from_secs(5),
        direct_probe_interval: None,
        ..SessionConfig::default()
    };
    for (index, (session, identity)) in sessions.into_iter().zip(identities).enumerate() {
        let mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, (index + 1) as u8]);
        let (os_tx, os_rx) = mpsc::channel(64);
        let (net_tx, net_rx) = mpsc::unbounded_channel();
        let adapter: Arc<dyn VirtualAdapter> = Arc::new(FakeAdapter {
            name: format!("TAP{index}"),
            mac,
            mtu: 1200,
            from_os: Mutex::new(os_rx),
            to_os: net_tx,
        });
        os_txs.push(os_tx);
        net_rxs.push(net_rx);
        tasks.push(tokio::spawn(run_with_adapter(
            lobby.clone(),
            session,
            config.clone(),
            adapter,
            identity,
        )));
    }

    let broadcast = arp_frame(
        MacAddr::BROADCAST,
        MacAddr::from_octets([0x02, 0, 0, 0, 0, 1]),
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut delivered = [false; 8];
    let mut delivered_count = 0usize;
    loop {
        os_txs[0].send(broadcast.as_bytes().to_vec()).await.unwrap();
        for index in 1..8 {
            while let Ok(frame) = net_rxs[index].try_recv() {
                if frame == broadcast.as_bytes() && !delivered[index] {
                    delivered[index] = true;
                    delivered_count += 1;
                }
            }
        }
        if delivered_count == 7 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "only {delivered_count}/7 guests received the broadcast"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    for task in tasks {
        task.abort();
    }
}

#[tokio::test]
async fn direct_p2p_bypasses_relay_when_available() {
    let (base_url, _relay_addr, state) = start_server().await;
    let lobby = LobbyClient::new(&base_url);

    let host_identity = Identity::generate();
    let host_session = lobby
        .create_network(&CreateNetworkRequest {
            network_name: "Direct LAN".to_owned(),
            node_name: "Host".to_owned(),
            node_id: host_identity.node_id().to_string(),
            password: None,
            max_members: Some(8),
        })
        .await
        .unwrap();

    let guest_identity = Identity::generate();
    let guest_session = lobby
        .join_network(
            &host_session.share_code,
            &JoinNetworkRequest {
                node_name: "Guest".to_owned(),
                node_id: guest_identity.node_id().to_string(),
                password: None,
            },
        )
        .await
        .unwrap();

    let host_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 1]);
    let guest_mac = MacAddr::from_octets([0x02, 0, 0, 0, 0, 2]);
    let (host_os_tx, host_os_rx) = mpsc::channel(64);
    let (host_net_tx, mut host_net_rx) = mpsc::unbounded_channel();
    let host_adapter: Arc<dyn VirtualAdapter> = Arc::new(FakeAdapter {
        name: "HostTAP".to_owned(),
        mac: host_mac,
        mtu: 1200,
        from_os: Mutex::new(host_os_rx),
        to_os: host_net_tx,
    });
    let (guest_os_tx, guest_os_rx) = mpsc::channel(64);
    let (guest_net_tx, mut guest_net_rx) = mpsc::unbounded_channel();
    let guest_adapter: Arc<dyn VirtualAdapter> = Arc::new(FakeAdapter {
        name: "GuestTAP".to_owned(),
        mac: guest_mac,
        mtu: 1200,
        from_os: Mutex::new(guest_os_rx),
        to_os: guest_net_tx,
    });

    let config = SessionConfig {
        poll_interval: Duration::from_millis(50),
        keepalive_interval: Duration::from_secs(5),
        direct_probe_interval: Some(Duration::from_millis(50)),
        ..SessionConfig::default()
    };
    let (host_ev_tx, mut host_ev_rx) = mpsc::unbounded_channel();
    let (guest_ev_tx, mut guest_ev_rx) = mpsc::unbounded_channel();
    let host_task = tokio::spawn(run_with_adapter_events(
        lobby.clone(),
        host_session,
        config.clone(),
        host_adapter,
        host_identity,
        Some(host_ev_tx),
        None,
    ));
    let guest_task = tokio::spawn(run_with_adapter_events(
        lobby.clone(),
        guest_session,
        config,
        guest_adapter,
        guest_identity,
        Some(guest_ev_tx),
        None,
    ));

    // Both sides must report the confirmed direct path through SessionEvent.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut host_direct = false;
    let mut guest_direct = false;
    while tokio::time::Instant::now() < deadline && (!host_direct || !guest_direct) {
        if !host_direct
            && let Ok(Some(SessionEvent::DirectPath { peers })) =
                tokio::time::timeout(Duration::from_millis(50), host_ev_rx.recv()).await
            && peers > 0
        {
            host_direct = true;
        }
        if !guest_direct
            && let Ok(Some(SessionEvent::DirectPath { peers })) =
                tokio::time::timeout(Duration::from_millis(50), guest_ev_rx.recv()).await
            && peers > 0
        {
            guest_direct = true;
        }
    }
    assert!(
        host_direct && guest_direct,
        "both peers should emit DirectPath after direct probes (host={host_direct}, guest={guest_direct})"
    );
    while host_net_rx.try_recv().is_ok() {}
    while guest_net_rx.try_recv().is_ok() {}

    // Now that the direct path is confirmed, relay forwarding must stay idle.
    let forwarded_before = state.relay_forwarded();
    let broadcast = arp_frame(MacAddr::BROADCAST, host_mac);
    host_os_tx
        .send(broadcast.as_bytes().to_vec())
        .await
        .unwrap();
    let received = tokio::time::timeout(Duration::from_secs(2), guest_net_rx.recv())
        .await
        .expect("frame arrives")
        .expect("guest channel open");
    assert_eq!(received, broadcast.as_bytes());
    let forwarded_after = state.relay_forwarded();
    assert_eq!(
        forwarded_before, forwarded_after,
        "confirmed direct path must not forward frames through the relay"
    );

    // A unicast answer also goes directly.
    let reply = arp_frame(host_mac, guest_mac);
    guest_os_tx.send(reply.as_bytes().to_vec()).await.unwrap();
    let delivered = tokio::time::timeout(Duration::from_secs(2), host_net_rx.recv())
        .await
        .expect("reply arrives")
        .expect("host channel open");
    assert_eq!(delivered, reply.as_bytes());
    assert_eq!(state.relay_forwarded(), forwarded_after);

    host_task.abort();
    guest_task.abort();
}
