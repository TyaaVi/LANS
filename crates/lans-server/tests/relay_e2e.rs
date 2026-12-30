//! End-to-end test: two clients use the real HTTP lobby and UDP relay.

use std::net::SocketAddr;
use std::time::Duration;

use lans_client::{
    CreateNetworkRequest, JoinNetworkRequest, LobbyClient, LobbyError, RelayError, RelayTransport,
    generate_node_id,
};
use lans_core::frame::ETHERTYPE_ARP;
use lans_core::{EthernetFrame, Message, NetworkId, NodeId};
use lans_server::{AppState, ServerConfig, build_router, run_relay};
use tokio::net::{TcpListener, UdpSocket};

async fn start_server() -> (String, SocketAddr) {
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
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(tcp, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });
    (format!("http://{http_addr}"), udp_addr)
}

fn sample_frame() -> EthernetFrame {
    let mut raw = vec![0u8; 60];
    raw[..6].copy_from_slice(&[0xff; 6]);
    raw[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    raw[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());
    EthernetFrame::parse(raw).unwrap()
}

#[tokio::test]
async fn two_clients_create_join_and_exchange_messages() {
    let (base_url, relay_addr) = start_server().await;
    let lobby = LobbyClient::new(&base_url);
    assert!(lobby.health().await.unwrap());

    let host_node = generate_node_id();
    let host = lobby
        .create_network(&CreateNetworkRequest {
            network_name: "Terraria".to_owned(),
            node_name: "Host".to_owned(),
            node_id: host_node.to_string(),
            password: Some("secret".to_owned()),
            max_members: Some(2),
        })
        .await
        .unwrap();
    assert_eq!(host.virtual_ip, "10.42.0.2");
    assert_eq!(host.relay, relay_addr.to_string());
    assert_eq!(host.members.len(), 1);

    let guest_node = generate_node_id();
    let wrong = lobby
        .join_network(
            &host.share_code,
            &JoinNetworkRequest {
                node_name: "Guest".to_owned(),
                node_id: guest_node.to_string(),
                password: Some("wrong".to_owned()),
            },
        )
        .await;
    assert!(matches!(wrong, Err(LobbyError::Api { status: 403, .. })));

    let guest = lobby
        .join_network(
            &host.share_code,
            &JoinNetworkRequest {
                node_name: "Guest".to_owned(),
                node_id: guest_node.to_string(),
                password: Some("secret".to_owned()),
            },
        )
        .await
        .unwrap();
    assert_eq!(guest.virtual_ip, "10.42.0.3");
    assert_eq!(guest.members.len(), 2);

    // A third member must be rejected because max_members is 2.
    let third_node = generate_node_id();
    let full = lobby
        .join_network(
            &host.share_code,
            &JoinNetworkRequest {
                node_name: "Third".to_owned(),
                node_id: third_node.to_string(),
                password: Some("secret".to_owned()),
            },
        )
        .await;
    assert!(matches!(full, Err(LobbyError::Api { status: 409, .. })));

    let network_id: NetworkId = host.network_id.parse().unwrap();
    let host_id: NodeId = host.node_id.parse().unwrap();
    let guest_id: NodeId = guest.node_id.parse().unwrap();

    let host_transport =
        RelayTransport::register(relay_addr, network_id, host_id, host.token.clone())
            .await
            .unwrap();
    let guest_transport =
        RelayTransport::register(relay_addr, network_id, guest_id, guest.token.clone())
            .await
            .unwrap();

    // Guest -> Host application message.
    guest_transport
        .send_message(host_id, &Message::Ping { nonce: 7 })
        .await
        .unwrap();
    let (from, message) =
        tokio::time::timeout(Duration::from_secs(2), host_transport.recv_message())
            .await
            .expect("host receives within timeout")
            .unwrap();
    assert_eq!(from, guest_id);
    assert_eq!(message, Message::Ping { nonce: 7 });

    // Host -> Guest Ethernet frame.
    let frame = sample_frame();
    host_transport
        .send_message(guest_id, &Message::Frame(frame.clone()))
        .await
        .unwrap();
    let (from, message) =
        tokio::time::timeout(Duration::from_secs(2), guest_transport.recv_message())
            .await
            .expect("guest receives within timeout")
            .unwrap();
    assert_eq!(from, host_id);
    assert_eq!(message, Message::Frame(frame));

    // A wrong token is rejected by the relay.
    let rejected = RelayTransport::register(relay_addr, network_id, guest_id, "wrong-token").await;
    assert!(matches!(rejected, Err(RelayError::Rejected(_))));

    // Guest leaves; host sees one member and must not reach the guest via relay.
    lobby
        .leave_network(&host.share_code, &guest.token)
        .await
        .unwrap();
    let info = lobby
        .get_network(&host.share_code, &host.token)
        .await
        .unwrap();
    assert_eq!(info.members.len(), 1);

    host_transport
        .send_message(guest_id, &Message::Bye)
        .await
        .unwrap();
    let delivery =
        tokio::time::timeout(Duration::from_secs(2), host_transport.recv_message()).await;
    match delivery {
        Ok(Err(RelayError::Rejected(_))) => {}
        other => panic!("expected rejection after guest left, got {other:?}"),
    }
}

#[tokio::test]
async fn create_requests_are_rate_limited_per_client() {
    let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_addr = tcp.local_addr().unwrap();
    let state = AppState::new(ServerConfig {
        http_auth_burst: 1,
        ..ServerConfig::default()
    });
    let app = build_router(state);
    tokio::spawn(async move {
        let _ = axum::serve(tcp, app.into_make_service_with_connect_info::<SocketAddr>()).await;
    });

    let lobby = LobbyClient::new(format!("http://{http_addr}"));
    let request = CreateNetworkRequest {
        network_name: "Limited".to_owned(),
        node_name: "Host".to_owned(),
        node_id: generate_node_id().to_string(),
        password: None,
        max_members: Some(8),
    };
    lobby
        .create_network(&request)
        .await
        .expect("first create fits the burst");
    let err = lobby
        .create_network(&request)
        .await
        .expect_err("second create is rate limited");
    assert!(
        matches!(err, LobbyError::Api { status: 429, .. }),
        "expected HTTP 429, got {err:?}"
    );

    // Health checks are exempt from the API limiter.
    assert!(lobby.health().await.unwrap());
}

#[tokio::test]
async fn host_can_kick_and_ban_member() {
    let (base_url, _relay_addr) = start_server().await;
    let lobby = LobbyClient::new(&base_url);

    let host_node = generate_node_id();
    let host = lobby
        .create_network(&CreateNetworkRequest {
            network_name: "Kick test".to_owned(),
            node_name: "Host".to_owned(),
            node_id: host_node.to_string(),
            password: None,
            max_members: Some(8),
        })
        .await
        .unwrap();

    let guest_node = generate_node_id();
    let guest = lobby
        .join_network(
            &host.share_code,
            &JoinNetworkRequest {
                node_name: "Guest".to_owned(),
                node_id: guest_node.to_string(),
                password: None,
            },
        )
        .await
        .unwrap();

    let third_node = generate_node_id();
    let third = lobby
        .join_network(
            &host.share_code,
            &JoinNetworkRequest {
                node_name: "Third".to_owned(),
                node_id: third_node.to_string(),
                password: None,
            },
        )
        .await
        .unwrap();

    // A non-host member cannot kick anyone.
    let forbidden = lobby
        .kick_member(&host.share_code, &guest.token, &third.node_id)
        .await;
    assert!(matches!(
        forbidden,
        Err(LobbyError::Api { status: 403, .. })
    ));

    // Host cannot kick themselves.
    let self_kick = lobby
        .kick_member(&host.share_code, &host.token, &host.node_id)
        .await;
    assert!(matches!(
        self_kick,
        Err(LobbyError::Api { status: 400, .. })
    ));

    // Host kicks the guest; the guest loses access and cannot rejoin.
    lobby
        .kick_member(&host.share_code, &host.token, &guest.node_id)
        .await
        .unwrap();
    let guest_access = lobby.get_network(&host.share_code, &guest.token).await;
    assert!(matches!(
        guest_access,
        Err(LobbyError::Api { status: 403, .. })
    ));

    let rejoin = lobby
        .join_network(
            &host.share_code,
            &JoinNetworkRequest {
                node_name: "Guest again".to_owned(),
                node_id: guest_node.to_string(),
                password: None,
            },
        )
        .await;
    assert!(matches!(rejoin, Err(LobbyError::Api { status: 403, .. })));

    let info = lobby
        .get_network(&host.share_code, &host.token)
        .await
        .unwrap();
    assert_eq!(info.members.len(), 2);
    assert!(
        info.members
            .iter()
            .any(|member| member.node_id == third.node_id)
    );
    assert!(
        !info
            .members
            .iter()
            .any(|member| member.node_id == guest.node_id)
    );
}
