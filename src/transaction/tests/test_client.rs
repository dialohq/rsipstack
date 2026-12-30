use crate::rsip_ext::RsipResponseExt;
use crate::transaction::key::{TransactionKey, TransactionRole};
use crate::transaction::transaction::Transaction;
use crate::transport::udp::UdpConnection;
use crate::transport::SipAddr;
use crate::{transport::TransportEvent, Result};
use rsip::{headers::*, Header, Response, SipMessage, Uri};
use std::convert::TryFrom;
use std::time::Duration;
use tokio::{select, sync::mpsc::unbounded_channel, time::sleep};
use tracing::info;

// Exercise the actual UDP transport, endpoint timer dispatch, and caller-facing
// receive API. Do not inject timer events: that would miss scheduling regressions.
async fn assert_client_timeout(
    method: rsip::Method,
    provisional: Option<rsip::StatusCode>,
) -> Result<()> {
    use crate::transaction::{endpoint::EndpointOption, EndpointBuilder, TransactionState};
    use crate::transport::TransportLayer;
    use tokio::net::UdpSocket;
    use tokio_util::sync::CancellationToken;

    let token = CancellationToken::new();
    let transport = TransportLayer::new(token.child_token());
    let connection =
        UdpConnection::create_connection("127.0.0.1:0".parse()?, None, Some(token.child_token()))
            .await?;
    transport.add_transport(connection.into());
    let endpoint = EndpointBuilder::new()
        .with_cancel_token(token)
        .with_transport_layer(transport)
        .with_option(EndpointOption {
            t1: Duration::from_millis(50),
            t1x64: Duration::from_millis(200),
            timerc: Duration::from_millis(400),
            ..Default::default()
        })
        .build();
    let peer = UdpSocket::bind("127.0.0.1:0").await?;
    let request = rsip::Request {
        method,
        uri: format!("sip:bob@{}", peer.local_addr()?).try_into()?,
        headers: vec![
            Via::new("SIP/2.0/UDP 127.0.0.1;branch=z9hG4bKtimer-timeout").into(),
            CSeq::new(format!("1 {}", method)).into(),
            From::new("Alice <sip:alice@localhost>;tag=timer-test").into(),
            To::new("Bob <sip:bob@localhost>").into(),
            CallId::new("timer-timeout@localhost").into(),
            MaxForwards::new("70").into(),
        ]
        .into(),
        version: rsip::Version::V2,
        body: Default::default(),
    };
    let key = TransactionKey::from_request(&request, TransactionRole::Client)?;
    let mut tx = Transaction::new_client(key.clone(), request, endpoint.inner.clone(), None);
    let caller = async {
        tx.send().await?;
        let mut buf = [0; 4096];
        let (len, caller_addr) = peer.recv_from(&mut buf).await?;
        let received = rsip::Request::try_from(std::str::from_utf8(&buf[..len]).unwrap())?;
        assert_eq!(received.method, method);
        let started = std::time::Instant::now();
        if let Some(status) = provisional.clone() {
            let response = endpoint
                .inner
                .make_response(&received, status.clone(), None);
            peer.send_to(response.to_string().as_bytes(), caller_addr)
                .await?;
            let Some(SipMessage::Response(response)) = tx.receive().await else {
                panic!("caller must receive the provisional response");
            };
            assert_eq!(response.status_code, status);
            assert_eq!(
                tx.state,
                if status == rsip::StatusCode::Trying {
                    TransactionState::Trying
                } else {
                    TransactionState::Proceeding
                }
            );
            assert!(tx.timer_a.is_none());
            if method == rsip::Method::Invite {
                assert!(tx.timer_b.is_none(), "Timer B must be cancelled");
                assert!(tx.timer_c.is_some(), "Timer C must be scheduled");
            } else {
                assert!(tx.timer_b.is_some());
                assert!(tx.timer_c.is_none());
            }
        }
        let Some(SipMessage::Response(response)) = tx.receive().await else {
            panic!("timeout must reach the caller as a response, not just termination");
        };
        assert_eq!(response.status_code, rsip::StatusCode::RequestTimeout);
        assert_eq!(
            TransactionKey::from_response(&response, TransactionRole::Client)?,
            key
        );
        assert!(tx.is_terminated());
        assert!(tx.timer_a.is_none());
        assert!(tx.timer_b.is_none());
        assert!(tx.timer_c.is_none());
        assert!(
            tx.receive().await.is_none(),
            "timeout must terminate the receive stream"
        );
        eprintln!(
            "caller received 408 and terminated: method={method}, provisional={provisional:?}, elapsed={:?}",
            started.elapsed()
        );
        Ok::<(), crate::Error>(())
    };
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        select! {
            result = caller => result,
            _ = endpoint.serve() => panic!("endpoint stopped before caller received timeout"),
        }
    })
    .await;
    endpoint.shutdown();
    result.expect("caller did not receive a 408 before the deadline")?;
    Ok(())
}

#[tokio::test]
async fn test_client_invite_timer_c_after_only_100_trying() -> Result<()> {
    assert_client_timeout(rsip::Method::Invite, Some(rsip::StatusCode::Trying)).await
}

#[tokio::test]
async fn test_client_invite_timer_c_after_ringing() -> Result<()> {
    assert_client_timeout(rsip::Method::Invite, Some(rsip::StatusCode::Ringing)).await
}

#[tokio::test]
async fn test_client_invite_timer_b_without_response() -> Result<()> {
    assert_client_timeout(rsip::Method::Invite, None).await
}

#[tokio::test]
async fn test_client_non_invite_timer_b_after_trying() -> Result<()> {
    assert_client_timeout(rsip::Method::Register, Some(rsip::StatusCode::Trying)).await
}

#[tokio::test]
async fn test_client_transaction() -> Result<()> {
    let endpoint = super::create_test_endpoint(Some("127.0.0.1:0")).await?;
    let server_addr = endpoint
        .get_addrs()
        .get(0)
        .expect("must has connection")
        .to_owned();
    info!("server addr: {}", server_addr);

    let peer_server = UdpConnection::create_connection("127.0.0.1:0".parse()?, None, None).await?;
    let peer_server_loop = async {
        let (sender, mut recevier) = unbounded_channel();
        select! {
            _ = async {
                if let Some(event) = recevier.recv().await {
                    match event {
                        TransportEvent::Incoming(msg, connection, _) => {
                            info!("recv request: {}", msg);
                            assert!(msg.is_request());
                            match msg {
                                SipMessage::Request(req) => {
                                    let headers = req.headers.clone();
                                    let response = SipMessage::Response(rsip::message::Response {
                                        version: rsip::Version::V2,
                                        status_code:rsip::StatusCode::Trying,
                                        headers: headers.clone(),
                                        body: Default::default(),
                                    });
                                    connection.send(response, None).await.expect("send trying");
                                    sleep(Duration::from_millis(100)).await;

                                    let response = SipMessage::Response(rsip::message::Response {
                                        version: rsip::Version::V2,
                                        status_code:rsip::StatusCode::OK,
                                        headers,
                                        body: Default::default(),
                                    });
                                    connection.send(response, None).await.expect("send Ok");
                                    sleep(Duration::from_secs(1)).await;
                                }
                                _ => {
                                    assert!(false, "must not reach here");
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    assert!(false, "must not reach here");
                }
            } => {}
            _ = peer_server.serve_loop(sender) => {
                assert!(false, "must not reach here");
            }
        }
    };

    let recv_loop = async {
        let register_req = rsip::message::Request {
            method: rsip::method::Method::Register,
            uri: rsip::Uri {
                scheme: Some(rsip::Scheme::Sip),
                host_with_port: peer_server.get_addr().addr.clone(),
                ..Default::default()
            },
            headers: vec![
                Via::new("SIP/2.0/TLS restsend.com:5061;branch=z9hG4bKnashd92").into(),
                CSeq::new("1 REGISTER").into(),
                From::new("Bob <sips:bob@restsend.com>;tag=ja743ks76zlflH").into(),
                CallId::new("1j9FpLxk3uxtm8tn@restsend.com").into(),
            ]
            .into(),
            version: rsip::Version::V2,
            body: Default::default(),
        };

        let key = TransactionKey::from_request(&register_req, TransactionRole::Client)
            .expect("client_transaction");
        let mut tx = Transaction::new_client(key, register_req, endpoint.inner.clone(), None);
        tx.send().await.expect("send request");

        while let Some(resp) = tx.receive().await {
            info!("Received response: {:?}", resp);
        }
    };

    select! {
        _ = recv_loop => {}
        _ = peer_server_loop => {
            assert!(false, "must not reach here");
        }
        _ = endpoint.serve() => {
            assert!(false, "must not reach here");
        }
        _ = sleep(Duration::from_secs(1)) => {
            assert!(false, "timeout waiting");
        }
    }
    Ok(())
}

#[tokio::test]
async fn test_make_ack_uses_contact_and_reversed_route_order() -> Result<()> {
    let endpoint = super::create_test_endpoint(None).await?;

    let raw_response = "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/TCP uac.example.com:5060;branch=z9hG4bK1\r\n\
Record-Route: <sip:proxy1.example.com:5060;transport=tcp;lr>\r\n\
Record-Route: <sip:proxy2.example.com:5070;transport=tcp;lr>\r\n\
From: <sip:alice@example.com>;tag=from-tag\r\n\
To: <sip:bob@example.com>;tag=to-tag\r\n\
Call-ID: callid@example.com\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:uas@192.0.2.55:5080;transport=tcp>\r\n\
Content-Length: 0\r\n\r\n";

    let response = Response::try_from(raw_response)?;
    let request_uri = response.remote_uri(None)?;
    let ack = endpoint.inner.make_ack(&response, request_uri)?;

    let expected_uri = Uri::try_from("sip:uas@192.0.2.55:5080;transport=tcp")?;
    assert_eq!(ack.uri, expected_uri, "ACK must target the remote Contact");

    // Check Content-Length
    let content_length: String = ack
        .headers
        .iter()
        .filter_map(|header| match header {
            Header::ContentLength(content_length) => Some(content_length.value().to_string()),
            _ => None,
        })
        .next()
        .expect("ACK must include a Content-Length header");

    assert_eq!(content_length, "0", "Content-Length of ACK must be 0");
    let routes: Vec<String> = ack
        .headers
        .iter()
        .filter_map(|header| match header {
            Header::Route(route) => Some(route.value().to_string()),
            _ => None,
        })
        .collect();

    assert_eq!(
        routes,
        vec![
            "<sip:proxy2.example.com:5070;transport=TCP;lr>".to_string(),
            "<sip:proxy1.example.com:5060;transport=TCP;lr>".to_string()
        ],
        "ACK Route headers must follow the reversed Record-Route order"
    );

    Ok(())
}

#[tokio::test]
async fn test_make_ack_uses_contact_with_ob() -> Result<()> {
    let endpoint = super::create_test_endpoint(None).await?;

    let raw_response = "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/TCP uac.example.com:5060;branch=z9hG4bK1;rport=15060;received=1.2.3.4;\r\n\
From: <sip:alice@example.com>;tag=from-tag\r\n\
To: <sip:bob@example.com>;tag=to-tag\r\n\
Call-ID: callid@example.com\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:uas@192.0.2.55:5080;ob>\r\n\
Content-Length: 0\r\n\r\n";

    let response = Response::try_from(raw_response)?;
    let dest = SipAddr {
        r#type: Some(rsip::transport::Transport::Tcp),
        addr: "1.2.3.4:15060".try_into()?,
    };
    let request_uri = dest.try_into().expect("to uri failed");
    let ack = endpoint.inner.make_ack(&response, request_uri)?;
    let expected_uri = Uri::try_from("sip:1.2.3.4:15060;transport=tcp")?;
    assert_eq!(ack.uri, expected_uri, "ACK must target the remote Contact");
    Ok(())
}

#[tokio::test]
async fn test_make_ack_reverses_comma_separated_record_route() -> Result<()> {
    let endpoint = super::create_test_endpoint(None).await?;

    // Single Record-Route header with two comma-separated URIs (r2=on double Record-Route)
    let raw_response = "SIP/2.0 200 OK\r\n\
Via: SIP/2.0/UDP uac.example.com:5060;branch=z9hG4bK1\r\n\
Record-Route: <sip:10.72.11.204:5062;r2=on;transport=tcp;lr>,<sip:18.197.177.95:5060;r2=on;transport=udp;lr>\r\n\
From: <sip:alice@example.com>;tag=from-tag\r\n\
To: <sip:bob@example.com>;tag=to-tag\r\n\
Call-ID: callid@example.com\r\n\
CSeq: 1 INVITE\r\n\
Contact: <sip:bob@10.72.225.183:6062;transport=tcp>\r\n\
Content-Length: 0\r\n\r\n";

    let response = Response::try_from(raw_response)?;
    let request_uri = response.remote_uri(None)?;
    let ack = endpoint.inner.make_ack(&response, request_uri)?;

    let routes: Vec<String> = ack
        .headers
        .iter()
        .filter_map(|header| match header {
            Header::Route(route) => Some(route.value().to_string()),
            _ => None,
        })
        .collect();

    assert_eq!(
        routes,
        vec![
            "<sip:18.197.177.95:5060;r2=on;transport=UDP;lr>".to_string(),
            "<sip:10.72.11.204:5062;r2=on;transport=TCP;lr>".to_string()
        ],
        "ACK Route headers must reverse individual URIs from comma-separated Record-Route"
    );

    Ok(())
}
