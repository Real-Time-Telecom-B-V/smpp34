//! An unbind the server sends to a bound ESME (SMPP 3.4 §4.2).
//!
//! The server's read loop routed `deliver_sm_resp`, `data_sm_resp` and
//! `enquire_link_resp` to the request waiting for them, but not `unbind_resp`.
//! An `ESME::send_unbind` therefore never saw its answer: it waited out the
//! response timer and failed, the ESME's `unbind_resp` drew a `generic_nack`
//! (ESME_RINVCMDID) as if it were an unknown request, and the session stayed
//! up until the ESME closed the connection. The client side already ends the
//! session on the `unbind_resp` to its own unbind; the server now does the
//! same.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use smpp34::server::ESME;
use smpp34::{
    bind_transceiver, bind_transceiver_resp, SmppConnectionInformation, SmppServer,
    SmppServerListener,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, Mutex};

const BIND_TRANSCEIVER: u32 = 0x0000_0009;
const BIND_TRANSCEIVER_RESP: u32 = 0x8000_0009;
const UNBIND: u32 = 0x0000_0006;
const UNBIND_RESP: u32 = 0x8000_0006;

/// Long, so that an answer that is not matched shows up as a send_unbind
/// that does not return within `PROMPT`, not as one that fails quickly.
const RESPONSE_TIMER_MS: u64 = 20_000;
const PROMPT: Duration = Duration::from_secs(2);

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn pdu(command_id: u32, command_status: u32, sequence_number: u32, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&((16 + body.len()) as u32).to_be_bytes());
    out.extend_from_slice(&command_id.to_be_bytes());
    out.extend_from_slice(&command_status.to_be_bytes());
    out.extend_from_slice(&sequence_number.to_be_bytes());
    out.extend_from_slice(body);
    out
}

/// The next PDU's (command_id, command_status, sequence_number), or None at EOF.
async fn read_pdu(stream: &mut TcpStream) -> Option<(u32, u32, u32)> {
    let mut header = [0u8; 16];
    if stream.read_exact(&mut header).await.is_err() {
        return None;
    }
    let length = u32::from_be_bytes(header[0..4].try_into().unwrap()) as usize;
    let mut body = vec![0u8; length - 16];
    stream.read_exact(&mut body).await.ok()?;
    Some((
        u32::from_be_bytes(header[4..8].try_into().unwrap()),
        u32::from_be_bytes(header[8..12].try_into().unwrap()),
        u32::from_be_bytes(header[12..16].try_into().unwrap()),
    ))
}

struct Smsc {
    bound: mpsc::UnboundedSender<ESME>,
    unbound: Mutex<Vec<String>>,
}

#[async_trait]
impl SmppServerListener for Smsc {
    async fn on_bind_transceiver(
        &self,
        request: bind_transceiver,
        _connection: &SmppConnectionInformation,
        _session_id: &String,
    ) -> bind_transceiver_resp {
        request.accept("TEST-SMSC".to_string(), Some(0x34))
    }

    async fn on_esme_bound(&self, esme: ESME, _session_id: &String) {
        let _ = self.bound.send(esme);
    }

    async fn on_esme_unbound(&self, session_id: &String) {
        self.unbound.lock().await.push(session_id.clone());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_server_takes_the_unbind_resp_to_its_unbind_and_ends_the_session() {
    let port = free_port();
    let (bound_tx, mut bound_rx) = mpsc::unbounded_channel();
    let smsc = Arc::new(Smsc {
        bound: bound_tx,
        unbound: Mutex::new(Vec::new()),
    });
    let mut server = SmppServer::new_with_default_timers(
        IpAddr::from([127, 0, 0, 1]),
        port,
        smsc.clone(),
        5_000,
        600_000,
        600_000,
        RESPONSE_TIMER_MS,
        1_500,
    );
    server.start().await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    // A bare ESME: bind_transceiver (system_id, password, system_type,
    // interface_version, addr_ton, addr_npi, address_range).
    let mut esme_socket = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    esme_socket
        .write_all(&pdu(BIND_TRANSCEIVER, 0, 1, b"esme\0secret\0\0\x34\0\0\0"))
        .await
        .unwrap();
    let (id, status, _) = read_pdu(&mut esme_socket).await.expect("bind response");
    assert_eq!((id, status), (BIND_TRANSCEIVER_RESP, 0));
    let esme = tokio::time::timeout(PROMPT, bound_rx.recv())
        .await
        .expect("on_esme_bound")
        .expect("bound ESME");
    let session_id = esme.session_id.clone();

    let unbinding = tokio::spawn(async move { esme.send_unbind().await });

    let (id, _, sequence_number) = tokio::time::timeout(PROMPT, read_pdu(&mut esme_socket))
        .await
        .expect("unbind within the deadline")
        .expect("unbind before EOF");
    assert_eq!(id, UNBIND);
    esme_socket
        .write_all(&pdu(UNBIND_RESP, 0, sequence_number, &[]))
        .await
        .unwrap();

    let answer = tokio::time::timeout(PROMPT, unbinding)
        .await
        .expect("send_unbind returns on the unbind_resp, not on its response timer")
        .unwrap();
    assert!(answer.is_ok(), "send_unbind: {answer:?}");

    // Nothing more on the session: no generic_nack for the unbind_resp, and
    // the server closes the connection.
    let after = tokio::time::timeout(PROMPT, read_pdu(&mut esme_socket))
        .await
        .expect("the server closes the connection");
    assert_eq!(after, None, "a PDU after the unbind_resp");

    tokio::time::timeout(PROMPT, async {
        while !smsc.unbound.lock().await.contains(&session_id) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("on_esme_unbound for the session");
}
