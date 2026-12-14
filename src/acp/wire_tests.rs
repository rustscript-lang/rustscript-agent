use agent_client_protocol::{Agent, ConnectTo};
use futures_util::{StreamExt, io};
use serde_json::json;
use tokio::sync::{Notify, oneshot};

use super::*;

#[tokio::test]
async fn backpressure_unsolicited_reply_stays_out_of_sdk() {
    let input = concat!(
        "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"label\":\"fixture\"}}\n",
        "{\"jsonrpc\":\"2.0\",\"method\":\"fixture/notice\",\"params\":{}}\n",
    );
    let lines = bounded_transport(
        io::sink(),
        io::Cursor::new(input.as_bytes()),
        Shutdown::new(),
        TerminationCause::Transport,
        WirePolicy::default(),
        Peer::Client,
    );
    let (mut channel, driver) = ConnectTo::<Agent>::into_channel_and_future(lines);
    let driver = tokio::spawn(driver.unwrap());
    let frame = channel.rx.next().await.unwrap();
    assert!(
        matches!(frame, TransportFrame::Single(RawJsonRpcMessage::Notification(n))
                if &*n.method == "fixture/notice"),
        "only the ordinary notification should enter the SDK"
    );
    assert!(channel.rx.next().await.is_none());
    driver.abort();
}

fn policy(count: usize, bytes: usize) -> WirePolicy {
    WirePolicy {
        limit: Limits { count, bytes },
        ..WirePolicy::default()
    }
}

fn request(policy: &WirePolicy, source: Peer, original: i64, forwarded: i64) {
    let original = RawJsonRpcId::Number(original);
    let forwarded = RawJsonRpcId::Number(forwarded);
    let message =
        RawJsonRpcMessage::request("fixture/get".into(), Value::Null, original.clone()).unwrap();
    assert_eq!(policy.admit(source, message, 75), Admission::Forward);
    policy.expect_reply(source.opposite(), &forwarded, &original);
    policy.begin_request_write(source.opposite(), &forwarded);
}

#[test]
fn backpressure_reply_budget_is_per_source_and_independent_of_notices() {
    // Each reply below costs 60 bytes. The second distinct reply crosses
    // the byte limit without crossing the count limit.
    let policy = policy(3, 100);
    let reply = |id| RawJsonRpcMessage::response(RawJsonRpcId::Number(id), Ok(json!({"ok": true})));
    request(&policy, Peer::Client, 1, 1);
    request(&policy, Peer::Client, 2, 2);
    request(&policy, Peer::Harness, 1, 1);
    assert_eq!(
        policy.admit(Peer::Harness, reply(1), 60),
        Admission::Forward
    );
    assert_eq!(policy.admit(Peer::Harness, reply(1), 60), Admission::Ignore);
    assert_eq!(policy.admit(Peer::Client, reply(1), 60), Admission::Forward);
    let notice = RawJsonRpcMessage::notification("fixture/notice".into(), json!({})).unwrap();
    assert_eq!(policy.admit(Peer::Harness, notice, 60), Admission::Forward);
    assert_eq!(policy.admit(Peer::Harness, reply(2), 60), Admission::Cutoff);
}

struct FlushGate {
    bytes: Arc<Mutex<Vec<u8>>>,
    waiting: Arc<Notify>,
    flushed: Arc<Notify>,
    release: oneshot::Receiver<()>,
}

impl AsyncWrite for FlushGate {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.bytes.lock().unwrap().extend_from_slice(bytes);
        Poll::Ready(Ok(bytes.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.waiting.notify_one();
        std::task::ready!(Pin::new(&mut self.release).poll(cx)).unwrap();
        self.flushed.notify_one();
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}

#[tokio::test]
async fn backpressure_notification_credit_survives_sdk_enqueue_and_pending_flush() {
    let policy = policy(1, 256);
    let peer = Peer::Client;
    let params = json!(["rustscript-acp-write-receipt", 77]);
    let input =
        || RawJsonRpcMessage::notification("fixture/notice".into(), params.clone()).unwrap();
    assert_eq!(policy.admit(peer, input(), 85), Admission::Forward);
    let notice = policy.track_notice(
        peer,
        UntypedMessage::new("fixture/notice", &params).unwrap(),
    );
    let bytes = Arc::new(Mutex::new(Vec::new()));
    let waiting = Arc::new(Notify::new());
    let flushed = Arc::new(Notify::new());
    let (release_tx, release) = oneshot::channel();
    let lines = bounded_transport(
        FlushGate {
            bytes: bytes.clone(),
            waiting: waiting.clone(),
            flushed: flushed.clone(),
            release,
        },
        io::Cursor::new(b""),
        Shutdown::new(),
        TerminationCause::HarnessExited,
        policy.clone(),
        Peer::Harness,
    );
    let (channel, driver) = ConnectTo::<Agent>::into_channel_and_future(lines);
    let driver = tokio::spawn(driver.unwrap());
    channel
        .tx
        .unbounded_send(TransportFrame::Single(
            RawJsonRpcMessage::notification(notice.method, notice.params).unwrap(),
        ))
        .unwrap();
    timeout(Duration::from_secs(1), waiting.notified())
        .await
        .unwrap();
    let emitted: Value = serde_json::from_slice(&bytes.lock().unwrap()).unwrap();
    assert_eq!(emitted["params"], params);
    assert_eq!(policy.admit(peer, input(), 85), Admission::Cutoff);
    release_tx.send(()).unwrap();
    timeout(Duration::from_secs(1), flushed.notified())
        .await
        .unwrap();
    assert_eq!(
        policy.admit(peer, input(), 85),
        Admission::Forward,
        "credit replenishes after flush"
    );
    driver.abort();
}
