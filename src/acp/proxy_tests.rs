use super::*;
use agent_client_protocol::{
    Channel, RawJsonRpcId, RawJsonRpcMessage, RawJsonRpcResponse, TransportFrame,
};
use futures_util::StreamExt as _;
use std::time::Duration;

/// One owned proxy-side agent connection plus its raw peer endpoint.
struct OwnedUpstream {
    connection: ConnectionTo<Client>,
    peer: Channel,
    queued: mpsc::UnboundedReceiver<ToDownstream>,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}

/// A proxy-side `Agent` connection over a raw [`Channel`]. The peer keeps
/// the raw endpoint so the test can write requests and read the exact
/// outgoing frame order, without a second protocol implementation.
async fn owned_upstream() -> OwnedUpstream {
    let (proxy_channel, peer) = Channel::duplex();
    let (connection_tx, connection_rx) = oneshot::channel();
    let (queued_tx, queued) = mpsc::unbounded_channel();
    let task = tokio::spawn(
        Agent
            .v1()
            .on_receive_request(
                async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                    let _ = queued_tx.send(ToDownstream::Message(Inbound::Request(
                        request,
                        Box::new(responder),
                    )));
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |_notification: UntypedMessage, _cx| Ok(()),
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(proxy_channel, async move |connection| {
                let _ = connection_tx.send(connection);
                std::future::pending::<Result<(), Error>>().await
            }),
    );
    let connection = connection_rx.await.expect("upstream foreground ran");
    OwnedUpstream {
        connection,
        peer,
        queued,
        task,
    }
}

/// The downstream half a [`Bridge`] requires.
struct OwnedDownstream {
    connection: ConnectionTo<Agent>,
    peer: Channel,
    queued: mpsc::UnboundedReceiver<ToDownstream>,
    task: tokio::task::JoinHandle<Result<(), Error>>,
}

async fn owned_downstream() -> OwnedDownstream {
    let (proxy_channel, peer) = Channel::duplex();
    let (connection_tx, connection_rx) = oneshot::channel();
    let (queued_tx, queued) = mpsc::unbounded_channel();
    let task = tokio::spawn(
        Client
            .v1()
            .on_receive_request(
                async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                    let _ = queued_tx.send(ToDownstream::Message(Inbound::Request(
                        request,
                        Box::new(responder),
                    )));
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |_notification: UntypedMessage, _cx| Ok(()),
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(
                proxy_channel,
                async move |connection: ConnectionTo<Agent>| {
                    let _ = connection_tx.send(connection);
                    std::future::pending::<Result<(), Error>>().await
                },
            ),
    );
    let connection = connection_rx.await.expect("downstream foreground ran");
    OwnedDownstream {
        connection,
        peer,
        queued,
        task,
    }
}

/// Send one raw request to the proxy-side agent connection and take the
/// responder the real dispatch handler queued.
async fn send_raw_request(upstream: &mut OwnedUpstream, id: i64, method: &str) -> Responder<Value> {
    upstream
        .peer
        .tx
        .unbounded_send(TransportFrame::Single(
            RawJsonRpcMessage::request(method.to_owned(), serde_json::json!({}), id)
                .expect("raw request"),
        ))
        .expect("peer open");
    let ToDownstream::Message(Inbound::Request(_, responder)) = upstream
        .queued
        .recv()
        .await
        .expect("dispatch queued the request")
    else {
        panic!("expected a dispatched request");
    };
    *responder
}

fn update_message(text: &str) -> UntypedMessage {
    UntypedMessage::new(
        "session/update",
        serde_json::json!({
            "sessionId": "fixture",
            "update": {
                "sessionUpdate": "agent_message_chunk",
                "content": { "type": "text", "text": text }
            }
        }),
    )
    .expect("session/update notification")
}

fn response_result(frame: &TransportFrame) -> Option<(&RawJsonRpcId, &Value)> {
    match frame {
        TransportFrame::Single(RawJsonRpcMessage::Response(RawJsonRpcResponse::Result {
            id,
            result,
        })) => Some((id, result)),
        _ => None,
    }
}

fn response_error(
    frame: &TransportFrame,
) -> Option<(&RawJsonRpcId, &agent_client_protocol::RawJsonRpcError)> {
    match frame {
        TransportFrame::Single(RawJsonRpcMessage::Response(RawJsonRpcResponse::Error {
            id,
            error,
        })) => Some((id, error)),
        _ => None,
    }
}

async fn next_frame(peer: &mut Channel) -> TransportFrame {
    tokio::time::timeout(Duration::from_secs(2), peer.rx.next())
        .await
        .expect("proxy emitted the expected frame")
        .expect("peer still open")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cutoff_keeps_reverse_acceptance_results_at_their_fifo_events() {
    let mut upstream = owned_upstream().await;
    let downstream = owned_downstream().await;
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication: publication.clone(),
        sessions: SessionRegistry::default(),
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };

    // Acceptance order is A then B; the peer answers B then A.
    let responder_a = send_raw_request(&mut upstream, 1, "fixture/a").await;
    let responder_b = send_raw_request(&mut upstream, 2, "fixture/b").await;
    let a = pending.insert(PendingEntry::new(
        "fixture/a".to_owned(),
        None,
        Direction::ToHarness,
        responder_a,
    ));
    let b = pending.insert(PendingEntry::new(
        "fixture/b".to_owned(),
        None,
        Direction::ToHarness,
        responder_b,
    ));
    assert!(a < b, "tickets must follow acceptance order");

    // An older ordinary update, then the two results in reverse order.
    assert!(
        publication
            .admit_to_upstream(ToUpstream::Message(Inbound::Notification(update_message(
                "older-update"
            ))))
            .is_ok(),
        "update admitted before the cutoff"
    );
    publication.complete_upstream(b, Ok(serde_json::json!({ "which": "b" })));
    publication.complete_upstream(a, Ok(serde_json::json!({ "which": "a" })));

    bridge
        .final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx)
        .await;

    let first = next_frame(&mut upstream.peer).await;
    match &first {
        TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
            assert_eq!(&*notification.method, "session/update");
        }
        other => panic!("expected the older update first, got {other:?}"),
    }
    let second = next_frame(&mut upstream.peer).await;
    let (id_b, result_b) =
        response_result(&second).expect("second frame answers B in its own event");
    assert_eq!(id_b, &RawJsonRpcId::Number(2));
    assert_eq!(result_b, &serde_json::json!({ "which": "b" }));
    let third = next_frame(&mut upstream.peer).await;
    let (id_a, result_a) = response_result(&third).expect("third frame answers A in its own event");
    assert_eq!(id_a, &RawJsonRpcId::Number(1));
    assert_eq!(result_a, &serde_json::json!({ "which": "a" }));

    upstream.task.abort();
    downstream.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cutoff_late_publication_loses_to_one_ordered_fixed_fallback() {
    let mut upstream = owned_upstream().await;
    let downstream = owned_downstream().await;
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication: publication.clone(),
        sessions: SessionRegistry::default(),
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };

    let responder_a = send_raw_request(&mut upstream, 1, "fixture/a").await;
    let responder_b = send_raw_request(&mut upstream, 2, "fixture/b").await;
    let a = pending.insert(PendingEntry::new(
        "fixture/a".to_owned(),
        None,
        Direction::ToHarness,
        responder_a,
    ));
    let b = pending.insert(PendingEntry::new(
        "fixture/b".to_owned(),
        None,
        Direction::ToHarness,
        responder_b,
    ));

    assert!(
        publication
            .admit_to_upstream(ToUpstream::Message(Inbound::Notification(update_message(
                "older-update"
            ))))
            .is_ok(),
        "update admitted before the cutoff"
    );
    publication.complete_upstream(b, Ok(serde_json::json!({ "which": "b" })));
    // More than one batch of accepted downstream traffic keeps the cutoff
    // suspended between batches while A's result is published into the
    // opposite queue. The fence was already appended, so that publication
    // cannot join the prefix.
    for _ in 0..(QUEUE_BATCH * 2) {
        assert!(
            to_downstream_tx
                .send(ToDownstream::Settle { id: u64::MAX })
                .is_ok(),
            "downstream queue open"
        );
    }
    let late = async {
        publication.complete_upstream(a, Ok(serde_json::json!({ "which": "a" })));
    };
    tokio::join!(
        bridge.final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx),
        late
    );

    let first = next_frame(&mut upstream.peer).await;
    match &first {
        TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
            assert_eq!(&*notification.method, "session/update");
        }
        other => panic!("expected the older update first, got {other:?}"),
    }
    let second = next_frame(&mut upstream.peer).await;
    let (id_b, result_b) =
        response_result(&second).expect("the prefix result answers B at its event");
    assert_eq!(id_b, &RawJsonRpcId::Number(2));
    assert_eq!(result_b, &serde_json::json!({ "which": "b" }));
    let third = next_frame(&mut upstream.peer).await;
    let (id_a, error_a) =
        response_error(&third).expect("the late publication gets the fixed fallback");
    assert_eq!(id_a, &RawJsonRpcId::Number(1));
    let data_a = error_a.data.value().expect("fallback error carries data");
    assert_eq!(data_a["method"], serde_json::json!("fixture/a"));
    assert_eq!(
        data_a["reason"],
        serde_json::json!(CONNECTION_TERMINATED_REASON)
    );
    // No fourth frame: exactly one terminal outcome, and no result extracted
    // ahead of the older notification or a later settlement.
    let extra = tokio::time::timeout(Duration::from_millis(100), upstream.peer.rx.next()).await;
    assert!(
        extra.is_err() || extra.expect("poll").is_none(),
        "a late publication must not produce a second outcome"
    );

    upstream.task.abort();
    downstream.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cutoff_does_not_extract_a_recorded_result_outside_its_event() {
    let mut upstream = owned_upstream().await;
    let downstream = owned_downstream().await;
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication: publication.clone(),
        sessions: SessionRegistry::default(),
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };

    let responder_a = send_raw_request(&mut upstream, 1, "fixture/a").await;
    let responder_b = send_raw_request(&mut upstream, 2, "fixture/b").await;
    let a = pending.insert(PendingEntry::new(
        "fixture/a".to_owned(),
        None,
        Direction::ToHarness,
        responder_a,
    ));
    let b = pending.insert(PendingEntry::new(
        "fixture/b".to_owned(),
        None,
        Direction::ToHarness,
        responder_b,
    ));

    // A's result is recorded, but its ordered ticket never reaches the
    // queue before the cutoff (the callback was preempted between the two
    // steps the SDK route performs). B's ticket is queued, and an older
    // update precedes both.
    assert!(
        to_upstream_tx
            .send(ToUpstream::Message(Inbound::Notification(update_message(
                "older-update"
            ))))
            .is_ok()
    );
    let entry_b = pending.get(b).expect("ticket b");
    assert!(entry_b.complete(Ok(serde_json::json!({ "which": "b" }))));
    assert!(to_upstream_tx.send(ToUpstream::Settle { id: b }).is_ok());
    let entry_a = pending.get(a).expect("ticket a");
    assert!(entry_a.complete(Ok(serde_json::json!({ "which": "a" }))));

    // The settle window is already over, so `finish` goes straight to the
    // cutoff, but the absolute deadline still has room.
    {
        let mut state = shutdown
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *state = Some(ShutdownState {
            cause: TerminationCause::ClientEof,
            started: Instant::now() - SHUTDOWN_SETTLE_BUDGET + Duration::from_millis(150),
        });
    }

    bridge
        .finish(&mut to_downstream_rx, &mut to_upstream_rx)
        .await;

    let first = next_frame(&mut upstream.peer).await;
    match &first {
        TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
            assert_eq!(&*notification.method, "session/update");
        }
        other => panic!("expected the older update first, got {other:?}"),
    }
    let second = next_frame(&mut upstream.peer).await;
    let (id_b, result_b) =
        response_result(&second).expect("B's real result belongs to its own event");
    assert_eq!(id_b, &RawJsonRpcId::Number(2));
    assert_eq!(result_b, &serde_json::json!({ "which": "b" }));
    let third = next_frame(&mut upstream.peer).await;
    let (id_a, error_a) = response_error(&third)
        .expect("a recorded result outside the prefix must become the fixed fallback");
    assert_eq!(id_a, &RawJsonRpcId::Number(1));
    let data_a = error_a.data.value().expect("fallback error carries data");
    assert_eq!(data_a["method"], serde_json::json!("fixture/a"));
    assert_eq!(
        data_a["reason"],
        serde_json::json!(CONNECTION_TERMINATED_REASON)
    );
    let extra = tokio::time::timeout(Duration::from_millis(100), upstream.peer.rx.next()).await;
    assert!(
        extra.is_err() || extra.expect("poll").is_none(),
        "the recorded result must not be delivered twice"
    );

    upstream.task.abort();
    downstream.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cutoff_sweeps_the_harness_direction_with_its_own_fixed_error() {
    let upstream = owned_upstream().await;
    let mut downstream = owned_downstream().await;
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication: publication.clone(),
        sessions: SessionRegistry::default(),
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };

    // The harness asks the client for permission; the request is accepted
    // but its response ticket never joins the frozen prefix.
    downstream
        .peer
        .tx
        .unbounded_send(TransportFrame::Single(
            RawJsonRpcMessage::request(
                "session/request_permission".to_owned(),
                serde_json::json!({ "sessionId": "fixture" }),
                7,
            )
            .expect("raw request"),
        ))
        .expect("peer open");
    let ToDownstream::Message(Inbound::Request(_, responder)) = downstream
        .queued
        .recv()
        .await
        .expect("dispatch queued the request")
    else {
        panic!("expected a dispatched request");
    };
    let id = pending.insert(PendingEntry::new(
        "session/request_permission".to_owned(),
        None,
        Direction::ToClient,
        *responder,
    ));
    assert!(pending.get(id).expect("ticket").complete(Ok(
        serde_json::json!({ "outcome": { "outcome": "selected" } })
    )));

    bridge
        .final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx)
        .await;

    let frame = next_frame(&mut downstream.peer).await;
    let (id_reply, error) =
        response_error(&frame).expect("the harness direction gets its fixed fallback");
    assert_eq!(id_reply, &RawJsonRpcId::Number(7));
    let data = error.data.value().expect("fallback error carries data");
    assert_eq!(
        data["method"],
        serde_json::json!("session/request_permission")
    );
    assert_eq!(
        data["reason"],
        serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
    );
    let extra = tokio::time::timeout(Duration::from_millis(100), downstream.peer.rx.next()).await;
    assert!(
        extra.is_err() || extra.expect("poll").is_none(),
        "the harness request must receive exactly one outcome"
    );

    upstream.task.abort();
    downstream.task.abort();
}

/// Production-shaped client-facing driver whose bridge queues stay
/// borrowed, so a test can poll the supervisor and inspect them between
/// polls. Admission and the upstream watch match `build_proxy`.
#[allow(clippy::too_many_arguments)]
async fn proxy_side_driver(
    channel: Channel,
    readiness: oneshot::Receiver<ConnectionTo<Agent>>,
    shutdown: Shutdown,
    publication: Publication,
    pending: Arc<PendingRegistry>,
    upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>>,
    to_downstream: &mut mpsc::UnboundedReceiver<ToDownstream>,
    to_upstream: &mut mpsc::UnboundedReceiver<ToUpstream>,
) -> Result<(), Error> {
    let request_admission = shutdown.clone();
    let requests = publication.clone();
    let notification_admission = shutdown.clone();
    let notifications = publication.clone();
    let bridge_shutdown = shutdown.clone();
    Agent
        .v1()
        .on_receive_request(
            async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                if request_admission.is_closing() {
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                    return Ok(());
                }
                let _ = requests.admit_to_downstream(ToDownstream::Message(Inbound::Request(
                    request,
                    Box::new(responder),
                )));
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |notification: UntypedMessage, _cx| {
                if notification_admission.is_closing() {
                    return Ok(());
                }
                let _ = notifications.admit_to_downstream(ToDownstream::Message(
                    Inbound::Notification(notification),
                ));
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(channel, {
            let to_downstream = &mut *to_downstream;
            let to_upstream = &mut *to_upstream;
            async move |upstream: ConnectionTo<Client>| {
                *upstream_watch
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(upstream.clone());
                let _ = drive_upstream(
                    upstream,
                    readiness,
                    to_downstream,
                    to_upstream,
                    bridge_shutdown,
                    pending,
                    SessionRegistry::default(),
                    publication,
                    false,
                )
                .await;
                Ok(())
            }
        })
        .await
}

/// Build the proxy-side agent connection around [`drive_upstream`] with a
/// controllable readiness counterpart. This tests the real bridge under a
/// driver this test owns, without a packaged process boundary.
async fn proxy_side(
    channel: Channel,
    readiness: oneshot::Receiver<ConnectionTo<Agent>>,
    shutdown: Shutdown,
    accepted: mpsc::UnboundedSender<()>,
) -> Result<(), Error> {
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let request_admission = shutdown.clone();
    let requests = publication.clone();
    let notification_admission = shutdown.clone();
    let notifications = publication.clone();
    Agent
        .v1()
        .on_receive_request(
            async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                if request_admission.is_closing() {
                    let _ =
                        responder.respond_with_result(Err(shutting_down_error(request.method())));
                    return Ok(());
                }
                let _ = requests.admit_to_downstream(ToDownstream::Message(Inbound::Request(
                    request,
                    Box::new(responder),
                )));
                let _ = accepted.send(());
                Ok(())
            },
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |notification: UntypedMessage, _cx| {
                if notification_admission.is_closing() {
                    return Ok(());
                }
                let _ = notifications.admit_to_downstream(ToDownstream::Message(
                    Inbound::Notification(notification),
                ));
                Ok(())
            },
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(channel, {
            let shutdown_for_bridge = shutdown.clone();
            let to_downstream = &mut to_downstream_rx;
            let to_upstream = &mut to_upstream_rx;
            async move |upstream: ConnectionTo<Client>| {
                let _ = drive_upstream(
                    upstream,
                    readiness,
                    to_downstream,
                    to_upstream,
                    shutdown_for_bridge,
                    pending,
                    SessionRegistry::default(),
                    publication,
                    false,
                )
                .await;
                Ok(())
            }
        })
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readiness_failure_answers_an_already_accepted_initialize_once() {
    let (client_channel, proxy_channel) = Channel::duplex();
    let (readiness_tx, readiness_rx) = oneshot::channel();
    let (accepted_tx, mut accepted_rx) = mpsc::unbounded_channel();
    let shutdown = Shutdown::new();
    let proxy_shutdown = shutdown.clone();
    let proxy = tokio::spawn(proxy_side(
        proxy_channel,
        readiness_rx,
        proxy_shutdown,
        accepted_tx,
    ));

    let (response_tx, response_rx) = oneshot::channel();
    let client = tokio::spawn(Client.v1().connect_with(
        client_channel,
        async move |connection: ConnectionTo<Agent>| {
            let request =
                UntypedMessage::new("initialize", serde_json::json!({ "protocolVersion": 1 }))?;
            let result = connection
                .prepare_request_to(Agent, request)
                .block_task()
                .await;
            let _ = response_tx.send(result);
            Ok(())
        },
    ));

    // Wait until the request is inside the bridge queue, then fail
    // readiness. The failure is therefore guaranteed to find accepted work.
    accepted_rx.recv().await.expect("initialize was accepted");
    drop(readiness_tx);

    let error = response_rx
        .await
        .expect("client received a terminal outcome")
        .expect_err("readiness failure must answer with a fixed error");
    assert_eq!(error.code.value(), -32603);
    assert_eq!(
        error.data.as_ref().and_then(|data| data.get("method")),
        Some(&serde_json::json!("initialize")),
        "the typed failure must be correlated with the request id/method: {error:?}"
    );
    assert_eq!(
        error.data.as_ref().and_then(|data| data.get("reason")),
        Some(&serde_json::json!("proxy_shutting_down"))
    );
    assert_eq!(shutdown.cause(), Some(TerminationCause::HarnessUnavailable));

    tokio::time::timeout(Duration::from_secs(5), proxy)
        .await
        .expect("the bridge must finish after the readiness failure")
        .expect("proxy task")
        .expect("proxy connection");
    tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .expect("the client must finish")
        .expect("client task")
        .expect("client connection");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_eof_during_readiness_is_observed_without_waiting_for_the_harness() {
    let (client_channel, proxy_channel) = Channel::duplex();
    let (readiness_tx, readiness_rx) = oneshot::channel();
    let (accepted_tx, _accepted_rx) = mpsc::unbounded_channel();
    let shutdown = Shutdown::new();
    let proxy_shutdown = shutdown.clone();
    let proxy = tokio::spawn(proxy_side(
        proxy_channel,
        readiness_rx,
        proxy_shutdown,
        accepted_tx,
    ));

    // Keep the readiness sender alive: the harness is still starting. The
    // client sends one request and closes its side immediately.
    let _readiness_tx = readiness_tx;
    let client = tokio::spawn(Client.v1().connect_with(
        client_channel,
        async move |connection: ConnectionTo<Agent>| {
            let request =
                UntypedMessage::new("initialize", serde_json::json!({ "protocolVersion": 1 }))?;
            connection.prepare_request_to(Agent, request).detach()?;
            Ok(())
        },
    ));

    let proxy_result = tokio::time::timeout(Duration::from_secs(3), proxy)
        .await
        .expect("client EOF must be observed while readiness is still pending")
        .expect("proxy task");
    // The typed failure may not be writable to a peer that closed both
    // directions; the observed cause is what this case asserts.
    let _ = proxy_result;
    assert_eq!(shutdown.cause(), Some(TerminationCause::ClientEof));
    tokio::time::timeout(Duration::from_secs(5), client)
        .await
        .expect("the client must finish")
        .expect("client task")
        .expect("client connection");
}

/// Poll one driver future once without waiting for any wall clock,
/// returning its output when it finishes in this poll. `yield_now` stays
/// pending on its first poll, so the driver branch is always polled in the
/// same select.
async fn poll_once<F>(driver: &mut std::pin::Pin<Box<F>>) -> Option<F::Output>
where
    F: std::future::Future,
{
    tokio::select! {
        output = driver => Some(output),
        _ = tokio::task::yield_now() => None,
    }
}

/// A real downstream connection is already sitting in the readiness slot
/// when the upstream driver is first polled, and a client EOF is already
/// pending on the same poll. The biased readiness select must take EOF and
/// seal publication. The notification buffered in the harness transport is
/// dispatched only when the downstream driver is polled again, after the
/// readiness branch answered the accepted request and sampled the residual
/// queues. Producing an event there would be silently dropped on the clean
/// exit the proxy just reported, so the seal must refuse it.
#[tokio::test(flavor = "current_thread")]
async fn interrupted_readiness_seals_late_downstream_dispatch() {
    let (client_channel, client_peer) = Channel::duplex();
    let (mut client_rx, client_tx) = client_peer.into_parts();
    let (harness_channel, mut harness_peer) = Channel::duplex();
    let (downstream_ready_tx, mut downstream_ready_rx) = oneshot::channel();
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    let upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>> = Arc::new(Mutex::new(None));
    let downstream_ready_seen = Arc::new(AtomicBool::new(false));
    let dispatches = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let close_at_dispatch = Arc::new(AtomicBool::new(false));

    // Prime the downstream driver first: its foreground publishes a real
    // `ConnectionTo<Agent>` and then parks on the close watch. The
    // supervisor cannot poll it again until the readiness exit publishes
    // close, after the residual snapshot.
    let downstream_requests = publication.clone();
    let downstream_request_admission = shutdown.clone();
    let downstream_notifications = publication.clone();
    let downstream_dispatch_count = Arc::clone(&dispatches);
    let downstream_close_at_dispatch = Arc::clone(&close_at_dispatch);
    let downstream_dispatch_close = shutdown.subscribe_close();
    let downstream_shutdown = shutdown.clone();
    let mut downstream = Box::pin(
        Client
            .v1()
            .on_receive_request(
                async move |request: UntypedMessage, responder: Responder<Value>, _cx| {
                    if downstream_request_admission.is_closing() {
                        let _ = responder
                            .respond_with_result(Err(shutting_down_error(request.method())));
                        return Ok(());
                    }
                    if let Err(event) = downstream_requests.admit_to_upstream(ToUpstream::Message(
                        Inbound::Request(request, Box::new(responder)),
                    )) && let ToUpstream::Message(Inbound::Request(request, responder)) = event
                    {
                        let _ = responder
                            .respond_with_result(Err(shutting_down_error(request.method())));
                    }
                    Ok(())
                },
                agent_client_protocol::on_receive_request!(),
            )
            .on_receive_notification(
                async move |notification: UntypedMessage, _cx| {
                    // Production admission: the queue receiver belongs to
                    // the supervisor here, so only the publication seal can
                    // refuse this event once the readiness cutoff is
                    // claimed.
                    downstream_close_at_dispatch
                        .store(*downstream_dispatch_close.borrow(), Ordering::Release);
                    downstream_dispatch_count.fetch_add(1, Ordering::AcqRel);
                    let _ = downstream_notifications.admit_to_upstream(ToUpstream::Message(
                        Inbound::Notification(notification),
                    ));
                    Ok(())
                },
                agent_client_protocol::on_receive_notification!(),
            )
            .connect_with(
                harness_channel,
                async move |downstream: ConnectionTo<Agent>| {
                    let _ = downstream_ready_tx.send(downstream.clone());
                    downstream_until_terminated(downstream, downstream_shutdown).await
                },
            ),
    );
    assert!(
        poll_once(&mut downstream).await.is_none(),
        "the downstream driver must park after publishing readiness"
    );
    let downstream_connection = downstream_ready_rx
        .try_recv()
        .expect("the downstream foreground published its ready connection");

    // Readiness is therefore available before the upstream driver exists;
    // the queued client request is accepted during the same first poll that
    // observes EOF, and the biased select must prefer EOF over readiness.
    let (ready_tx, ready_rx) = oneshot::channel();
    ready_tx
        .send(downstream_connection)
        .expect("the readiness receiver is still open");
    client_tx
        .unbounded_send(TransportFrame::Single(
            RawJsonRpcMessage::request(
                "initialize".to_owned(),
                serde_json::json!({ "protocolVersion": 1 }),
                1,
            )
            .expect("raw request"),
        ))
        .expect("client open");
    let upstream = proxy_side_driver(
        client_channel,
        ready_rx,
        shutdown.clone(),
        publication.clone(),
        Arc::clone(&pending),
        Arc::clone(&upstream_watch),
        &mut to_downstream_rx,
        &mut to_upstream_rx,
    );
    drop(client_tx);
    harness_peer
        .tx
        .unbounded_send(TransportFrame::Single(
            RawJsonRpcMessage::notification(
                "session/update".to_owned(),
                serde_json::json!({
                    "sessionId": "fixture",
                    "update": {
                        "sessionUpdate": "agent_message_chunk",
                        "content": { "type": "text", "text": "late-after-readiness" }
                    }
                }),
            )
            .expect("raw notification"),
        ))
        .expect("harness peer open");

    let mut downstream_poll_close = shutdown.subscribe_close();
    let downstream_after_snapshot = async move {
        wait_for_close(&mut downstream_poll_close).await;
        downstream.await
    };
    let mut supervisor = Box::pin(supervise_connections(
        upstream,
        downstream_after_snapshot,
        shutdown.clone(),
        upstream_watch.as_ref(),
        downstream_ready_seen.as_ref(),
        std::future::pending::<()>(),
    ));
    let outcome = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(outcome) = poll_once(&mut supervisor).await {
                break outcome;
            }
        }
    })
    .await
    .expect("the interrupted readiness path must finish");

    assert_eq!(shutdown.cause(), Some(TerminationCause::ClientEof));
    assert_eq!(
        dispatches.load(Ordering::Acquire),
        1,
        "the buffered notification must reach the real downstream admission handler"
    );
    assert!(
        close_at_dispatch.load(Ordering::Acquire),
        "the real SDK notification handler must run after the readiness residual snapshot"
    );
    drop(supervisor);
    let late = to_upstream_rx.try_recv();
    assert!(
        !shutdown.residual(),
        "the accepted request was answered, so no residual may be recorded"
    );
    assert_eq!(outcome, Ok(ProxyDisposition::ClientEof));

    let frame = tokio::time::timeout(Duration::from_secs(2), client_rx.next())
        .await
        .expect("the accepted initialize receives exactly one outcome")
        .expect("the client receive side stays open");
    let (id, error) = response_error(&frame).expect("initialize gets the fixed typed refusal");
    assert_eq!(id, &RawJsonRpcId::Number(1));
    assert_eq!(error.code, -32603);
    let data = error.data.value().expect("refusal data");
    assert_eq!(data["method"], serde_json::json!("initialize"));
    assert_eq!(
        data["reason"],
        serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
    );

    let extra = tokio::time::timeout(Duration::from_secs(2), client_rx.next())
        .await
        .expect("the client receive side must close cleanly");
    assert!(
        extra.is_none(),
        "the accepted request must receive exactly one outcome"
    );
    let forwarded = tokio::time::timeout(Duration::from_millis(100), harness_peer.rx.next()).await;
    assert!(
        forwarded.is_err() || forwarded.expect("poll").is_none(),
        "the already-available readiness must not forward the queued initialize"
    );

    match late {
        Err(_) => {}
        Ok(ToUpstream::Message(Inbound::Notification(notification))) => panic!(
            "late notification appended after the empty readiness residual snapshot: {}",
            notification.method()
        ),
        Ok(_) => panic!("an unexpected event entered the supervisor-owned queue"),
    }

    // Keep both queue senders alive through the observations above.
    drop((to_downstream_tx, to_upstream_tx));
}

/// The same seal leaves an accepted prefix that the drain could not finish
/// queued, so the supervisor must see a residual and refuse a clean exit.
#[tokio::test(flavor = "current_thread")]
async fn interrupted_readiness_seal_keeps_undrained_accepted_prefix_residual() {
    let _deadline_guard = test_deadline::reset_on_drop();
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);

    assert!(
        publication
            .admit_to_downstream(ToDownstream::Message(Inbound::Notification(
                update_message("accepted-before-seal")
            )))
            .is_ok(),
        "the prefix must be accepted before the readiness cutoff"
    );
    // The shared budget is exhausted before the drain can settle the
    // accepted prefix; only the residual snapshot may classify that.
    test_deadline::set(true);
    seal_and_settle_unready(
        &publication,
        &shutdown,
        &mut to_downstream_rx,
        &mut to_upstream_rx,
    )
    .await;

    assert!(
        shutdown.residual(),
        "an undrained accepted prefix must be reported as residual"
    );
    assert!(
        to_downstream_rx.try_recv().is_ok(),
        "the undrained accepted event must stay queued for the supervisor"
    );
    assert!(
        publication
            .admit_to_upstream(ToUpstream::Message(Inbound::Notification(update_message(
                "above-seal"
            ))))
            .is_err(),
        "the seal must still refuse an event dispatched after the snapshot"
    );

    drop((to_downstream_tx, to_upstream_tx));
}

/// What the client-to-harness queue looked like when the harness-side
/// driver was dropped. This guard stands in for the SDK's owned child
/// guard: the supervisor must escalate the harness before the accepted
/// prefix is disposed.
struct HarnessGuardProbe {
    downstream: mpsc::UnboundedSender<ToDownstream>,
    seen_closed: Arc<Mutex<Option<bool>>>,
}

impl Drop for HarnessGuardProbe {
    fn drop(&mut self) {
        *self
            .seen_closed
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(self.downstream.is_closed());
    }
}

/// The deadline becomes ready while the real upstream driver is midway
/// through a bounded shutdown pass. The accepted prefix must still be in
/// the supervisor-owned queues when the harness guard is dropped, and the
/// abandoned prefix must not be reported as a clean exit.
#[tokio::test(flavor = "current_thread")]
async fn hard_deadline_keeps_the_accepted_prefix_until_the_harness_is_escalated() {
    let _deadline_guard = test_deadline::reset_on_drop();
    let (client_channel, _client_peer) = Channel::duplex();
    let (harness_channel, _harness_peer) = Channel::duplex();
    let (downstream_ready_tx, downstream_ready_rx) = oneshot::channel();
    let (deadline_tx, deadline_rx) = oneshot::channel();
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let arm_drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tail_drops = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let guard_closed = Arc::new(Mutex::new(None));
    let probe = HarnessGuardProbe {
        downstream: to_downstream_tx.clone(),
        seen_closed: Arc::clone(&guard_closed),
    };
    let shutdown = Shutdown::new();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let upstream_watch: Arc<Mutex<Option<ConnectionTo<Client>>>> = Arc::new(Mutex::new(None));
    let downstream_ready_seen = Arc::new(AtomicBool::new(false));

    // The harness driver stands in for the SDK child-guard owner. It
    // publishes its connection, then stays pending until the supervisor
    // drops it.
    let downstream = Client.v1().connect_with(harness_channel, {
        async move |downstream: ConnectionTo<Agent>| {
            let _probe = probe;
            let _ = downstream_ready_tx.send(downstream);
            std::future::pending::<Result<(), Error>>().await
        }
    });

    let upstream = Agent
        .v1()
        .on_receive_request(
            async move |_request: UntypedMessage, _responder: Responder<Value>, _cx| Ok(()),
            agent_client_protocol::on_receive_request!(),
        )
        .on_receive_notification(
            async move |_notification: UntypedMessage, _cx| Ok(()),
            agent_client_protocol::on_receive_notification!(),
        )
        .connect_with(client_channel, {
            let shutdown = shutdown.clone();
            // These are borrows: `run_proxy` (here, the test body) keeps
            // ownership of both queues for the whole supervisor run.
            let to_downstream = &mut to_downstream_rx;
            let to_upstream = &mut to_upstream_rx;
            async move |upstream: ConnectionTo<Client>| {
                let _ = drive_upstream(
                    upstream,
                    downstream_ready_rx,
                    to_downstream,
                    to_upstream,
                    shutdown,
                    pending,
                    SessionRegistry::default(),
                    publication,
                    false,
                )
                .await;
                Ok(())
            }
        });

    let mut supervisor = Box::pin(supervise_connections(
        upstream,
        downstream,
        shutdown.clone(),
        upstream_watch.as_ref(),
        downstream_ready_seen.as_ref(),
        async move {
            let _ = deadline_rx.await;
        },
    ));

    // Poll once so the harness publishes its connection while the
    // client-facing driver is still waiting for readiness. The queues are
    // empty here, so nothing can be consumed in this poll.
    poll_supervisor_once(&mut supervisor).await;
    // Poll again with the close still unpublished: readiness resolves and
    // the driver settles into its bridge loop. With empty queues that loop
    // parks without dispatching anything.
    poll_supervisor_once(&mut supervisor).await;

    // Now fill the queues and let the next poll break out of the bridge
    // loop into `finish`. The first pump batch drains the notifications and
    // reaches the arming sentinel, which marks the deadline as reached from
    // inside that same upstream poll. The counting tail is the accepted
    // remainder that must survive until the harness is escalated.
    for index in 0..(QUEUE_BATCH - 1) {
        to_downstream_tx
            .send(ToDownstream::Message(Inbound::Notification(
                update_message(&format!("queued-{index}")),
            )))
            .expect("queue open");
    }
    to_downstream_tx
        .send(ToDownstream::Sentinel(test_queue::Sentinel::arming(
            Arc::clone(&arm_drops),
        )))
        .expect("queue open");
    for _ in 0..QUEUE_BATCH {
        to_downstream_tx
            .send(ToDownstream::Sentinel(test_queue::Sentinel::counting(
                Arc::clone(&tail_drops),
            )))
            .expect("queue open");
    }

    shutdown.claim(TerminationCause::ClientEof);
    shutdown.publish_close();

    // This poll observes the close first, enters `finish`, drains exactly
    // one pump batch, and stops because the arming sentinel crossed the
    // deadline inside the poll.
    poll_supervisor_once(&mut supervisor).await;
    assert_eq!(
        arm_drops.load(std::sync::atomic::Ordering::Acquire),
        1,
        "the poll must reach the arming sentinel inside the accepted prefix"
    );

    let _ = deadline_tx.send(());
    let result = tokio::time::timeout(Duration::from_secs(2), supervisor)
        .await
        .expect("the injected deadline must finish the supervisor");

    let closed = guard_closed
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .take()
        .expect("the harness driver was dropped");
    let disposed = tail_drops.load(std::sync::atomic::Ordering::Acquire);
    assert!(
        !closed,
        "the harness guard must be escalated while the accepted prefix is still queued \
             (disposed tail sentinels: {disposed})"
    );
    assert_eq!(
        disposed, 0,
        "the driver foreground must not dispose the supervisor-owned backlog"
    );
    assert_eq!(
        result,
        Err(AcpProxyError::Transport),
        "an accepted prefix abandoned by the deadline must not report a clean exit"
    );
    assert_eq!(shutdown.cause(), Some(TerminationCause::ClientEof));
}

/// Poll the supervised drivers once without waiting for any wall clock.
/// `yield_now` stays pending on its first poll, so the supervisor branch is
/// always polled in the same select.
async fn poll_supervisor_once<F>(supervisor: &mut std::pin::Pin<Box<F>>)
where
    F: std::future::Future,
{
    tokio::select! {
        _ = supervisor => panic!("supervisor finished during setup"),
        _ = tokio::task::yield_now() => {}
    }
}

/// Send `count` raw requests to `peer` and collect the responders the real
/// dispatch handler queued. The registry tests only need real responders;
/// the traffic is never forwarded in those cases.
async fn collect_responders(
    peer: &mut Channel,
    queued: &mut mpsc::UnboundedReceiver<ToDownstream>,
    method_prefix: &str,
    count: usize,
    first_id: i64,
) -> Vec<Responder<Value>> {
    for offset in 0..count {
        let id = first_id + offset as i64;
        peer.tx
            .unbounded_send(TransportFrame::Single(
                RawJsonRpcMessage::request(
                    format!("{method_prefix}/{id}"),
                    serde_json::json!({}),
                    id,
                )
                .expect("raw request"),
            ))
            .expect("peer open");
    }
    let mut responders = Vec::with_capacity(count);
    for _ in 0..count {
        let ToDownstream::Message(Inbound::Request(_, responder)) =
            queued.recv().await.expect("dispatch queued the request")
        else {
            panic!("expected a dispatched request");
        };
        responders.push(*responder);
    }
    responders
}

fn outcome_is_recorded(entry: &PendingEntry) -> bool {
    let state = entry.state.lock().expect("pending state");
    state.outcome.is_some()
}

fn has_event_after_the_fence<T>(receiver: &mut mpsc::UnboundedReceiver<T>) -> bool {
    receiver.try_recv().is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_upstream_completion_after_freeze_does_not_touch_the_outcome_or_queue() {
    let mut upstream = owned_upstream().await;
    let downstream = owned_downstream().await;
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication: publication.clone(),
        sessions: SessionRegistry::default(),
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };

    // Both requests are accepted before the cutoff. The early result is
    // published before the freeze; the late result callback loses the
    // race while the cutoff is suspended in the opposite queue.
    let responder_early = send_raw_request(&mut upstream, 1, "fixture/early").await;
    let responder_late = send_raw_request(&mut upstream, 2, "fixture/late").await;
    let early = pending.insert(PendingEntry::new(
        "fixture/early".to_owned(),
        None,
        Direction::ToHarness,
        responder_early,
    ));
    let late = pending.insert(PendingEntry::new(
        "fixture/late".to_owned(),
        None,
        Direction::ToHarness,
        responder_late,
    ));
    let early_entry = pending.get(early).expect("early ticket");
    let late_entry = pending.get(late).expect("late ticket");

    publication.complete_upstream(early, Ok(serde_json::json!({ "which": "early" })));
    assert!(
        outcome_is_recorded(&early_entry),
        "a completion before the freeze must be recorded"
    );

    for _ in 0..(QUEUE_BATCH * 2) {
        assert!(
            to_downstream_tx
                .send(ToDownstream::Settle { id: u64::MAX })
                .is_ok(),
            "downstream queue open"
        );
    }
    let late_completion = async {
        publication.complete_upstream(late, Ok(serde_json::json!({ "which": "late" })));
    };
    tokio::join!(
        bridge.final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx),
        late_completion
    );

    let outcome_recorded = outcome_is_recorded(&late_entry);
    let settle_behind = has_event_after_the_fence(&mut to_upstream_rx);
    assert!(
        !outcome_recorded && !settle_behind,
        "a completion that loses the freeze race must leave the outcome slot untouched \
             and append nothing behind the marker \
             (outcome_recorded={outcome_recorded}, settle_behind={settle_behind})"
    );

    let first = next_frame(&mut upstream.peer).await;
    let (early_id, early_result) =
        response_result(&first).expect("the early result belongs to its own event");
    assert_eq!(early_id, &RawJsonRpcId::Number(1));
    assert_eq!(early_result, &serde_json::json!({ "which": "early" }));

    let second = next_frame(&mut upstream.peer).await;
    let (late_id, late_error) =
        response_error(&second).expect("the late request gets one fixed fallback");
    assert_eq!(late_id, &RawJsonRpcId::Number(2));
    let data = late_error.data.value().expect("fallback data");
    assert_eq!(data["method"], serde_json::json!("fixture/late"));
    assert_eq!(
        data["reason"],
        serde_json::json!(CONNECTION_TERMINATED_REASON)
    );
    let extra = tokio::time::timeout(Duration::from_millis(100), upstream.peer.rx.next()).await;
    assert!(
        extra.is_err() || extra.expect("poll").is_none(),
        "the late request must receive exactly one outcome"
    );

    upstream.task.abort();
    downstream.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn late_downstream_completion_after_freeze_does_not_touch_the_outcome_or_queue() {
    let upstream = owned_upstream().await;
    let mut downstream = owned_downstream().await;
    let (to_downstream_tx, mut to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, mut to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(
        Arc::clone(&pending),
        to_downstream_tx.clone(),
        to_upstream_tx.clone(),
    );
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication: publication.clone(),
        sessions: SessionRegistry::default(),
        shutdown: shutdown.clone(),
        mcp: Mutex::default(),
    };

    let responders = collect_responders(
        &mut downstream.peer,
        &mut downstream.queued,
        "fixture",
        2,
        7,
    )
    .await;
    let mut responders = responders.into_iter();
    let early = pending.insert(PendingEntry::new(
        "fixture/early".to_owned(),
        None,
        Direction::ToClient,
        responders.next().expect("early responder"),
    ));
    let late = pending.insert(PendingEntry::new(
        "fixture/late".to_owned(),
        None,
        Direction::ToClient,
        responders.next().expect("late responder"),
    ));
    let early_entry = pending.get(early).expect("early ticket");
    let late_entry = pending.get(late).expect("late ticket");

    publication.complete_downstream(early, Ok(serde_json::json!({ "which": "early" })));
    assert!(
        outcome_is_recorded(&early_entry),
        "a completion before the freeze must be recorded"
    );

    // The accepted upstream prefix suspends the cutoff after `freeze`, so
    // the losing callback runs before the fixed sweep.
    for _ in 0..(QUEUE_BATCH * 2) {
        assert!(
            to_upstream_tx
                .send(ToUpstream::Settle { id: u64::MAX })
                .is_ok(),
            "upstream queue open"
        );
    }
    let late_completion = async {
        publication.complete_downstream(late, Ok(serde_json::json!({ "which": "late" })));
    };
    tokio::join!(
        bridge.final_cutoff(&mut to_downstream_rx, &mut to_upstream_rx),
        late_completion
    );

    let outcome_recorded = outcome_is_recorded(&late_entry);
    let settle_behind = has_event_after_the_fence(&mut to_downstream_rx);
    assert!(
        !outcome_recorded && !settle_behind,
        "a completion that loses the freeze race must leave the outcome slot untouched \
             and append nothing behind the marker \
             (outcome_recorded={outcome_recorded}, settle_behind={settle_behind})"
    );

    let first = next_frame(&mut downstream.peer).await;
    let (early_id, early_result) =
        response_result(&first).expect("the early result belongs to its own event");
    assert_eq!(early_id, &RawJsonRpcId::Number(7));
    assert_eq!(early_result, &serde_json::json!({ "which": "early" }));

    let second = next_frame(&mut downstream.peer).await;
    let (late_id, late_error) =
        response_error(&second).expect("the late harness request gets one fixed fallback");
    assert_eq!(late_id, &RawJsonRpcId::Number(8));
    let data = late_error.data.value().expect("fallback data");
    assert_eq!(data["method"], serde_json::json!("fixture/late"));
    assert_eq!(
        data["reason"],
        serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
    );
    let extra = tokio::time::timeout(Duration::from_millis(100), downstream.peer.rx.next()).await;
    assert!(
        extra.is_err() || extra.expect("poll").is_none(),
        "the late harness request must receive exactly one outcome"
    );

    upstream.task.abort();
    downstream.task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn direction_sweep_traverses_only_the_front_of_the_target_queue() {
    let mut upstream = owned_upstream().await;
    let pending = Arc::new(PendingRegistry::default());

    // A large opposite-direction backlog: the sweep must never probe it.
    let opposite_responders = collect_responders(
        &mut upstream.peer,
        &mut upstream.queued,
        "fixture/opposite",
        64,
        1,
    )
    .await;
    let opposite: Vec<_> = opposite_responders
        .into_iter()
        .map(|responder| {
            let id = pending.insert(PendingEntry::new(
                "fixture/opposite".to_owned(),
                None,
                Direction::ToClient,
                responder,
            ));
            pending.get(id).expect("opposite ticket")
        })
        .collect();

    // Empty target direction: no entry may be visited anywhere else.
    assert!(
        pending
            .take_direction_batch(Direction::ToHarness, 4, shutting_down_error)
            .is_empty(),
        "an empty direction has nothing to sweep"
    );
    assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

    // Mixed target: five eligible entries behind the opposite backlog.
    let target_responders = collect_responders(
        &mut upstream.peer,
        &mut upstream.queued,
        "fixture/target",
        5,
        1000,
    )
    .await;
    let target: Vec<_> = target_responders
        .into_iter()
        .map(|responder| {
            let id = pending.insert(PendingEntry::new(
                "fixture/target".to_owned(),
                None,
                Direction::ToHarness,
                responder,
            ));
            pending.get(id).expect("target ticket")
        })
        .collect();

    let first = pending.take_direction_batch(Direction::ToHarness, 3, shutting_down_error);
    assert_eq!(first.len(), 3);
    assert!(
        first
            .iter()
            .all(|(entry, _, _)| entry.direction == Direction::ToHarness),
        "a sweep must not deliver an opposite-direction entry"
    );
    assert_eq!(target[0].visit_count(), 1);
    assert_eq!(target[1].visit_count(), 1);
    assert_eq!(target[2].visit_count(), 1);
    assert_eq!(target[3].visit_count(), 0);
    assert_eq!(target[4].visit_count(), 0);
    assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

    let second = pending.take_direction_batch(Direction::ToHarness, 3, shutting_down_error);
    assert_eq!(second.len(), 2);
    assert_eq!(target[3].visit_count(), 1);
    assert_eq!(target[4].visit_count(), 1);
    assert!(
        target.iter().all(|entry| entry.visit_count() == 1),
        "no already-selected target entry may be visited again"
    );
    assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

    assert!(
        pending
            .take_direction_batch(Direction::ToHarness, 3, shutting_down_error)
            .is_empty(),
        "the exhausted target direction stays cheap"
    );
    assert!(target.iter().all(|entry| entry.visit_count() == 1));
    assert!(opposite.iter().all(|entry| entry.visit_count() == 0));

    upstream.task.abort();
}

#[test]
fn session_cancellations_consume_each_id_once_and_do_not_rescan() {
    let sessions = SessionRegistry::default();
    assert!(sessions.begin_cancellations(QUEUE_BATCH).is_empty());
    assert_eq!(sessions.scanned(), 0);

    const TOTAL: usize = QUEUE_BATCH + 9;
    let mut observed = Vec::new();
    for index in 0..TOTAL {
        let id = format!("fixture-session-{index:03}");
        assert_eq!(
            sessions
                .observe("session/new", None, &serde_json::json!({ "sessionId": id }))
                .as_deref(),
            Some(id.as_str())
        );
        observed.push(id);
    }
    // Re-observing a live but not-yet-cancelled id must not duplicate it
    // in the outstanding set.
    assert!(
        sessions
            .observe(
                "session/new",
                None,
                &serde_json::json!({ "sessionId": observed[0] })
            )
            .is_some()
    );

    let first = sessions.begin_cancellations(QUEUE_BATCH);
    assert_eq!(first.len(), QUEUE_BATCH);
    let second = sessions.begin_cancellations(QUEUE_BATCH);
    assert_eq!(second.len(), TOTAL - QUEUE_BATCH);
    assert_eq!(
        sessions.scanned(),
        TOTAL as u64,
        "cancellation batches must examine only the ids they consume"
    );
    let mut seen = HashSet::new();
    for id in first.into_iter().chain(second) {
        assert!(seen.insert(id), "a synthetic cancellation repeated an id");
    }
    assert_eq!(seen.len(), TOTAL);

    // A repeated successful setup of an already-cancelled id must not
    // re-arm the synthetic cancellation or enqueue more traversal.
    assert!(
        sessions
            .observe(
                "session/new",
                None,
                &serde_json::json!({ "sessionId": observed[0] })
            )
            .is_some()
    );
    assert!(sessions.begin_cancellations(QUEUE_BATCH).is_empty());
    assert_eq!(sessions.scanned(), TOTAL as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_setup_of_the_same_session_during_shutdown_cancels_once() {
    let upstream = owned_upstream().await;
    let mut downstream = owned_downstream().await;
    let (to_downstream_tx, _to_downstream_rx) = mpsc::unbounded_channel();
    let (to_upstream_tx, _to_upstream_rx) = mpsc::unbounded_channel();
    let pending = Arc::new(PendingRegistry::default());
    let publication = Publication::new(Arc::clone(&pending), to_downstream_tx, to_upstream_tx);
    let shutdown = Shutdown::new();
    shutdown.claim(TerminationCause::ClientEof);
    let sessions = SessionRegistry::default();
    let upstream_connection = upstream.connection.clone();
    let downstream_connection = downstream.connection.clone();
    let bridge = Bridge {
        upstream: &upstream_connection,
        downstream: &downstream_connection,
        pending: Arc::clone(&pending),
        publication,
        sessions: sessions.clone(),
        shutdown,
        mcp: Mutex::default(),
    };

    let responders = collect_responders(
        &mut downstream.peer,
        &mut downstream.queued,
        "fixture/setup",
        2,
        1,
    )
    .await;
    for responder in responders {
        let id = pending.insert(PendingEntry::new(
            "session/new".to_owned(),
            None,
            Direction::ToClient,
            responder,
        ));
        let entry = pending.get(id).expect("setup ticket");
        assert!(entry.complete(Ok(
            serde_json::json!({ "sessionId": "fixture-same-session" })
        )));
        let delivery = pending
            .deliver(id, shutting_down_error)
            .expect("recorded setup is deliverable");
        bridge.answer_client_request(delivery);
    }

    let mut cancellations = 0;
    let mut refusals = 0;
    for _ in 0..3 {
        let frame = next_frame(&mut downstream.peer).await;
        match &frame {
            TransportFrame::Single(RawJsonRpcMessage::Notification(notification)) => {
                assert_eq!(&*notification.method, "session/cancel");
                cancellations += 1;
            }
            TransportFrame::Single(RawJsonRpcMessage::Response(RawJsonRpcResponse::Error {
                error,
                ..
            })) => {
                assert_eq!(error.code, -32603);
                let data = error.data.value().expect("refusal data");
                assert_eq!(
                    data["reason"],
                    serde_json::json!(PROXY_SHUTTING_DOWN_REASON)
                );
                refusals += 1;
            }
            other => panic!("unexpected setup-shutdown frame: {other:?}"),
        }
    }
    assert_eq!(
        cancellations, 1,
        "a repeated successful setup of the same session must not re-arm a cancel"
    );
    assert_eq!(refusals, 2);
    assert!(sessions.begin_cancellations(QUEUE_BATCH).is_empty());

    upstream.task.abort();
    downstream.task.abort();
}

struct DropSpy {
    name: &'static str,
    order: Arc<Mutex<Vec<&'static str>>>,
}

impl Drop for DropSpy {
    fn drop(&mut self) {
        self.order
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(self.name);
    }
}

#[test]
fn supervisor_releases_the_harness_driver_before_the_client_driver() {
    let order = Arc::new(Mutex::new(Vec::new()));
    release_drivers(
        DropSpy {
            name: "upstream",
            order: Arc::clone(&order),
        },
        DropSpy {
            name: "downstream",
            order: Arc::clone(&order),
        },
    );
    assert_eq!(
        *order.lock().expect("drop order"),
        vec!["downstream", "upstream"],
        "the owned harness group must be escalated before the upstream queues are destroyed"
    );
}
