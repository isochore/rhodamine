//! The start, the replacement, and the end of the parts of a node.

use super::messages::{ask, resolver};
use super::*;
use hickory_proto::rr::RecordType;
use hyper_util::service::TowerToHyperService;
use lattice::proto::{ConfigDelta, Granularity, NodeReport, PodState, pod_state::State, resource};
use lattice::proto::{ListPodsRequest, ListPodsResponse, ObserveRequest};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::sync::Arc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request as Call, Response as Reply, Status, Streaming};
use wire::maps::{FlowLabel, FlowLabelKey, TCP};
use wire::pod::{Connection, Subject, Task};

mod rpc {
    #![allow(clippy::all)]
    include!(concat!(env!("OUT_DIR"), "/server/laminar.v1alpha1.rs"));
}
use rpc::node_local_server::{NodeLocal, NodeLocalServer};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn large_bodies_and_disconnects() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    let (sender, mut errors) = mpsc::channel(1);
    serve(server.listen(80), move |request| {
        let sender = sender.clone();
        async move {
            let mut body = request.into_body();
            let mut digest = Sha256::new();
            while let Some(frame) = body.frame().await {
                match frame {
                    Ok(frame) => digest.update(frame.data_ref().unwrap()),
                    Err(_) => {
                        sender.send(()).await.unwrap();
                        break;
                    }
                }
            }
            Response::new(web::full(Bytes::copy_from_slice(&digest.finalize())))
        }
    });
    let part = Bytes::from(Vec::from_iter((0..1 << 20).map(|i: u32| (i % 251) as u8)));
    let upload = async |parts: usize| {
        let mut http = http1(client.dial(server.at(80)).unwrap()).await;
        let (sender, body) = channel();
        let request = Request::post("/")
            .header("host", "server.test")
            .body(body)
            .unwrap();
        let response = tokio::spawn(async move { http.send_request(request).await });
        for _ in 0..parts {
            sender.send(Frame::data(part.clone())).await.unwrap();
        }
        (sender, response)
    };
    let (sender, response) = upload(64).await;
    drop(sender);
    let digest = response
        .await
        .unwrap()
        .unwrap()
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    let want = (0..64)
        .fold(Sha256::new(), |digest, _| digest.chain_update(&part))
        .finalize();
    assert_eq!(digest, want[..]);

    let (_sender, response) = upload(2).await;
    response.abort();
    let failed = tokio::time::timeout(Duration::from_secs(5), errors.recv()).await;
    failed.expect("the application must see that the body is not complete");
    until_labels(&host, 0).await;
    let flows = host.node.maps().unwrap().flows.keys().unwrap();
    assert_eq!(flows, [], "each connection ended");
}

fn labels(host: &TestNode) -> usize {
    let maps = host.node.maps().unwrap();
    maps.flow_labels.keys().unwrap().len()
}

/// Waits until `count` labels are left, and no connection has a flow.
async fn until_labels(host: &TestNode, count: usize) {
    let maps = host.node.maps().unwrap();
    let connections = || {
        let keys = maps.flows.keys().unwrap().into_iter();
        keys.filter(|key| key.protocol == TCP).count()
    };
    let wait = async {
        while labels(host) != count || connections() > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let ended = tokio::time::timeout(Duration::from_secs(5), wait).await;
    assert!(ended.is_ok(), "{} labels are left", labels(host));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn process_cannot_connect_to_the_inbound_listener() {
    let host = TestNode::new().await;
    let app = host.pod("app", sandbox(1, vec![])).await;
    let netns = app
        .conf
        .lock()
        .unwrap()
        .netns_path
        .replace("ns/net", "net/tcp");
    let sockets = std::fs::read_to_string(netns).unwrap();
    let mut ports = sockets.lines().filter_map(|line| {
        let mut fields = line.split_whitespace().skip(1);
        let (local, _, state) = (fields.next()?, fields.next()?, fields.next()?);
        let port = local.strip_prefix("0100007F:").filter(|_| state == "0A")?;
        u16::from_str_radix(port, 16).ok()
    });
    let is_random = |port: &u16| ![15480, 15481].contains(port);
    let port = ports.find(is_random).unwrap();
    let to = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    assert!(is_reset(&app, to).await);
    let metrics = host.node.metrics.text();
    assert!(metrics.contains("laminar_wire_inbound_connections_total 0\n"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn connection_of_a_process_has_labels_until_it_ends() {
    let host = TestNode::new().await;
    let dns = host.internal("dns");
    resolver(&dns);
    let external = host.external("external");
    let set = node::policy(1, Granularity::Task, vec![target("0.0.0.0/0", 0)]);
    let client = host.pod("client", set).await;
    let echo = external.listen(80);

    let pod = host.node.store.read().unwrap().pods["pod/client"].clone();
    let all = pod.reserve(&host.node, host.node.pod_memory).unwrap();
    assert!(is_reset(&client, external.at(80)).await);
    until_labels(&host, 0).await;
    let refused = |count: usize| format!("laminar_wire_memory_refused_total {count}\n");
    assert!(host.node.metrics.text().contains(&refused(1)));
    let query = client.udp("dial", dns.at(53));
    query.send(b"no memory").await.unwrap();
    let wait = async {
        while !host.node.metrics.text().contains(&refused(2)) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let refused = tokio::time::timeout(Duration::from_secs(5), wait).await;
    assert!(refused.is_ok(), "the query uses no memory of the pod");
    drop((all, query));

    let other = host.pod("other", sandbox(2, only(&client))).await;
    let mut refused = other.dial(client.at(81)).unwrap();
    refused.write_all(b"\0").await.unwrap();
    assert!(closed(&mut refused).await, "the process has no listener");
    until_labels(&host, 0).await;

    // Data can be in a buffer after the end of its connection.
    let maps = host.node.maps().unwrap();
    let (cookie, direction, pad) = (u64::MAX, 0, 0);
    let key = FlowLabelKey {
        cookie,
        direction,
        pad,
    };
    let (label, cgroup_id) = (SECRET.into(), pod.cgroup_id);
    maps.flow_labels
        .set(&key, &FlowLabel { label, cgroup_id })
        .unwrap();
    let task = Arc::new(Task::new(None));
    drop(Connection::new(&host.node, &task, cookie, true));
    assert_eq!(labels(&host), 0);
    let label = Subject::new(pod, task).label(&host.node).unwrap();
    assert_eq!(label.with_epoch(0), SECRET);

    let query = client.udp("dial", dns.at(53));
    let name = "db.svc.cluster.local.";
    assert_eq!(ask(&query, name, RecordType::A).await.answers.len(), 1);
    assert_eq!(labels(&host), 2);
    let connect = async || open(client.dial(external.at(80)).unwrap(), &echo).await;
    let open = connect().await;
    assert_eq!(labels(&host), 4);
    drop(open);
    until_labels(&host, 2).await;

    // The next process of the proxy does this at its start.
    let (mut out, _outside) = connect().await;
    host.node.maps().unwrap().delete_old_labels().unwrap();
    assert_eq!(
        labels(&host),
        2,
        "a UDP socket can live longer than the proxy"
    );
    out.write_all(b"data").await.unwrap();
    assert!(closed(&mut out).await, "the label of the data is not known");
    assert_eq!(ask(&query, name, RecordType::A).await.answers.len(), 1);
    drop(query);
    until_labels(&host, 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn drain_waits_for_open_requests() {
    let host = TestNode::new().await;
    let external = host.external("external");
    let client = host
        .pod("client", sandbox(1, vec![target("0.0.0.0/0", 0)]))
        .await;
    let (sender, body) = channel();
    let body = std::sync::Mutex::new(Some(body));
    let body = Arc::new(body);
    serve(external.listen(80), move |_| {
        let body = body.lock().unwrap().take().unwrap();
        async { Response::new(body) }
    });
    let mut http = http1(client.dial(external.at(80)).unwrap()).await;
    let response = send(&mut http, get("/")).await;
    let echo = external.listen(81);
    let (mut open, _accepted) = open(client.dial(external.at(81)).unwrap(), &echo).await;

    let node = host.node.clone();
    let shutdown = tokio::spawn(async move { node.shutdown(Duration::from_secs(1)).await });
    host.node.drain.cancelled().await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        client.dial(external.at(80)).is_err(),
        "the listener is closed"
    );
    sender.send(Frame::data("late".into())).await.unwrap();
    drop(sender);
    assert_eq!(text(response).await, (StatusCode::OK, "late".into()));
    assert!(!shutdown.is_finished(), "a connection is open");
    shutdown.await.unwrap();
    assert!(closed(&mut open).await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn replaced_maps_keep_the_labels() {
    let host = TestNode::new().await;
    let server = host.pod("server", sandbox(1, vec![])).await;
    let client = host.pod("client", sandbox(2, only(&server))).await;
    serve(server.listen(80), |_| async {
        Response::new(web::full("ok"))
    });
    client.taint(PII);
    let echo = server.listen(81);
    let (mut open, _accepted) = open(client.dial(server.at(81)).unwrap(), &echo).await;
    let old = host.node.maps().unwrap();

    // The loader replaces all maps of the flows, as after a change of their format.
    std::fs::remove_file(host.node.pin_path.join("proxied")).unwrap();
    host.call(json!({"op": "reload", "MaxPods": 128}));
    let kind = std::io::ErrorKind::StaleNetworkFileHandle;
    assert_eq!(old.labels.get(client.slot).unwrap_err().kind(), kind);
    assert_eq!(
        old.labels
            .join(client.slot, SECRET, true)
            .unwrap_err()
            .kind(),
        kind
    );
    let new = Vec::from_iter((0..4).map(|_| {
        let node = host.node.clone();
        std::thread::spawn(move || node.maps().unwrap())
    }));
    for maps in new {
        assert_ne!(maps.join().unwrap().ids(), old.ids());
    }
    assert_eq!(client.label(), PII);
    assert!(closed(&mut open).await, "the new maps do not have the flow");

    client.taint(SECRET);
    let mut http = http1(client.dial(server.at(80)).unwrap()).await;
    assert_eq!(
        text(send(&mut http, get("/")).await).await.0,
        StatusCode::OK
    );
    assert_eq!(
        server.label(),
        SECRET.join(PII),
        "the new map steers to the listener"
    );
}

type Stream = (
    Streaming<NodeReport>,
    mpsc::Sender<Result<ConfigDelta, Status>>,
);

/// Gives each stream of the proxy to the test.
struct Agent(mpsc::Sender<Stream>);

#[tonic::async_trait]
impl NodeLocal for Agent {
    type AttachStream = ReceiverStream<Result<ConfigDelta, Status>>;
    type ObserveStream = ReceiverStream<Result<lattice::proto::Event, Status>>;

    async fn attach(
        &self,
        call: Call<Streaming<NodeReport>>,
    ) -> Result<Reply<Self::AttachStream>, Status> {
        let (sender, receiver) = mpsc::channel(8);
        self.0.send((call.into_inner(), sender)).await.unwrap();
        Ok(Reply::new(ReceiverStream::new(receiver)))
    }

    async fn observe(&self, _: Call<ObserveRequest>) -> Result<Reply<Self::ObserveStream>, Status> {
        Err(Status::unimplemented(""))
    }

    async fn list_pods(&self, _: Call<ListPodsRequest>) -> Result<Reply<ListPodsResponse>, Status> {
        Err(Status::unimplemented(""))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs root"]
async fn agent_stream_reconnects_and_keeps_the_state() {
    let host = TestNode::new().await;
    let client = host.pod("client", sandbox(1, vec![])).await;
    let (node, conf) = (host.node.clone(), client.conf.lock().unwrap().clone());
    let pod = node.store.read().unwrap().pods["pod/client"].clone();
    let socket = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("agent-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&socket);
    let (sender, mut streams) = mpsc::channel(1);
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let service = TowerToHyperService::new(NodeLocalServer::new(Agent(sender)));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let builder = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
            tokio::spawn(builder.serve_connection(TokioIo::new(stream), service.clone()));
        }
    });

    node.store.write().unwrap().current = false;
    // The channel of the test node has the reports, and the task sends them to the agent.
    let (own, other) = mpsc::channel(1);
    drop(own);
    let reports = std::mem::replace(&mut *host.reports.lock().await, other);
    let task = tokio::spawn(wire::config::run(node.clone(), socket.clone(), reports));
    let next = async |stream: &mut Streaming<NodeReport>| {
        tokio::time::timeout(Duration::from_secs(5), stream.message())
            .await
            .unwrap()
            .unwrap()
            .and_then(|r| r.report)
    };

    let mut keys = Vec::new();
    for round in 0..2 {
        let (mut reports, deltas) = streams.recv().await.unwrap();
        assert!(matches!(next(&mut reports).await, Some(Report::Hello(_))));
        let Some(Report::Keys(sent)) = next(&mut reports).await else {
            panic!("no keys")
        };
        let live = lattice::proto::PublicKey {
            node: node.name.clone(),
            ..sent.keys[0].clone()
        };
        keys.push(sent);
        assert!(node.store.read().unwrap().pods.contains_key("pod/client"));
        // The first snapshot has only one key, so other nodes cannot verify each envelope.
        assert_eq!(node.is_ready(), round == 0);
        assert!(!node.store.read().unwrap().current);

        // A snapshot without the pod releases it after its end.
        let resources: Vec<_> = {
            let name = format!("policy/{}", 1);
            let pod = resource::Kind::Pod(conf.clone());
            let set = resource::Kind::PolicySet(sandbox(1, vec![]));
            let all = [
                (name, set),
                ("pod/client".to_owned(), pod),
                ("key/live".to_owned(), resource::Kind::PublicKey(live)),
            ];
            all.into_iter()
                .take(if round == 0 { 3 } else { 1 })
                .collect()
        };
        let upserts = resources
            .into_iter()
            .map(|(name, kind)| lattice::proto::Resource {
                name,
                kind: Some(kind),
            })
            .collect();
        deltas
            .send(Ok(ConfigDelta {
                upserts,
                removed: Vec::new(),
                synced: true,
            }))
            .await
            .unwrap();
        let want = if round == 0 {
            State::Listening
        } else {
            State::Released
        };
        let state = loop {
            match next(&mut reports).await {
                Some(Report::PodState(state)) => break state,
                Some(_) => {}
                None => panic!("the stream ended"),
            }
        };
        let generation = if round == 0 { conf.generation } else { 0 };
        assert_eq!(
            state,
            PodState {
                name: "pod/client".into(),
                state: want.into(),
                generation
            }
        );

        if round == 1 {
            // The last reports arrive before the end of the process.
            let receipt = lattice::proto::Receipt {
                dsse_json: b"last".to_vec(),
            };
            assert!(node.report(&pod, Report::Receipt(receipt)));
            node.shutdown(Duration::from_secs(1)).await;
            assert!(
                matches!(next(&mut reports).await, Some(Report::Receipt(r)) if r.dsse_json == b"last")
            );
            assert!(next(&mut reports).await.is_none());
            drop(deltas);
            task.await.unwrap();
            break;
        }
    }
    assert_eq!(keys[0], keys[1]);
    std::fs::remove_file(socket).unwrap();
}
