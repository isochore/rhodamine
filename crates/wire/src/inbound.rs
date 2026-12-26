//! Connections to governed applications.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::HeaderValue;
use http::{Method, Request, Response, StatusCode};
use hyper::body::{Body as _, Incoming};
use hyper_util::rt::TokioIo;
use lattice::proto::{Granularity, Usage};
use lattice::{FLOW_HEADER, Label, encode_header, response_binding};
use sha2::{Digest, Sha256};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::declassify::{Operation, REQUEST_HEADER};
use crate::lease::{LEASE_HEADER, Lease};
use crate::maps::{Flow, FlowKey, TCP};
use crate::messages::{Envelopes, Messages};
use crate::node::{Description, Node};
use crate::outbound::{CONNECT_TIMEOUT, SHORT_SILENCE};
use crate::pod::{CONNECTION, Connection, Pod, Reservation, Subject, Task};
use crate::policy::Traffic;
use crate::relay::{
    Gate, Intake, Io, NotHttp, Protocol, Remote, Stream, Tracked, Watched, denied, first_bytes,
    no_tunnel, relay,
};
use crate::sync::{lock, read};
use crate::tls::Channel;
use crate::tunnel::{IDLE_MEMORY, SERVER_IDLE, Tunnel};
use crate::web::{self, BUSY, Body, Dial, INCOMPLETE, Problem, Server, Target, Upstream};
use crate::{cloudevents, jsonrpc, netns};

/// The time for the first bytes of a tunnel. TCP can send them two more times in it.
const TUNNEL_START: Duration = Duration::from_secs(3);
const FORWARDED_FOR: &str = "x-forwarded-for";

/// Accepts a connection that eBPF steered to the listener of a pod.
pub fn accept(
    node: &Arc<Node>,
    pod: &Arc<Pod>,
    mut stream: TcpStream,
    client: SocketAddr,
) -> io::Result<()> {
    let start = || {
        let local = stream.local_addr()?;
        if local.ip().is_loopback() {
            // The listener has this address. A connection to the address of the pod comes from eBPF.
            return Err(denied("a process connected directly to the listener"));
        }
        Ok((pod.admit(node)?, Inbound::new(node, pod, client, local)?))
    };
    let (mut permit, connection) = match start() {
        Ok(started) => started,
        Err(error) => {
            stream.abort();
            return Err(error);
        }
    };
    let pod = pod.clone();
    pod.clone().spawn(async move {
        if let Err(error) = connection.run(Box::new(stream), &mut permit).await {
            tracing::debug!(pod = pod.name, kind = ?error.kind(), "inbound connection ended with an error");
        }
    });
    Ok(())
}

/// A connection from a client to an application.
struct Inbound {
    node: Arc<Node>,
    subject: Subject,
    /// The process that serves the connection.
    task: Arc<Task>,
    /// The client.
    remote: Arc<Remote>,
    /// The address that the client connected to.
    local: SocketAddr,
    /// The workload at the other end of a tunnel.
    source: Option<String>,
    channel: Option<Arc<Channel>>,
}

/// Ends the lease of a request together with the response.
struct Ended(Arc<Lease>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl Inbound {
    fn new(
        node: &Arc<Node>,
        pod: &Arc<Pod>,
        client: SocketAddr,
        local: SocketAddr,
    ) -> io::Result<Self> {
        let remote = Arc::new(Remote::client(node, client, local)?);
        node.metrics.count(|m| &m.inbound_connections);
        let task = Arc::new(Task::new(None));
        Ok(Self {
            node: node.clone(),
            subject: Subject::new(pod.clone(), task.clone()),
            task,
            remote,
            local,
            source: None,
            channel: None,
        })
    }

    /// The node of the client, if the client is a governed pod.
    fn peer(&self) -> Option<String> {
        read(&self.node.store).peer(self.remote.address.ip())
    }

    async fn run(self, client: Io, permit: &mut Reservation) -> io::Result<()> {
        // The label of the client does not arrive without a tunnel.
        let refuse = || no_tunnel(&self.node, &self.subject.pod, self.remote.address);
        // A client in a tunnel speaks first, so a silent client has a plain protocol.
        let must_tunnel = self.peer().is_some();
        let wait = if must_tunnel {
            TUNNEL_START
        } else {
            SHORT_SILENCE
        };
        let dial = |_| async {
            match must_tunnel {
                true => Err(refuse()),
                false => self.dial(None).await.map(Some),
            }
        };
        let first = first_bytes(client, &mut None, wait, dial).await?;
        let mut client = first.client;
        if first.protocol == Protocol::Tunnel {
            return self.tunnel(client, permit).await;
        }
        // The address can become known during the wait.
        if must_tunnel || self.peer().is_some() {
            client.abort();
            return Err(refuse());
        }
        let (pod, remote) = (&self.subject.pod, self.remote.address);
        let client = Watched::without_tunnel(client, &self.node, pod, remote);
        self.serve(client, first.server, first.protocol == Protocol::Http)
            .await
    }

    /// Serves the connections that the proxy of the client sends in one tunnel, one after the other.
    async fn tunnel(self, client: Io, permit: &mut Reservation) -> io::Result<()> {
        let (node, pod) = (self.node.clone(), self.subject.pod.clone());
        let (address, local) = (self.remote.address, self.local);
        let accepted = timeout(CONNECT_TIMEOUT, async {
            let link = node.tls.accept(client).await?;
            // A new client can connect before its address arrives in the configuration.
            let known = read(&node.store).is_on(address.ip(), link.channel.node.clone());
            known.await;
            io::Result::Ok(link)
        });
        let mut link = accepted.await??;
        let mut connection = self;
        loop {
            let channel = link.channel.clone();
            let (back, next) = oneshot::channel();
            let mut tunnel = Tunnel::new(link, &node, &pod, &connection.remote, false, back);
            let hello = timeout(CONNECT_TIMEOUT, tunnel.peer()).await??;
            if connection.peer().as_ref() != Some(&channel.node) || !node.tls.knows(&channel) {
                return Err(denied("the key is not from the node of the client"));
            }
            tunnel.answer().await?;
            connection.source = Some(hello.source_workload_id);
            connection.channel = Some(channel);
            connection
                .serve(Box::new(tunnel), None, !hello.opaque)
                .await?;

            permit.resize(IDLE_MEMORY)?;
            let Ok(ended) = next.await else { return Ok(()) };
            let idle = timeout(SERVER_IDLE, ended.next());
            let Some(Ok(Ok(next))) = node.stop.run_until_cancelled(idle).await else {
                return Ok(());
            };
            permit.resize(CONNECTION)?;
            (link, connection) = (next, Self::new(&node, &pod, address, local)?);
        }
    }

    async fn serve(self, mut client: Io, server: Option<Io>, is_http: bool) -> io::Result<()> {
        if is_http {
            Arc::new(self).http(client).await;
            return Ok(());
        }
        let server = match server {
            Some(server) => Ok(server),
            None => self.dial(None).await,
        };
        match server {
            Ok(server) => {
                let about = Arc::new(self.remote.describe("tcp"));
                let (node, subject, remote) = (&self.node, &self.subject, &self.remote);
                let gate = Gate::new(node, subject, remote, Traffic::Opaque, &about);
                let intake = Intake::new(node, subject, remote, &about);
                let (node, pod) = (node.clone(), subject.pod.clone());
                let refuse = move || node.rejected(&pod, &about, "opaque_http");
                relay(server, NotHttp::boxed(client, refuse), gate, intake).await
            }
            Err(error) => {
                client.abort();
                Err(error)
            }
        }
    }

    /// Connects to the application, and cancels `closed` when the connection ends. The kernel selects
    /// the address of the pod as the source, and eBPF does not steer such a connection to this proxy.
    async fn dial(&self, closed: Option<&CancellationToken>) -> io::Result<Io> {
        let tracked = |connection, stream| -> Io {
            let closed = closed.map(|c| c.clone().drop_guard());
            Box::new(Tracked::new(connection, stream, closed))
        };
        let pod = &self.subject.pod;
        let netns = pod.netns()?;
        let socket = netns.client(self.local)?;
        let cookie = socket.cookie()?;
        if !pod.is_task_scope()? {
            let connection = Connection::new(&self.node, &self.task, cookie, false);
            let stream = netns::connect(socket, self.local).await?;
            return Ok(tracked(connection, stream));
        }
        let maps = self.node.maps()?;
        let flow = Flow {
            daddr: self.local.ip().into(),
            dport: self.local.port().to_be_bytes(),
            policy: pod.policy()?.id,
            cgroup_id: pod.cgroup_id,
            ..Default::default()
        };
        maps.mark(&socket, &flow)?;
        let connection = Connection::with_label(&self.node, &self.task, cookie, pod.cgroup_id)?;
        let stream = netns::connect(socket, self.local).await;
        if stream.is_err() {
            // The error can come before eBPF saw the connection.
            maps.delete_label_to(cookie)?;
        }
        let stream = stream?;
        let source = stream.local_addr()?;
        let key = FlowKey::new(netns.cookie, source, self.local.port(), TCP);
        // Without its flow, the data would have no label for the application.
        let found = maps.flows.get(&key)?.filter(|f| f.cookie == cookie);
        maps.labels.check()?;
        found.ok_or(io::ErrorKind::NotConnected)?;
        Ok(tracked(connection, stream))
    }

    async fn http(self: Arc<Self>, client: Io) {
        let (node, pod) = (self.node.clone(), self.subject.pod.clone());
        // The application closed its connection, or the node drains.
        let closed = self.remote.drain.child_token();
        let (this, token) = (self.clone(), closed.clone());
        let upstream = Arc::new(Upstream::new(node.clone(), pod.clone(), move |dial, _| {
            let (this, closed) = (this.clone(), token.clone());
            Box::pin(async move {
                Ok(Server {
                    io: this.dial(Some(&closed)).await?,
                    h2: dial.h2,
                    channel: None,
                    fresh: true,
                })
            })
        }));
        let handle = move |request: Request<Incoming>| {
            let (this, upstream) = (self.clone(), upstream.clone());
            async move { this.request(&upstream, request).await }
        };
        web::serve(&node, &pod, client, &closed, handle).await;
    }

    async fn request(
        &self,
        upstream: &Upstream,
        mut request: Request<Incoming>,
    ) -> Result<Response<Body>, Problem> {
        let (node, pod) = (&self.node, &self.subject.pod);
        let internal = |error| Problem::internal(pod, &error);
        node.metrics.count(|m| &m.requests);

        let version = request.version();
        let client = hyper::upgrade::on(&mut request);
        let (mut head, body) = request.into_parts();
        let target = Target::new(&mut head)?;
        let [flow] = web::take_reserved(&mut head.headers, [FLOW_HEADER]);
        let relayed =
            web::end_connection_headers(&mut head.headers) || head.method == Method::CONNECT;
        let about = Arc::new(Description {
            method: head.method.to_string(),
            path: head.uri.path().to_owned(),
            ..self.remote.describe("http")
        });

        let granularity = pod.granularity(&*pod.policy().map_err(internal)?);
        let lease = if granularity == Granularity::Lease {
            Some(pod.leases.start(&read(&node.store)).map_err(internal)?)
        } else {
            None
        };
        let ended = lease.clone().map(Ended);
        let subject = self.subject.with_lease(lease.clone());
        let mut intake = Intake::new(node, &subject, &self.remote, &about);
        intake.chunk().map_err(internal)?;
        let mut envelopes = Envelopes::new(Usage::Live, target.binding(), self.channel.clone());
        let mut envelope = match &flow {
            Some(value) => Some(
                envelopes
                    .header(&mut intake, value.as_bytes())
                    .map_err(|e| BAD_ENVELOPE.or_cause(e))?,
            ),
            // The proxy of the client adds an envelope to each request.
            None if self.source.is_some() => {
                node.rejected(pod, &about, lattice::VerifyError::Malformed.as_str());
                return Err(BAD_ENVELOPE);
            }
            None => None,
        };

        // A request with a body in memory: an MCP or A2A call, an event, or the input of a declassifier.
        let is_declassifier = self.source.is_some() && !relayed && {
            let conf = pod.conf();
            conf.attested && !conf.binding.is_empty()
        };
        let is_empty = body.is_end_stream();
        let is_event = cloudevents::is_event(&head.headers);
        let is_rpc = !is_event && head.method == Method::POST && web::is_json(&head.headers);
        let body = if is_empty {
            Ok(Bytes::new())
        } else if is_event || is_rpc || is_declassifier {
            web::collect(node, pod, web::stream(body))
                .await
                .map_err(|_| INCOMPLETE)?
        } else {
            Err(web::stream(body))
        };
        if body.is_ok() {
            // The label can become higher during the body.
            intake.chunk().map_err(internal)?;
        }
        let mut has_calls = false;
        let mut input = None;
        let body = match body {
            Ok(mut data) => {
                let refused = |e: anyhow::Error| BAD_ENVELOPE.or_cause(e);
                let mut new = None;
                if is_event {
                    let shared = Arc::new(Mutex::new(intake));
                    let hooks = Messages::new(
                        Gate::new(node, &subject, &self.remote, Traffic::Other, &about),
                        shared.clone(),
                    );
                    new = web::parse(&data, || {
                        cloudevents::detach(&mut head.headers, &data, &hooks)
                    })
                    .map_err(refused)?;
                    intake = lock(&shared).clone();
                } else if is_rpc && !data.is_empty() {
                    let (rest, found) =
                        web::parse(&data, || jsonrpc::detach(&data)).map_err(refused)?;
                    has_calls = !found.is_empty();
                    let first = envelopes
                        .body(&mut intake, &found)
                        .map_err(|e| BAD_ENVELOPE.or_cause(e))?;
                    envelope = envelope.or(first);
                    new = Some(rest);
                }
                if let Some(new) = new {
                    data = web::held(node, pod, new).map_err(|_| BUSY)?;
                }
                if !is_empty {
                    web::set_length(&mut head.headers, data.len());
                }
                input = is_declassifier.then(|| Sha256::digest(&data).into());
                web::full(data)
            }
            // The envelope in the body has not been read, and only the header has the label.
            Err(_) if (is_event || is_rpc) && envelope.is_none() => {
                return Err(Problem::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "the message is too large for its label",
                ));
            }
            Err(stream) => {
                let mut intake = intake.clone();
                web::checked(stream, move || intake.chunk())
            }
        };

        if let Some(lease) = &lease {
            let value = HeaderValue::from_str(&lease.header()).map_err(|_| BAD_ENVELOPE)?;
            head.headers.insert(LEASE_HEADER, value);
        }
        if let Ok(address) =
            HeaderValue::from_str(&self.remote.address.ip().to_canonical().to_string())
        {
            // The application must not read a value of the client after this one.
            web::remove_headers(&mut head.headers, |name| {
                name != FORWARDED_FOR && lattice::same_header(name, FORWARDED_FOR)
            });
            head.headers.append(FORWARDED_FOR, address);
        }
        let dial = Dial {
            h2: version == http::Version::HTTP_2,
            ..Default::default()
        };
        let gateway = |error| Problem::gateway(pod, &error);
        let connection = upstream
            .prepare(&dial, &mut |_| Ok(Label::BOTTOM))
            .await
            .map_err(gateway)?;
        let request = Request::from_parts(head, body);
        let (mut response, _) = upstream
            .send(&dial, connection, request, None, &mut |_| Ok(Label::BOTTOM))
            .await
            .map_err(gateway)?;

        let server = hyper::upgrade::on(&mut response);
        let (mut head, body) = response.into_parts();
        head.version = version;
        let [wanted] = web::take_reserved(&mut head.headers, [REQUEST_HEADER]);
        web::end_connection_headers(&mut head.headers);
        let switched = head.status == StatusCode::SWITCHING_PROTOCOLS
            || head.status.is_success() && target.method == Method::CONNECT;
        let traffic = if switched {
            Traffic::Opaque
        } else {
            Traffic::Other
        };
        let mut gate = Gate::new(node, &subject, &self.remote, traffic, &about);
        gate.set_framed(self.source.is_some());

        let nonce = envelope
            .as_ref()
            .and_then(|e| <[u8; 16]>::try_from(&*e.nonce).ok());
        let input = input.filter(|_| head.status.is_success());
        // An event broker stores the events in an answer. The receipt of a declassifier has the digest
        // of its output, so that output does not change.
        let is_event = input.is_none()
            && read(&node.store).is_internal(self.remote.address)
            && cloudevents::is_event(&head.headers);
        let is_changed = input.is_some() || is_event || has_calls && web::is_json(&head.headers);
        let body = if is_changed && !switched {
            web::collect(node, pod, body).await.map_err(|_| BAD_REPLY)?
        } else {
            Err(body)
        };
        // The label is not older than the data in memory.
        let mut label = gate.label().map_err(internal)?;
        if let (Some(input_sha256), Ok(data), Some(source)) = (input, &body, &self.source) {
            let source_workload_id = envelope.as_ref().map_or(source, |e| &e.source_workload_id);
            let operation = Operation {
                source_workload_id,
                input_sha256,
                input_label: intake.received,
                wanted,
                output: data,
            };
            if let Some(output) = operation.attest(node, pod, &about).map_err(internal)? {
                label = output;
            }
        }
        if let Some(violation) = gate.check(label).map_err(internal)? {
            return Err(Problem::denied(&violation));
        }
        let mut body = body;
        if is_event && !switched {
            let Ok(data) = &body else {
                return Err(BAD_REPLY);
            };
            let mut gate = gate.clone();
            gate.sent = Some(label);
            let hooks = Messages::new(gate, Arc::new(Mutex::new(intake.clone())));
            let new = web::parse(data, || {
                cloudevents::attach(&mut head.headers, data, &hooks)
            });
            if let Some(new) = new.map_err(|_| BAD_REPLY)? {
                web::set_length(&mut head.headers, new.len());
                body = Ok(web::held(node, pod, new).map_err(|_| BUSY)?);
            }
        }
        if let Some(nonce) = nonce {
            let (binding, channel) = (response_binding(&nonce), self.channel.as_deref());
            let envelope = node
                .sign(pod, Usage::Response, label, binding, channel)
                .map_err(internal)?;
            let text = encode_header(&envelope);
            // The output of a declassifier goes to the sink, and the receipt has its digest.
            if has_calls
                && input.is_none()
                && web::is_json(&head.headers)
                && let Ok(data) = &body
                && !data.is_empty()
                && let Some(new) = web::parse(data, || jsonrpc::attach(data, || Ok(text.clone())))
                    .map_err(|_| BAD_REPLY)?
            {
                web::set_length(&mut head.headers, new.len());
                body = Ok(web::held(node, pod, new).map_err(|_| BUSY)?);
            }
            web::set_envelope(&mut head.headers, text).map_err(internal)?;
            gate.sent = Some(label);
        } else {
            self.remote.send.raise(&read(&node.store), label);
        }
        if switched {
            // The first reservation ends with the HTTP connection.
            let permit = pod.admit(node).map_err(internal)?;
            pod.spawn(async move {
                // The body keeps the connection to the server.
                let _hold = (permit, body);
                if let Ok((network, app)) = tokio::try_join!(client, server) {
                    let (app, network) =
                        (Box::new(TokioIo::new(app)), Box::new(TokioIo::new(network)));
                    drop(relay(app, network, gate, intake).await);
                }
                drop(ended);
            });
            return Ok(Response::from_parts(head, web::full(Bytes::new())));
        }
        let body = match body {
            Ok(data) => web::full(data),
            Err(stream) => web::checked(stream, move || {
                let _lease = &ended;
                gate.chunk()
            }),
        };
        Ok(Response::from_parts(head, body))
    }
}

const BAD_ENVELOPE: Problem = Problem::new(
    StatusCode::FORBIDDEN,
    "the label of the request is not valid",
);
const BAD_REPLY: Problem = Problem::new(
    StatusCode::BAD_GATEWAY,
    "the response of the application is not valid",
);
