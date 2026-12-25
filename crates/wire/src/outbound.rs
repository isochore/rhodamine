//! Connections from governed applications.

use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Method, Request, Response, StatusCode, header, request};
use hyper::body::{Body as _, Incoming};
use hyper_util::rt::TokioIo;
use lattice::proto::{self, TlsMode, Usage};
use lattice::{FLOW_HEADER, Label, encode_header, response_binding};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::time::{sleep, timeout};
use tokio_rustls::{TlsAcceptor, rustls};

use crate::config::Route;
use crate::credential;
use crate::keys::random;
use crate::lease::LEASE_HEADER;
use crate::maps::TCP;
use crate::messages::{Envelopes, EventStream, Messages};
use crate::node::{Description, Node};
use crate::pod::{Connection, Pod, Subject, Task};
use crate::policy::{Json, Policy, Traffic, Violation};
use crate::relay::{
    Early, Gate, Guarded, Intake, Io, Prefixed, Protocol, Remote, Stream, Tracked, Watched, denied,
    first_bytes, relay, supervise,
};
use crate::sync::{lock, read};
use crate::tls::Channel;
use crate::tunnel::{Link, Tunnel, keep};
use crate::web::{
    self, BUSY, Body, DECLASSIFIER_HEADER, Dial, INCOMPLETE, Problem, Security, Server, Start,
    Target, Upstream,
};
use crate::{cloudevents, declassify, jsonrpc, kafka, nats, tls};

/// The time that an HTTP client has to speak after its server failed or sent data.
pub const SILENCE: Duration = Duration::from_millis(500);
/// The time that a client has to speak before the proxy opens a connection that is only for a server
/// that speaks first.
pub const SHORT_SILENCE: Duration = Duration::from_millis(10);
/// The limit for a TCP connection and its TLS handshake.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_ATTEMPTS: usize = 3;
/// The first wait and the last one for a node that does not know the address of a new client.
const NEW_CLIENT: [Duration; 2] = [Duration::from_millis(100), Duration::from_millis(1600)];

/// Accepts a connection from an application. Without `owner`, the flow gives the pod.
pub fn accept(node: &Arc<Node>, owner: Option<&Arc<Pod>>, mut stream: TcpStream) -> io::Result<()> {
    let start = || {
        let (pod, flow) = node.accepted(owner, &stream)?;
        let task = Arc::new(Task::new(None));
        let connection = Connection::new(node, &task, flow.cookie, true);
        let to = SocketAddr::new(flow.daddr.into(), u16::from_be_bytes(flow.dport));
        let remote = Remote::new(node, to, TCP, Some(&flow))?;
        let permit = pod.admit(node)?;
        let subject = Subject::new(pod, task);
        let outbound = Outbound::new(node.clone(), subject, remote);
        Ok((outbound, connection, permit))
    };
    let (outbound, connection, permit) = match start() {
        Ok(started) => started,
        Err(error) => {
            stream.abort();
            return Err(error);
        }
    };
    node.metrics.count(|m| &m.outbound_connections);
    let pod = outbound.subject.pod.clone();
    pod.clone().spawn(async move {
        let _permit = permit;
        let stream = Box::new(Tracked::new(connection, stream, None));
        if let Err(error) = Arc::new(outbound).run(stream).await {
            tracing::debug!(pod = pod.name, kind = ?error.kind(), "outbound connection ended with an error");
        }
    });
    Ok(())
}

/// The destination of a connection, and the subject that opened it.
pub struct Outbound {
    node: Arc<Node>,
    pub subject: Subject,
    pub remote: Arc<Remote>,
    early: Mutex<Option<Early>>,
}

/// A request in the proxy. The body is in memory if a guard or an adapter must read it.
struct Message {
    head: request::Parts,
    body: Result<Bytes, Body>,
}

impl Outbound {
    /// Makes the state for a new destination.
    pub fn new(node: Arc<Node>, subject: Subject, remote: Remote) -> Self {
        Self {
            node,
            subject,
            remote: Arc::new(remote),
            early: Mutex::default(),
        }
    }

    /// Makes the checks for data to the destination.
    pub fn gate(&self, traffic: Traffic, about: &Arc<Description>) -> Gate {
        Gate::new(&self.node, &self.subject, &self.remote, traffic, about)
    }

    async fn run(self: Arc<Self>, mut app: Io) -> io::Result<()> {
        let rules = self.remote.rules(&self.node, &self.subject.pod.policy()?)?;
        let mut dial = Dial {
            opaque: true,
            ..Default::default()
        };
        if rules.protocol() == proto::Protocol::Nats {
            return self.broker(app, proto::Protocol::Nats, dial).await;
        }
        let mut early = self.begin().ok();
        loop {
            let speak = |late| self.speak(&dial, late);
            let first = first_bytes(app, &mut early, SHORT_SILENCE, speak).await?;
            if early.is_some() {
                *lock(&self.early) = early.take();
            }
            // A client can be silent for a long time.
            let rules = self.remote.rules(&self.node, &self.subject.pod.policy()?)?;
            match first.protocol {
                Protocol::Tls if dial.tls().is_none() && rules.has_tls(TlsMode::Intercept) => {
                    let (io, name) =
                        timeout(CONNECT_TIMEOUT, self.intercept(first.client)).await??;
                    (app, dial.security) = (io, Security::Proxy(name));
                }
                Protocol::Http | Protocol::Opaque if rules.protocol() == proto::Protocol::Kafka => {
                    let broker = self.broker(first.client, proto::Protocol::Kafka, dial);
                    return broker.await;
                }
                Protocol::Http => {
                    self.http(first.client, dial.security).await;
                    return Ok(());
                }
                protocol => {
                    if protocol == Protocol::Tls && dial.security == Security::Plain {
                        dial.security = Security::Client;
                    }
                    return self.opaque(first.client, first.server, dial).await;
                }
            }
        }
    }

    /// Makes the connection that starts before the client speaks. Fails if the server is a governed pod,
    /// or if the rules for opaque traffic stop it. The rules for other traffic are not stricter.
    fn begin(&self) -> io::Result<Early> {
        let (node, pod) = (self.node.clone(), self.subject.pod.clone());
        let position = usize::from_ne_bytes(random()?);
        let routes = read(&node.store).route(self.remote.address, position, 1);
        let server = routes.first().filter(|r| r.node.is_none());
        let to = server.ok_or(io::ErrorKind::HostUnreachable)?.address;
        self.remote.add_endpoint(to);
        self.remote.permit_plain(&node, &pod)?;
        let about = Arc::new(self.remote.describe("tcp"));
        let mut gate = self.gate(Traffic::Opaque, &about);
        gate.accept(gate.label()?)?;
        let opening = async move { reach(&node, &pod, to).await };
        Ok(Early::new(to, position, Box::pin(opening)))
    }

    /// Opens the server side for a silent client, if the rules for opaque traffic permit it. If they do
    /// not, a client that is not `late` can still send HTTP, so this is then an error without an event.
    async fn speak(&self, dial: &Dial, late: bool) -> io::Result<Option<Io>> {
        let about = Arc::new(self.remote.describe("tcp"));
        let mut gate = self.gate(Traffic::Opaque, &about);
        let policy = self.subject.pod.policy()?;
        let needs_tls = dial.security == Security::Plain
            && self
                .remote
                .rules(&self.node, &policy)?
                .has_tls(TlsMode::Originate);
        if needs_tls {
            return Ok(None);
        }
        if !late {
            let start = &mut |_| gate.accept(gate.label()?);
            return Ok(Some(self.dial(dial, start).await?.io));
        }
        if gate.check(gate.label()?)?.is_some() {
            return Ok(None);
        }
        self.open(dial, &mut gate).await.map(Some)
    }

    /// Opens a connection whose protocol is not HTTP, if `gate` permits each endpoint.
    pub async fn open(&self, dial: &Dial, gate: &mut Gate) -> io::Result<Io> {
        let server = self.dial(dial, &mut |_| gate.permit()).await?;
        Ok(server.io)
    }

    /// Opens a connection to an endpoint of the destination. `start` checks the rules of the
    /// endpoint before it gets data, and the name in a TLS handshake is data too. The tunnel thus has
    /// the label before the handshake.
    ///
    /// The kernel of a different node gives the connection of a governed pod to the proxy only if it
    /// knows the address of the pod. For a new pod, the application gets the first message of TLS.
    pub async fn dial(&self, dial: &Dial, start: Start<'_>) -> io::Result<Server> {
        let mut early = lock(&self.early).take();
        let [mut wait, last] = NEW_CLIENT;
        loop {
            let position = match early.as_ref().and_then(|e| e.endpoint) {
                Some((_, position)) => position,
                None => usize::from_ne_bytes(random()?),
            };
            let routes = read(&self.node.store).route(self.remote.address, position, MAX_ATTEMPTS);
            let mut result = Err(io::ErrorKind::HostUnreachable.into());
            let mut is_new = false;
            for route in &routes {
                self.remote.add_endpoint(route.address);
                let label = start(route.node.is_some())?;
                if route.node.is_some() && dial.tls().is_some() {
                    self.remote.send.raise(&read(&self.node.store), label);
                }
                let early = early.take().filter(|e| {
                    route.node.is_none() && e.endpoint.is_some_and(|(to, _)| to == route.address)
                });
                let attempt = timeout(CONNECT_TIMEOUT, self.connect(route, early, dial)).await;
                result = attempt.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
                match &result {
                    Ok(_) => return result,
                    Err(error) => is_new = error.get_ref().is_some_and(|e| e.is::<NoProxy>()),
                }
            }
            if !is_new || wait > last {
                return result;
            }
            sleep(wait).await;
            wait *= 2;
        }
    }

    async fn connect(
        &self,
        route: &Route,
        early: Option<Early>,
        dial: &Dial,
    ) -> io::Result<Server> {
        let fresh = early.is_none();
        let pod = &self.subject.pod;
        match dial.security {
            Security::Plain => self.remote.permit_plain(&self.node, pod)?,
            Security::Tunnel(_) if route.node.is_none() => {
                return Err(denied("the destination is not a governed pod"));
            }
            _ => {}
        }
        let (io, channel): (Io, _) = match &route.node {
            None => {
                let io = match early {
                    Some(early) => early.open().await?,
                    None => reach(&self.node, pod, route.address).await?,
                };
                (io, None)
            }
            Some(name) => {
                let opaque = dial.opaque || dial.tls().is_some();
                let (mut tunnel, channel) = self.tunnel(route, name, opaque).await?;
                let expected = match &dial.security {
                    Security::Tunnel(expected) => Some(expected),
                    _ => None,
                };
                // The server can speak first, and it opens its connection after `HELLO`.
                if dial.opaque || expected.is_some() {
                    tunnel.greet().await?;
                }
                if let Some(expected) = expected
                    && tunnel.peer().await?.source_workload_id != *expected
                {
                    // The address is that of a Service, and it does not prove who the endpoint is.
                    self.node
                        .rejected(pod, &self.remote.describe("http"), "wrong_workload");
                    return Err(denied("the server is a different workload"));
                }
                (Box::new(tunnel), Some(channel))
            }
        };
        let (io, h2) = match &dial.security {
            Security::Proxy(name) => {
                let started = self.node.tls.originate(io, name, dial).await;
                started.inspect_err(|error| {
                    if let Some(reason) = tls::untrusted(error) {
                        let address = route.address;
                        tracing::warn!(pod = pod.name, %address, reason, "the certificate of the server is not trusted");
                    }
                })?
            }
            Security::Plain => (
                Watched::without_tls(io, &self.node, pod, &self.remote),
                dial.h2,
            ),
            Security::Client | Security::Tunnel(_) => (io, dial.h2),
        };
        Ok(Server {
            io,
            h2,
            channel,
            fresh,
        })
    }

    /// Starts a connection in a tunnel that waits, or in a new one.
    async fn tunnel(
        &self,
        route: &Route,
        node: &str,
        opaque: bool,
    ) -> io::Result<(Tunnel, Arc<Channel>)> {
        let (pod, to) = (&self.subject.pod, route.address);
        let start = |link: Link| {
            let channel = link.channel.clone();
            let (back, next) = oneshot::channel();
            pod.spawn(keep(self.node.clone(), pod.clone(), to, next));
            let tunnel = Tunnel::new(link, &self.node, pod, &self.remote, opaque, back);
            (tunnel, channel)
        };
        if let Some((link, is_recent)) = pod.links.take(&self.node, route) {
            let (mut tunnel, channel) = start(link);
            if is_recent || tunnel.is_answered().await {
                return Ok((tunnel, channel));
            }
        }
        let stream = pod.netns()?.connect(to).await?;
        let link = self.node.tls.connect(stream, to.ip(), node).await;
        Ok(start(link.map_err(NoProxy::find)?))
    }

    async fn intercept(&self, app: Io) -> io::Result<(Io, String)> {
        let address = self.remote.address.ip();
        let store = read(&self.node.store).interception.clone();
        let store = store.ok_or_else(|| io::Error::other("there is no interception CA"))?;
        let config = store
            .server_config(address)
            .map_err(|_| io::Error::other("no certificate for the interception"))?;
        let stream = TlsAcceptor::from(Arc::new(config)).accept(app).await?;
        let name = stream
            .get_ref()
            .1
            .server_name()
            .map_or_else(|| address.to_string(), str::to_owned);
        Ok((Box::new(stream), name))
    }

    async fn opaque(&self, mut app: Io, server: Option<Io>, dial: Dial) -> io::Result<()> {
        let about = Arc::new(self.remote.describe("tcp"));
        let mut gate = self.gate(Traffic::Opaque, &about);
        let network = match server {
            Some(server) => server,
            None => {
                let server = self.open(&dial, &mut gate).await;
                server.inspect_err(|_| app.abort())?
            }
        };
        let intake = Intake::new(&self.node, &self.subject, &self.remote, &about);
        relay(app, network, gate, intake).await
    }

    async fn broker(&self, mut app: Io, protocol: proto::Protocol, dial: Dial) -> io::Result<()> {
        let about = Arc::new(self.remote.describe(match protocol {
            proto::Protocol::Kafka => "kafka",
            _ => "nats",
        }));
        let mut gate = self.gate(Traffic::Other, &about);
        let server = self.open(&dial, &mut gate).await;
        let mut server = server.inspect_err(|_| app.abort())?;
        let intake = Intake::new(&self.node, &self.subject, &self.remote, &about);
        let hooks = Messages::new(gate.clone(), Arc::new(Mutex::new(intake.clone())));
        let mut app = Guarded::new(app, gate.clone(), intake);
        let copy = async {
            match protocol {
                proto::Protocol::Kafka => kafka::proxy(&mut app, &mut server, &hooks).await,
                _ => nats::proxy(&mut app, &mut server, &hooks).await,
            }
        };
        let Err(error) = supervise(&gate, copy).await else {
            return Ok(());
        };
        match error.downcast::<nats::Opaque>() {
            Ok(opaque) => {
                let app = Prefixed::boxed(opaque.client, app.into_inner());
                self.opaque(app, Some(server), dial).await
            }
            Err(error) => {
                app.abort();
                server.abort();
                Err(io::Error::other(error))
            }
        }
    }

    /// Serves the requests of a connection. `security` has the upstream host if the client started TLS.
    async fn http(self: Arc<Self>, app: Io, security: Security) {
        let (node, pod) = (self.node.clone(), self.subject.pod.clone());
        let drain = self.remote.drain.clone();
        let this = self.clone();
        let upstream = Upstream::new(node.clone(), pod.clone(), move |dial, start| {
            let this = this.clone();
            Box::pin(async move { this.dial(dial, start).await })
        });
        let upstream = Arc::new(upstream);
        let handle = move |request: Request<Incoming>| {
            let (this, upstream, security) = (self.clone(), upstream.clone(), security.clone());
            async move { this.request(&upstream, security, request).await }
        };
        web::serve(&node, &pod, app, &drain, handle).await;
    }

    async fn request(
        &self,
        upstream: &Upstream,
        security: Security,
        mut request: Request<Incoming>,
    ) -> Result<Response<Body>, Problem> {
        let (node, pod) = (&self.node, &self.subject.pod);
        let internal = |error| Problem::internal(pod, &error);
        node.metrics.count(|m| &m.requests);

        let version = request.version();
        let client = hyper::upgrade::on(&mut request);
        let (mut head, body) = request.into_parts();
        let target = Target::new(&mut head)?;
        let [lease] = web::take_reserved(&mut head.headers, [LEASE_HEADER]);
        // A declassifier does not get this header, or the spaces that HTTP/1.1 removes from a value.
        web::remove_headers(&mut head.headers, |name| {
            lattice::same_header(name, cloudevents::HEADER)
        });
        for value in head.headers.values_mut() {
            let text = value.as_bytes().trim_ascii();
            if text.len() < value.len() {
                *value = HeaderValue::from_bytes(text).map_err(|_| BAD_MESSAGE)?;
            }
        }
        let relayed =
            web::end_connection_headers(&mut head.headers) || head.method == Method::CONNECT;
        let subject = self
            .subject
            .with_lease(lease.and_then(|id| pod.leases.find(id.as_bytes())));

        let policy = pod.policy().map_err(internal)?;
        let rules = self.remote.rules(node, &policy).map_err(internal)?;
        let dial = Dial {
            opaque: false,
            h2: version == http::Version::HTTP_2,
            security: match security {
                Security::Plain if rules.has_tls(TlsMode::Originate) => {
                    Security::Proxy(target.host().ok_or(NO_HOST)?)
                }
                security => security,
            },
        };
        let mut authorized = None;
        if policy.has_credentials {
            let found = self.host(&policy, &dial, &target, &head, relayed);
            if let Some(name) = found.map_err(internal)?
                && let Some(credential) = read(&node.store).credential(&rules, &name)?
            {
                // A declassifier does not get the credentials of the application.
                credential.remove(&mut head.headers);
                authorized = Some(Arc::<str>::from(name));
            }
        }
        let in_cluster = read(&node.store).is_internal(self.remote.address);
        let mut json_fields = rules.json_fields();
        if in_cluster {
            // The endpoint of a Service can have more rules.
            let more = policy
                .json_fields
                .iter()
                .filter(|f| !json_fields.contains(f));
            json_fields.extend(more.cloned().collect::<Vec<_>>());
        }
        let is_empty = body.is_end_stream();
        let kind = |head: &request::Parts| {
            let is_event = in_cluster && cloudevents::is_event(&head.headers);
            let is_rpc = !is_event && head.method == Method::POST && web::is_json(&head.headers);
            (is_event, is_rpc)
        };
        let has_json = |head: &request::Parts| {
            !json_fields.is_empty() && lattice::is_json(web::pairs(&head.headers))
        };
        let (is_event, is_rpc) = kind(&head);
        let is_read = is_event || is_rpc && (in_cluster || rules.has_tools()) || has_json(&head);
        let body = if is_empty {
            Ok(Bytes::new())
        } else if is_read {
            web::collect(node, pod, web::stream(body))
                .await
                .map_err(|_| INCOMPLETE)?
        } else {
            Err(web::stream(body))
        };
        if is_event && body.is_err() {
            return Err(Problem::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the event is too large for its label",
            ));
        }
        let traffic = |Message { head, body }: &Message| {
            let headers = || web::pairs(&head.headers);
            let tools = match body {
                Ok(data) if data.is_empty() => Some(Vec::new()),
                Ok(data) if kind(head).1 => {
                    web::parse(data, || lattice::mcp_tools(headers(), data))
                }
                _ => None,
            };
            let mut json = Json::new(if has_json(head) { &json_fields } else { &[] });
            match body {
                Ok(data) if data.is_empty() => json = Json::Empty,
                Ok(data) => {
                    web::parse(data, || json.read(Some(data)));
                    json.read(None);
                }
                // The gate reads each part before the server gets it.
                Err(_) => {}
            }
            match (relayed, authorized.clone()) {
                (true, Some(host)) => Traffic::WebSocket { host },
                (true, None) => Traffic::Opaque,
                (false, host) => {
                    let methods =
                        lattice::request_methods(head.method.as_str().as_bytes(), headers());
                    Traffic::Http {
                        host,
                        methods,
                        tools,
                        json,
                    }
                }
            }
        };
        let mut about = Description {
            method: head.method.to_string(),
            path: head.uri.path().to_owned(),
            ..self.remote.describe("http")
        };
        // The agent hides a name without a dot, because the name can have data of the pod.
        let host = target.host().unwrap_or_default();
        if host.trim_end_matches('.').contains('.') {
            about.destination.clone_from(&target.authority);
        }
        let about = Arc::new(about);
        let mut message = Message { head, body };
        let mut gate = Gate::new(node, &subject, &self.remote, traffic(&message), &about);
        let mut intake = Intake::new(node, &subject, &self.remote, &about);

        let declassified = self
            .admit(&mut gate, &mut message, &target, relayed)
            .await?;
        if declassified.is_some() {
            // The output can call different tools.
            gate = Gate::new(node, &subject, &self.remote, traffic(&message), &about);
        }
        let (is_event, is_rpc) = kind(&message.head);
        let label = |gate: &Gate| declassified.map_or_else(|| gate.label(), Ok);
        let mut first = gate.clone();
        let mut start = |_| first.accept(label(&first)?);
        let connection = upstream.prepare(&dial, &mut start).await;
        // The endpoint can have more rules, and the label can be higher after the wait.
        let label = label(&gate).map_err(internal)?;
        if let Some(violation) = gate.check(label).map_err(internal)? {
            return Err(Problem::denied(&violation));
        }
        let connection = connection.map_err(|e| Problem::gateway(pod, &e))?;
        let credential = match &authorized {
            Some(host) => {
                let policy = pod.policy().map_err(internal)?;
                let rules = self.remote.rules(node, &policy).map_err(internal)?;
                let selected = read(&node.store).credential(&rules, host)?;
                Some(selected.ok_or(NO_CREDENTIAL)?)
            }
            None => None,
        };

        let mut live = None;
        let mut has_calls = false;
        let Message { mut head, mut body } = message;
        if in_cluster {
            let envelope = node
                .envelope(
                    pod,
                    Usage::Live,
                    label,
                    target.binding(),
                    Some(self.remote.address),
                )
                .map_err(internal)?;
            gate.sent = Some(label);
            if dial.tls().is_some() {
                // The proxy of the destination sees an opaque stream, so it does not find the header.
                self.remote.send.raise(&read(&node.store), label);
            }
            if let Ok(data) = &body {
                let new = web::parse(data, || {
                    if is_event {
                        let hooks =
                            Messages::new(gate.clone(), Arc::new(Mutex::new(intake.clone())));
                        cloudevents::attach(&mut head.headers, data, &hooks)
                    } else if is_rpc && !data.is_empty() {
                        // A gateway can send the body to a server without a change. That server must not
                        // get an envelope that is valid for the gateway.
                        jsonrpc::attach(data, || {
                            Ok(encode_header(&node.sign_copy(envelope.clone())?))
                        })
                    } else {
                        Ok(None)
                    }
                });
                if let Some(new) = new.map_err(|e| BAD_MESSAGE.or_cause(e))? {
                    has_calls = is_rpc;
                    body = Ok(web::held(node, pod, new).map_err(|_| BUSY)?);
                }
            }
            live = Some(envelope);
        }
        let nonce = live
            .as_ref()
            .and_then(|e| <[u8; 16]>::try_from(&*e.nonce).ok());
        let body = match body {
            Ok(data) => {
                if !is_empty || declassified.is_some() {
                    web::set_length(&mut head.headers, data.len());
                }
                web::full(data)
            }
            Err(stream) => {
                let mut gate = gate.clone();
                if has_json(&head) {
                    let read = move |part: Option<&[u8]>| {
                        web::parse(part.unwrap_or_default(), || gate.read(part))
                    };
                    web::checked(web::examined(stream, read), || Ok(()))
                } else {
                    web::checked(stream, move || gate.chunk())
                }
            }
        };
        let is_open = credential.is_some() && dial.tls().is_none();
        let body = match credential {
            Some(credential) => {
                credential.set(&mut head.headers);
                web::with_trailers(body, move |trailers| credential.remove(trailers))
            }
            None => body,
        };
        let mut again = gate.clone();
        let mut is_refused = false;
        let mut start = |framed: bool| {
            // A process of the pod can read the packets in its network namespace.
            is_refused = is_open && !framed;
            if is_refused {
                return Err(denied("the connection for a credential is not encrypted"));
            }
            again.set_framed(framed);
            match again.check(label)? {
                Some(_) => Err(denied(
                    "a guard of a different endpoint stopped the request",
                )),
                None => Ok(label),
            }
        };
        let (mut response, channel) = upstream
            .send(
                &dial,
                connection,
                Request::from_parts(head, body),
                live,
                &mut start,
            )
            .await
            .map_err(|error| {
                if is_refused {
                    return Problem::new(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "the credential needs TLS or a governed server",
                    );
                }
                if error.kind() == io::ErrorKind::PermissionDenied {
                    return Problem::new(
                        StatusCode::FORBIDDEN,
                        "a guard stopped the body of the request",
                    );
                }
                Problem::gateway(pod, &error)
            })?;

        let server = hyper::upgrade::on(&mut response);
        let (mut head, body) = response.into_parts();
        head.version = version;
        let [flow, uri] = web::take_reserved(&mut head.headers, [FLOW_HEADER, DECLASSIFIER_HEADER]);
        // A gateway gives the declassifier to the application.
        if let Some(uri) = uri.filter(|_| head.status == StatusCode::PRECONDITION_REQUIRED) {
            head.headers.insert(DECLASSIFIER_HEADER, uri);
        }
        web::end_connection_headers(&mut head.headers);
        intake.chunk().map_err(internal)?;
        let mut envelopes =
            nonce.map(|nonce| Envelopes::new(Usage::Response, response_binding(&nonce), channel));
        if let (Some(envelopes), Some(value)) = (&mut envelopes, &flow) {
            envelopes
                .header(&mut intake, value.as_bytes())
                .map_err(|e| BAD_REPLY.or_cause(e))?;
        }
        let switched = head.status == StatusCode::SWITCHING_PROTOCOLS
            || head.status.is_success() && target.method == Method::CONNECT;
        // The guards for one HTTP request do not apply to an opaque stream.
        if switched && !relayed {
            return Err(BAD_REPLY);
        }
        if switched {
            // The first reservation ends with the HTTP connection.
            let permit = pod.admit(node).map_err(internal)?;
            pod.spawn(async move {
                // The body keeps the connection to the server.
                let _hold = (permit, body);
                if let Ok((app, network)) = tokio::try_join!(client, server) {
                    let (app, network) =
                        (Box::new(TokioIo::new(app)), Box::new(TokioIo::new(network)));
                    drop(relay(app, network, gate, intake).await);
                }
            });
            return Ok(Response::from_parts(head, web::full(Bytes::new())));
        }
        let Some(envelopes) = envelopes else {
            let body = web::checked(body, move || intake.chunk());
            return Ok(Response::from_parts(head, body));
        };
        let is_event = cloudevents::is_event(&head.headers);
        let body = if has_calls && !is_event && web::is_event_stream(&head.headers) {
            head.headers.remove(header::CONTENT_LENGTH);
            EventStream::wrap(body, envelopes, intake).map_err(|_| BUSY)?
        } else if is_event || has_calls && web::is_json(&head.headers) {
            match web::collect(node, pod, body).await.map_err(|_| BAD_REPLY)? {
                Ok(data) if is_event => {
                    intake.chunk().map_err(internal)?;
                    let hooks = Messages::new(gate, Arc::new(Mutex::new(intake)));
                    let new = web::parse(&data, || {
                        cloudevents::detach(&mut head.headers, &data, &hooks)
                    });
                    match new.map_err(|e| BAD_REPLY.or_cause(e))? {
                        Some(new) => {
                            web::set_length(&mut head.headers, new.len());
                            web::full(web::held(node, pod, new).map_err(|_| BUSY)?)
                        }
                        None => web::full(data),
                    }
                }
                Ok(data) if data.is_empty() => web::full(data),
                Ok(data) => {
                    let (data, found) =
                        web::parse(&data, || jsonrpc::detach(&data)).map_err(|_| BAD_REPLY)?;
                    envelopes
                        .body(&mut intake, &found)
                        .map_err(|e| BAD_REPLY.or_cause(e))?;
                    intake.chunk().map_err(internal)?;
                    web::set_length(&mut head.headers, data.len());
                    web::full(web::held(node, pod, data).map_err(|_| BUSY)?)
                }
                // The header has the label of the complete response.
                Err(stream) if flow.is_some() => web::checked(stream, move || intake.chunk()),
                Err(_) => return Err(BAD_REPLY),
            }
        } else {
            web::checked(body, move || intake.chunk())
        };
        Ok(Response::from_parts(head, body))
    }

    /// Returns the host of a request in the form of a policy, if the server must have this name and the
    /// request has no identity of the application that the proxy cannot remove.
    fn host(
        &self,
        policy: &Policy,
        dial: &Dial,
        target: &Target,
        head: &request::Parts,
        relayed: bool,
    ) -> io::Result<Option<String>> {
        let upgrade = head.headers.get(header::UPGRADE);
        let is_websocket = upgrade.is_some_and(|p| p.as_bytes().eq_ignore_ascii_case(b"websocket"));
        // The answer to TRACE has the headers of the request.
        if [Method::CONNECT, Method::TRACE].contains(&head.method)
            || relayed && !is_websocket
            || head.uri.query().is_some_and(credential::is_in_query)
        {
            return Ok(None);
        }
        let canonical = |name: &str| {
            let name = name.strip_suffix('.').unwrap_or(name);
            name.to_ascii_lowercase()
        };
        let Some(host) = target.host().map(|host| canonical(&host)) else {
            return Ok(None);
        };
        let is_server = match &dial.security {
            Security::Proxy(name) => canonical(name) == host,
            // Only the address that the application used shows the name. A different Service can have
            // the same endpoint and also other ones.
            Security::Plain => {
                let maps = self.node.maps()?;
                let indexes = maps.lookup(policy.id, self.remote.address, TCP)?;
                policy.rules(indexes)?.permits_plain(&host)
            }
            Security::Client | Security::Tunnel(_) => false,
        };
        Ok(is_server.then_some(host))
    }

    /// Applies the guards to a request. Returns the new label if a declassifier changed the request.
    async fn admit(
        &self,
        gate: &mut Gate,
        message: &mut Message,
        target: &Target,
        relayed: bool,
    ) -> Result<Option<Label>, Problem> {
        let pod = &self.subject.pod;
        let internal = |error| Problem::internal(pod, &error);
        let label = gate.label().map_err(internal)?;
        let Some(violation) = gate.evaluate(label).map_err(internal)? else {
            return Ok(None);
        };
        if !violation.blocked {
            gate.report(label, &violation);
            return Ok(None);
        }
        let deny = |gate: &Gate, violation: &Violation| {
            gate.report(label, violation);
            Problem::denied(violation)
        };
        let binding = violation
            .binding()
            .filter(|_| !relayed)
            .and_then(|b| read(&self.node.store).binding(b));
        let Some(binding) = binding else {
            return Err(deny(gate, &violation));
        };
        if binding.endpoint.is_empty() {
            let uri = Some(lattice::declassifier_uri(&binding));
            let status = StatusCode::PRECONDITION_REQUIRED;
            return Err(Problem {
                status,
                declassifier: uri,
                ..deny(gate, &violation)
            });
        }
        let body = match std::mem::replace(&mut message.body, Ok(Bytes::new())) {
            Ok(data) => data,
            Err(stream) => match web::collect(&self.node, pod, stream)
                .await
                .map_err(|_| INCOMPLETE)?
            {
                Ok(data) => data,
                Err(_) => return Err(deny(gate, &violation)),
            },
        };
        // The declassifier must read all data that this label covers.
        let label = gate.label().map_err(internal)?;
        match declassify::transform(
            &self.node,
            &gate.subject,
            &binding,
            &message.head,
            target,
            body,
            label,
        )
        .await
        {
            Ok(Some(output)) => {
                output.apply(&mut message.head.headers);
                message.body = Ok(output.body);
                Ok(Some(output.label))
            }
            Ok(None) => Err(deny(gate, &violation)),
            Err(error) => {
                tracing::warn!(pod = pod.name, kind = ?error.kind(), "declassifier not available");
                Err(deny(gate, &violation))
            }
        }
    }
}

/// Connects a server that is not a governed pod.
async fn reach(node: &Arc<Node>, pod: &Arc<Pod>, to: SocketAddr) -> io::Result<Io> {
    let stream = pod.netns()?.connect(to).await?;
    // The node of a new governed pod does not have each such connection in its proxy.
    Ok(Watched::without_tunnel(Box::new(stream), node, pod, to))
}

const NO_HOST: Problem = Problem::new(
    StatusCode::BAD_REQUEST,
    "the request has no host for the TLS connection",
);
const NO_CREDENTIAL: Problem = Problem::new(
    StatusCode::SERVICE_UNAVAILABLE,
    "the guards changed during the request",
);
const BAD_MESSAGE: Problem = Problem::new(
    StatusCode::BAD_REQUEST,
    "the body of the request is not valid",
);
const BAD_REPLY: Problem = Problem::new(
    StatusCode::BAD_GATEWAY,
    "the label of the response is not valid",
);

/// The application of a governed pod answered in place of the proxy.
#[derive(Debug)]
struct NoProxy;

impl std::fmt::Display for NoProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the application answered in place of the proxy")
    }
}

impl std::error::Error for NoProxy {}

impl NoProxy {
    /// Finds this condition in the error of a handshake. A proxy that refuses a connection resets
    /// it or sends an alert.
    fn find(error: io::Error) -> io::Error {
        let tls = error.get_ref().and_then(|e| e.downcast_ref());
        let is_other = matches!(tls, Some(rustls::Error::InvalidMessage(_)));
        if is_other || error.kind() == io::ErrorKind::UnexpectedEof {
            return io::Error::other(Self);
        }
        error
    }
}
