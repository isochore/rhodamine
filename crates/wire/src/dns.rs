//! DNS forwarder that checks queried names and learns addresses before it answers.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::svcb::SvcParamValue;
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, timeout};
use tokio_util::sync::CancellationToken;

use crate::netns::Queries;

/// The limit for a UDP message, and for a query with TCP.
const UDP_PAYLOAD: u16 = 4096;

/// The same limit for a sandbox, which gets no packet above its MTU. IPv6 needs an MTU of 1280 or more.
const SANDBOX_PAYLOAD: u16 = 1232;
const MAX_QUERIES: usize = 512;
const MAX_CONNECTIONS: usize = 64;
const MAX_NAMES: usize = 32;
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
const IDLE_TIMEOUT: Duration = Duration::from_secs(10);
const REFRESH_INTERVAL: Duration = Duration::from_secs(30);
/// The longest TTL in seconds. The application asks again before its rule for the address ends.
const MAX_TTL: u32 = 3600;

/// The queries that a pod can send for a name and a type.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Permit {
    Refused,
    /// A query in which the pod selects no bit.
    Fixed,
    Any,
}

/// The origin of a query.
pub enum Origin<'a> {
    Tcp(&'a TcpStream),
    Udp {
        client: SocketAddr,
        /// The address that the client sent the query to, if the socket reports it.
        resolver: Option<SocketAddr>,
    },
}

/// Policy and network access of the pods that a [`Dns`] serves.
pub trait Hooks: Send + Sync + 'static {
    /// State of one client.
    type Session: Send + Sync + 'static;

    /// Finds the pod of a client. An error drops the query.
    fn session(&self, origin: Origin<'_>) -> io::Result<Self::Session>;

    /// Selects the queries that the pod can send for this name, which is in lower case.
    fn check(&self, session: &Self::Session, name: &str, kind: RecordType) -> Permit;

    /// Records the addresses that the names resolve to, before the pod gets the answer. If
    /// `has_data` is true, the answer has data of the owner of the names, and the label of the names
    /// applies. After an error, the pod gets no answer.
    fn learned(
        &self,
        session: &Self::Session,
        names: &[String],
        answers: &[(IpAddr, Duration)],
        has_data: bool,
    ) -> io::Result<()>;

    /// Opens a UDP socket in the network namespace of the pod, for the resolver that it selected.
    fn socket(&self, session: &Self::Session) -> io::Result<(socket2::Socket, SocketAddr)>;

    /// Waits until the resolver is a governed pod. Then only TCP can carry the labels.
    fn governed(&self, session: &Self::Session) -> impl Future<Output = ()> + Send;

    /// Sends a query to the resolver with TCP, and returns the reply.
    fn exchange(
        &self,
        session: &Self::Session,
        query: &[u8],
    ) -> impl Future<Output = io::Result<Vec<u8>>> + Send;
}

/// Forwards the DNS queries of governed pods.
pub struct Dns<H> {
    hooks: H,
}

impl<H: Hooks> Dns<H> {
    /// Makes a forwarder.
    pub fn new(hooks: H) -> Arc<Self> {
        Arc::new(Self { hooks })
    }

    /// Serves UDP queries until `stop`, or until the socket fails. After `stop`, the kernel refuses new
    /// queries, and the open ones get their answers. A client waits some seconds for a lost answer.
    pub async fn serve_udp(
        self: Arc<Self>,
        socket: Arc<Queries>,
        stop: &CancellationToken,
    ) -> io::Result<()> {
        let mut stopped = false;
        let mut queries = JoinSet::new();
        let mut buffer = vec![0; UDP_PAYLOAD.into()];
        while !stopped || !queries.is_empty() || socket.is_waiting() {
            tokio::select! {
                received = socket.receive(&mut buffer) => {
                    let (length, client, resolver) = received?;
                    if queries.len() >= MAX_QUERIES {
                        continue;
                    }
                    let origin = Origin::Udp { client, resolver };
                    let Ok(session) = self.hooks.session(origin) else { continue };
                    let (dns, query) = (self.clone(), buffer[..length].to_vec());
                    let socket = socket.clone();
                    let limit = resolver.map_or(UDP_PAYLOAD, |_| SANDBOX_PAYLOAD);
                    queries.spawn(async move {
                        if let Some(reply) = dns.answer(&session, &query, Some(limit)).await
                            && let Err(error) = socket.answer(&reply, client, resolver).await
                        {
                            tracing::debug!(%client, %error, "DNS reply not sent");
                        }
                    });
                }
                Some(_) = queries.join_next() => {}
                () = stop.cancelled(), if !stopped => {
                    socket.stop().await?;
                    stopped = true;
                }
            }
        }
        Ok(())
    }

    /// Serves TCP queries until `stop`, or until the listener fails.
    pub async fn serve_tcp(
        self: Arc<Self>,
        listener: Arc<TcpListener>,
        stop: &CancellationToken,
    ) -> io::Result<()> {
        let mut connections = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept(), if connections.len() < MAX_CONNECTIONS => {
                    let (stream, _) = match accepted {
                        Err(error) if error.kind() == io::ErrorKind::ConnectionAborted => continue,
                        accepted => accepted?,
                    };
                    let Ok(session) = self.hooks.session(Origin::Tcp(&stream)) else { continue };
                    let dns = self.clone();
                    connections.spawn(async move { dns.connection(&session, stream).await });
                }
                Some(_) = connections.join_next() => {}
                () = stop.cancelled() => return Ok(()),
            }
        }
    }

    /// Resolves exact policy names at regular intervals until the caller drops the future.
    pub async fn keep_resolved(&self, session: &H::Session, names: &[String]) {
        let mut ticks = interval(REFRESH_INTERVAL);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            for name in names {
                let (v4, v6) = tokio::join!(
                    self.refresh(session, name, RecordType::A),
                    self.refresh(session, name, RecordType::AAAA)
                );
                if let Err(error) = v4.and(v6) {
                    tracing::warn!(name, %error, "policy name not resolved");
                }
            }
        }
    }

    async fn refresh(&self, session: &H::Session, name: &str, kind: RecordType) -> io::Result<()> {
        let mut name = Name::from_ascii(name).map_err(|_| invalid("a policy name is not valid"))?;
        name.set_fqdn(true);
        let request = recursive(Query::query(name, kind));
        let reply = self.lookup(session, &request, false).await?;
        let truncated = reply[2] & 2 != 0;
        if truncated {
            self.lookup(session, &request, true).await?;
        }
        Ok(())
    }

    async fn connection(&self, session: &H::Session, mut stream: TcpStream) -> io::Result<()> {
        loop {
            let query = read_frame(&mut stream, UDP_PAYLOAD);
            let query = timeout(IDLE_TIMEOUT, query).await??;
            let Some(reply) = self.answer(session, &query, None).await else {
                return Ok(());
            };
            timeout(IDLE_TIMEOUT, write_frame(&mut stream, &reply)).await??;
        }
    }

    /// Answers a query that came with TCP, or with UDP and a limit for the size of the answer.
    async fn answer(
        &self,
        session: &H::Session,
        packet: &[u8],
        udp_limit: Option<u16>,
    ) -> Option<Vec<u8>> {
        let query = Message::from_vec(packet).ok()?;
        if query.metadata.message_type != MessageType::Query {
            return None;
        }
        let (request, permit) =
            match self.request(session, &query, udp_limit.unwrap_or(UDP_PAYLOAD)) {
                Ok(request) => request,
                Err(code) => return encode(&failure(&query, code)).ok(),
            };
        let failed = failure(&query, ResponseCode::ServFail);
        // A query can have many records, and the lookup can take some seconds.
        drop(query);
        let reply = match self.lookup(session, &request, udp_limit.is_none()).await {
            Ok(reply) if permit == Permit::Fixed => restore(&reply, &failed),
            reply => reply,
        };
        reply
            .or_else(|error| {
                tracing::debug!(%error, "DNS query failed");
                encode(&failed)
            })
            .ok()
    }

    // A new message has no EDNS options, extra records, or trailing bytes that could carry data
    // past the check of the name.
    fn request(
        &self,
        session: &H::Session,
        query: &Message,
        limit: u16,
    ) -> Result<(Message, Permit), ResponseCode> {
        if query.metadata.op_code != OpCode::Query {
            return Err(ResponseCode::NotImp);
        }
        let [question] = &query.queries[..] else {
            return Err(ResponseCode::FormErr);
        };
        let transfer = matches!(question.query_type(), RecordType::AXFR | RecordType::IXFR);
        if transfer || question.query_class() != DNSClass::IN {
            return Err(ResponseCode::Refused);
        }
        let name = text(question.name()).ok_or(ResponseCode::Refused)?;
        let permit = self.hooks.check(session, &name, question.query_type());
        match permit {
            Permit::Refused => return Err(ResponseCode::Refused),
            Permit::Fixed => {
                let (name, kind) = (question.name().to_lowercase(), question.query_type());
                return Ok((recursive(Query::query(name, kind)), permit));
            }
            Permit::Any => {}
        }
        let mut request = Message::new(query.metadata.id, MessageType::Query, OpCode::Query);
        request.metadata.recursion_desired = query.metadata.recursion_desired;
        request.metadata.checking_disabled = query.metadata.checking_disabled;
        request.metadata.authentic_data = query.metadata.authentic_data;
        request.add_query(question.clone());
        if let Some(edns) = &query.edns {
            let mut clean = Edns::new();
            clean.set_max_payload(edns.max_payload().min(limit));
            clean.set_dnssec_ok(edns.flags().dnssec_ok);
            request.set_edns(clean);
        }
        Ok((request, permit))
    }

    async fn lookup(
        &self,
        session: &H::Session,
        request: &Message,
        tcp: bool,
    ) -> io::Result<Vec<u8>> {
        let exchange = self.exchange(session, request, tcp);
        let (reply, mut message) = timeout(UPSTREAM_TIMEOUT, exchange).await??;
        let answer = resolve(&mut message, &request.queries[0])
            .ok_or_else(|| invalid("the alias chain is not valid"))?;
        if answer.has_data || !answer.addresses.is_empty() {
            let (names, addresses) = (&answer.names, &answer.addresses);
            self.hooks
                .learned(session, names, addresses, answer.has_data)?;
        }
        if !tcp && reply.len() > request.max_payload().into() {
            return encode(&message.truncate());
        }
        if answer.changed {
            return encode(&message);
        }
        Ok(reply)
    }

    async fn exchange(
        &self,
        session: &H::Session,
        request: &Message,
        tcp: bool,
    ) -> io::Result<(Vec<u8>, Message)> {
        let query = encode(request)?;
        if !tcp {
            tokio::select! {
                biased;
                () = self.hooks.governed(session) => {}
                reply = self.exchange_udp(session, request, &query) => return reply,
            }
        }
        let reply = self.hooks.exchange(session, &query).await?;
        let message = reply_to(request, &reply)
            .ok_or_else(|| invalid("the reply does not match the query"))?;
        Ok((reply, message))
    }

    async fn exchange_udp(
        &self,
        session: &H::Session,
        request: &Message,
        query: &[u8],
    ) -> io::Result<(Vec<u8>, Message)> {
        let (socket, resolver) = self.hooks.socket(session)?;
        socket.set_nonblocking(true)?;
        let socket = UdpSocket::from_std(socket.into())?;
        socket.connect(resolver).await?;
        socket.send(query).await?;
        let mut buffer = vec![0; UDP_PAYLOAD.into()];
        loop {
            let length = socket.recv(&mut buffer).await?;
            if let Some(message) = reply_to(request, &buffer[..length]) {
                buffer.truncate(length);
                return Ok((buffer, message));
            }
        }
    }
}

// The errors of `hickory_proto` can quote a name, and a queried name can carry data of the pod.
fn encode(message: &Message) -> io::Result<Vec<u8>> {
    let encoded = message.to_vec();
    encoded.map_err(|_| invalid("a message cannot be encoded"))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn reply_to(request: &Message, reply: &[u8]) -> Option<Message> {
    let message = Message::from_vec(reply).ok()?;
    let valid = message.metadata.message_type == MessageType::Response
        && message.metadata.id == request.metadata.id
        && message.queries == request.queries;
    valid.then_some(message)
}

/// A query with a new ID.
fn recursive(question: Query) -> Message {
    let mut request = Message::query();
    request.metadata.recursion_desired = true;
    request.add_query(question);
    request
}

/// Gives a reply the ID and the question of the query that `failed` answers.
fn restore(reply: &[u8], failed: &Message) -> io::Result<Vec<u8>> {
    let mut reply = Message::from_vec(reply).map_err(|_| invalid("the reply is not valid"))?;
    reply.metadata.id = failed.metadata.id;
    reply.metadata.recursion_desired = failed.metadata.recursion_desired;
    reply.queries.clone_from(&failed.queries);
    reply.edns.clone_from(&failed.edns);
    encode(&reply)
}

fn failure(query: &Message, code: ResponseCode) -> Message {
    let mut reply = Message::error_msg(query.metadata.id, query.metadata.op_code, code);
    reply.metadata.recursion_desired = query.metadata.recursion_desired;
    reply.metadata.recursion_available = true;
    reply.add_queries(query.queries.iter().take(1).cloned());
    if query.edns.is_some() {
        reply.set_edns(Edns::new());
    }
    reply
}

struct Answer {
    names: Vec<String>,
    addresses: Vec<(IpAddr, Duration)>,
    has_data: bool,
    changed: bool,
}

/// Follows the alias chain, collects its addresses, and removes all other addresses.
fn resolve(message: &mut Message, query: &Query) -> Option<Answer> {
    let mut names = vec![text(query.name())?];
    let mut end = query.name().clone();
    loop {
        let mut targets = message
            .answers
            .iter()
            .filter_map(|record| match &record.data {
                RData::CNAME(target) if record.name == end => Some(&target.0),
                _ => None,
            });
        let Some(target) = targets.next() else { break };
        if names.len() == MAX_NAMES || targets.any(|other| other != target) {
            return None;
        }
        names.push(text(target)?);
        end = target.clone();
    }

    let mut changed = false;
    for record in message.answers.iter_mut().filter(|r| r.ttl > MAX_TTL) {
        record.ttl = MAX_TTL;
        changed = true;
    }
    let mut addresses = Vec::new();
    for record in message.answers.iter().filter(|record| record.name == end) {
        let ttl = Duration::from_secs(record.ttl.into());
        let mut learn = |address: IpAddr| addresses.push((address, ttl));
        let service = match &record.data {
            RData::A(address) => {
                learn(address.0.into());
                continue;
            }
            RData::AAAA(address) => {
                learn(address.0.into());
                continue;
            }
            RData::SVCB(service) => service,
            RData::HTTPS(service) => &service.0,
            _ => continue,
        };
        for (_, value) in &service.svc_params {
            match value {
                SvcParamValue::Ipv4Hint(hint) => hint.0.iter().for_each(|a| learn(a.0.into())),
                SvcParamValue::Ipv6Hint(hint) => hint.0.iter().for_each(|a| learn(a.0.into())),
                _ => {}
            }
        }
        let target = text(&service.target_name)?;
        if !target.is_empty() && !names.contains(&target) {
            if names.len() == MAX_NAMES {
                return None;
            }
            names.push(target);
        }
    }

    let count = |message: &Message| message.all_sections().count();
    let before = count(message);
    message
        .answers
        .retain(|record| record.name == end || !has_address(record));
    message.authorities.retain(|record| !has_address(record));
    message.additionals.retain(|record| !has_address(record));
    let kind = query.query_type();
    // The resolution of an address also gives aliases and control records. In a different query, the
    // application asks for their content.
    let is_asked = kind == RecordType::ANY
        || !matches!(kind, RecordType::A | RecordType::AAAA) && !is_data(kind);
    Some(Answer {
        names,
        addresses,
        has_data: message
            .all_sections()
            .any(|record| is_asked || is_data(record.record_type())),
        changed: changed || count(message) != before,
    })
}

fn has_address(record: &Record) -> bool {
    matches!(
        record.record_type(),
        RecordType::A | RecordType::AAAA | RecordType::SVCB | RecordType::HTTPS
    )
}

/// Reports if a record is data of the owner of its name, also in an answer for an address.
fn is_data(kind: RecordType) -> bool {
    use RecordType::{A, AAAA, CNAME, DNAME, NS, OPT, SOA};
    !matches!(kind, A | AAAA | CNAME | DNAME | NS | OPT | SOA) && !kind.is_dnssec()
}

/// Gives a name in lower case without the final dot. A label with a dot, a backslash, or a byte
/// that is not printable could look like a different name, so it has no text form.
fn text(name: &Name) -> Option<String> {
    let mut text = String::with_capacity(name.len());
    for label in name.iter() {
        if !text.is_empty() {
            text.push('.');
        }
        for byte in label {
            if !byte.is_ascii_graphic() || matches!(byte, b'.' | b'\\') {
                return None;
            }
            text.push(byte.to_ascii_lowercase().into());
        }
    }
    Some(text)
}

/// Sends a query on a TCP connection, and returns the reply.
pub async fn exchange(
    stream: &mut (impl AsyncRead + AsyncWrite + Unpin),
    query: &[u8],
) -> io::Result<Vec<u8>> {
    write_frame(stream, query).await?;
    read_frame(stream, u16::MAX).await
}

async fn read_frame(stream: &mut (impl AsyncRead + Unpin), limit: u16) -> io::Result<Vec<u8>> {
    let length = stream.read_u16().await?;
    if length > limit {
        return Err(invalid("a message is too large"));
    }
    let mut frame = vec![0; length.into()];
    stream.read_exact(&mut frame).await?;
    Ok(frame)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), message: &[u8]) -> io::Result<()> {
    let length = u16::try_from(message.len()).map_err(io::Error::other)?;
    let frame = [&length.to_be_bytes(), message].concat();
    stream.write_all(&frame).await?;
    stream.flush().await
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use hickory_proto::rr::rdata::svcb::{IpHint, SVCB, SvcParamKey};
    use hickory_proto::rr::rdata::{A, AAAA, CNAME, HTTPS, NS, SOA, TXT};
    use proptest::prelude::*;

    use super::*;

    type Lesson = (Vec<String>, Vec<(IpAddr, Duration)>, bool);

    /// Permits all names below `test`, and refuses to learn 203.0.113.13 or data of `secret.test`.
    struct Policy {
        resolver: SocketAddr,
        governed: bool,
        learned: Mutex<Vec<Lesson>>,
    }

    impl Hooks for Policy {
        type Session = ();

        fn session(&self, _: Origin<'_>) -> io::Result<()> {
            Ok(())
        }

        fn check(&self, (): &(), name: &str, _: RecordType) -> Permit {
            match name {
                "fixed.test" => Permit::Fixed,
                name if name.ends_with(".test") => Permit::Any,
                _ => Permit::Refused,
            }
        }

        fn learned(
            &self,
            (): &(),
            names: &[String],
            answers: &[(IpAddr, Duration)],
            has_data: bool,
        ) -> io::Result<()> {
            let secret = has_data && names.iter().any(|name| name == "secret.test");
            if secret || answers.iter().any(|(ip, _)| *ip == ip4(13)) {
                return Err(io::Error::other("full"));
            }
            let lesson = (names.to_vec(), answers.to_vec(), has_data);
            self.learned.lock().unwrap().push(lesson);
            Ok(())
        }

        fn socket(&self, (): &()) -> io::Result<(socket2::Socket, SocketAddr)> {
            assert!(!self.governed);
            let socket = std::net::UdpSocket::bind("127.0.0.1:0")?;
            Ok((socket.into(), self.resolver))
        }

        async fn governed(&self, (): &()) {
            if !self.governed {
                std::future::pending().await
            }
        }

        async fn exchange(&self, (): &(), query: &[u8]) -> io::Result<Vec<u8>> {
            exchange(&mut TcpStream::connect(self.resolver).await?, query).await
        }
    }

    fn ip4(last: u8) -> IpAddr {
        [203, 0, 113, last].into()
    }

    fn name(text: &str) -> Name {
        Name::from_ascii(text).unwrap()
    }

    fn a(owner: &str, last: u8) -> Record {
        Record::from_rdata(name(owner), 60, RData::A(A([203, 0, 113, last].into())))
    }

    fn txt(owner: &str) -> Record {
        let data = RData::TXT(TXT::try_from("data".to_owned()).unwrap());
        Record::from_rdata(name(owner), 60, data)
    }

    fn cname(owner: &str, target: &str) -> Record {
        Record::from_rdata(name(owner), 60, RData::CNAME(CNAME(name(target))))
    }

    fn https(owner: &str, target: &str, last: u8) -> Record {
        let v4 = SvcParamValue::Ipv4Hint(IpHint(vec![A([203, 0, 113, last].into())]));
        let v6 = SvcParamValue::Ipv6Hint(IpHint(vec![AAAA("2001:db8::1".parse().unwrap())]));
        let hints = vec![(SvcParamKey::Ipv4Hint, v4), (SvcParamKey::Ipv6Hint, v6)];
        let service = SVCB::new(1, name(target), hints);
        Record::from_rdata(name(owner), 60, RData::HTTPS(HTTPS(service)))
    }

    fn query(text: &str, kind: RecordType) -> Message {
        let mut query = Message::query();
        query.metadata.recursion_desired = true;
        query.add_query(Query::query(name(text), kind));
        query
    }

    fn reply(query: &Message, answers: Vec<Record>, additionals: Vec<Record>) -> Message {
        let mut reply = Message::response(query.metadata.id, OpCode::Query);
        reply.add_queries(query.queries.clone());
        reply.insert_answers(answers);
        reply.insert_additionals(additionals);
        reply
    }

    #[tokio::test]
    async fn query_does_not_stay_in_the_buffer_of_the_stream() {
        let (near, mut far) = tokio::io::duplex(64);
        let mut near = tokio::io::BufWriter::new(near);
        let server = async {
            assert_eq!(read_frame(&mut far, 64).await.unwrap(), b"query");
            write_frame(&mut far, b"reply").await.unwrap();
        };
        let both = async { tokio::join!(exchange(&mut near, b"query"), server) };
        let (reply, ()) = timeout(Duration::from_secs(5), both).await.unwrap();
        assert_eq!(reply.unwrap(), b"reply");
    }

    #[test]
    fn a_label_cannot_look_like_two_labels() {
        assert_eq!(text(&name("API.GitHub.com.")).unwrap(), "api.github.com");
        assert_eq!(text(&Name::root()).unwrap(), "");
        for label in [&b"a.cluster"[..], b"a\\", b"a b", b"\xc3\xa9"] {
            let name = Name::from_labels([label, b"local"]).unwrap();
            assert_eq!(text(&name), None);
        }
    }

    #[test]
    fn answers() {
        type Case<'a> = (
            &'a str,
            Vec<Record>,
            Vec<Record>,
            Option<(Vec<&'a str>, Vec<u8>, usize)>, // names, IPv4 addresses, remaining records
        );
        let chain = |length: usize| -> Vec<Record> {
            let link = |i| cname(&format!("n{i}.test."), &format!("n{}.test.", i + 1));
            (0..length).map(link).collect()
        };
        let cases: Vec<Case> = vec![
            (
                "chain in a different order and case",
                vec![
                    a("c.test.", 1),
                    cname("B.test.", "c.test."),
                    cname("n0.test.", "b.test."),
                    a("C.TEST.", 2),
                ],
                vec![],
                Some((vec!["n0.test", "b.test", "c.test"], vec![1, 2], 4)),
            ),
            (
                "addresses that are not at the end of the chain",
                vec![
                    cname("n0.test.", "b.test."),
                    a("n0.test.", 1),
                    a("x.test.", 2),
                ],
                vec![a("b.test.", 3)],
                Some((vec!["n0.test", "b.test"], vec![], 1)),
            ),
            (
                "service hints and target",
                vec![https("n0.test.", "svc.test.", 4), https("x.test.", ".", 5)],
                vec![https("n0.test.", ".", 6)],
                Some((vec!["n0.test", "svc.test"], vec![4], 1)),
            ),
            (
                "two aliases",
                vec![cname("n0.test.", "b.test."), cname("n0.test.", "c.test.")],
                vec![],
                None,
            ),
            (
                "loop",
                vec![cname("n0.test.", "b.test."), cname("b.test.", "n0.test.")],
                vec![],
                None,
            ),
            ("long chain", chain(MAX_NAMES), vec![], None),
        ];
        for (case, answers, additionals, expected) in cases {
            let query = query("n0.test.", RecordType::A);
            let mut message = reply(&query, answers, additionals);
            let total = message.all_sections().count();
            let answer = resolve(&mut message, &query.queries[0]);
            let got = answer.map(|answer| {
                let remaining = message.all_sections().count();
                assert_eq!(answer.changed, remaining != total, "{case}");
                let v4 = answer.addresses.iter().filter_map(|(ip, _)| match ip {
                    IpAddr::V4(ip) => Some(ip.octets()[3]),
                    IpAddr::V6(_) => None,
                });
                (answer.names.clone(), v4.collect::<Vec<_>>(), remaining)
            });
            let expected = expected.map(|(names, v4, remaining)| {
                let names = names.into_iter().map(str::to_owned).collect::<Vec<_>>();
                (names, v4, remaining)
            });
            assert_eq!(got, expected, "{case}");
        }
    }

    #[test]
    fn application_asks_again_before_its_rule_ends() {
        let query = query("n0.test.", RecordType::A);
        let mut record = a("n0.test.", 1);
        record.ttl = 24 * MAX_TTL;
        let mut message = reply(&query, vec![record], vec![]);
        let answer = resolve(&mut message, &query.queries[0]).unwrap();
        assert!(answer.changed);
        assert_eq!(message.answers[0].ttl, MAX_TTL);
        let limit = Duration::from_secs(MAX_TTL.into());
        assert_eq!(answer.addresses, [(ip4(1), limit)]);
    }

    #[test]
    fn finds_data_in_each_section() {
        let ns = Record::from_rdata(name("test."), 60, RData::NS(NS(name("ns.test."))));
        let query = query("n0.test.", RecordType::A);
        let control = || reply(&query, vec![a("n0.test.", 1)], vec![ns.clone()]);
        let has_data = |mut message: Message| {
            let answer = resolve(&mut message, &query.queries[0]);
            answer.unwrap().has_data
        };
        assert!(!has_data(control()));
        for section in 0..3 {
            let mut message = control();
            match section {
                0 => message.add_answer(txt("x.test.")),
                1 => message.add_authority(txt("x.test.")),
                _ => message.add_additional(txt("x.test.")),
            };
            assert!(has_data(message), "{section}");
        }
        assert!(has_data(reply(
            &query,
            vec![https("n0.test.", ".", 1)],
            vec![]
        )));
        for (kind, expected) in [
            (RecordType::SOA, false),
            (RecordType::DNAME, false),
            (RecordType::OPT, false),
            (RecordType::RRSIG, false),
            (RecordType::NSEC3, false),
            (RecordType::MX, true),
            (RecordType::SRV, true),
            (RecordType::PTR, true),
            (RecordType::NULL, true),
            (RecordType::Unknown(65400), true),
        ] {
            assert_eq!(is_data(kind), expected, "{kind}");
        }
    }

    #[test]
    fn query_for_a_control_record_asks_for_data() {
        let soa = SOA::new(name("text.test."), name("b.test."), 1, 1, 1, 1, 1);
        let soa = Record::from_rdata(name("test."), 60, RData::SOA(soa));
        let alias = cname("n0.test.", "text.test.");
        for (kind, expected) in [
            (RecordType::A, false),
            (RecordType::AAAA, false),
            // Clients ask for these types before they connect to a name.
            (RecordType::HTTPS, false),
            (RecordType::TXT, false),
            (RecordType::CNAME, true),
            (RecordType::DNAME, true),
            (RecordType::NS, true),
            (RecordType::SOA, true),
            (RecordType::DNSKEY, true),
            (RecordType::ANY, true),
        ] {
            let query = query("n0.test.", kind);
            let has_data = |mut message: Message| {
                let answer = resolve(&mut message, &query.queries[0]);
                answer.unwrap().has_data
            };
            assert!(!has_data(reply(&query, vec![], vec![])), "{kind}");
            let mut negative = reply(&query, vec![], vec![]);
            negative.add_authority(soa.clone());
            assert_eq!(has_data(negative), expected, "{kind}");
            let answer = reply(&query, vec![alias.clone()], vec![]);
            assert_eq!(has_data(answer), expected, "{kind}");
        }
    }

    /// A resolver that answers by the first label. It checks that the proxy removed all data that
    /// is not in the question.
    async fn resolver(udp: UdpSocket, tcp: TcpListener) {
        fn respond(packet: &[u8]) -> Vec<u8> {
            let query = Message::from_vec(packet).unwrap();
            assert_eq!(query.all_sections().count(), 0);
            assert!(
                query
                    .edns
                    .iter()
                    .all(|edns| edns.options().as_ref().is_empty())
            );
            assert_eq!(query.to_vec().unwrap(), packet);
            let owner = query.queries[0].name().to_ascii();
            let answers = match owner.to_ascii_lowercase().split('.').next().unwrap() {
                "alias" => vec![cname(&owner, "end.test."), a("end.test.", 7)],
                "full" => vec![a(&owner, 13)],
                "text" => vec![cname(&owner, "secret.test."), txt("secret.test.")],
                "note" => vec![txt(&owner)],
                "large" => (32..64).map(|i| a(&owner, i)).collect(),
                _ => vec![a(&owner, 1)],
            };
            reply(&query, answers, vec![a("extra.test.", 9)])
                .to_vec()
                .unwrap()
        }
        let over_udp = async {
            let mut buffer = [0; 4096];
            loop {
                let (length, client) = udp.recv_from(&mut buffer).await.unwrap();
                let good = respond(&buffer[..length]);
                let mut wrong_id = good.clone();
                wrong_id[0] ^= 1;
                let query = Message::from_vec(&buffer[..length]).unwrap();
                let mut other = self::query("other.test.", RecordType::A);
                other.metadata.id = query.metadata.id;
                let other = reply(&other, vec![a("other.test.", 66)], vec![]);
                for packet in [wrong_id, other.to_vec().unwrap(), vec![1, 2, 3], good] {
                    udp.send_to(&packet, client).await.unwrap();
                }
            }
        };
        let over_tcp = async {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let query = read_frame(&mut stream, u16::MAX).await.unwrap();
                write_frame(&mut stream, &respond(&query)).await.unwrap();
            }
        };
        tokio::join!(over_udp, over_tcp);
    }

    async fn start(governed: bool) -> (Arc<Dns<Policy>>, SocketAddr) {
        // The resolver and the proxy use the same port for UDP and TCP.
        async fn sockets() -> (UdpSocket, TcpListener) {
            loop {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                    return (udp, tcp);
                }
            }
        }
        let (udp, tcp) = sockets().await;
        let policy = Policy {
            resolver: tcp.local_addr().unwrap(),
            governed,
            learned: Mutex::default(),
        };
        tokio::spawn(resolver(udp, tcp));
        let dns = Dns::new(policy);
        let (udp, tcp) = sockets().await;
        let address = tcp.local_addr().unwrap();
        let server = dns.clone();
        tokio::spawn(async move {
            let (other, stop) = (server.clone(), CancellationToken::new());
            tokio::join!(
                server.serve_udp(Arc::new(udp.into()), &stop),
                other.serve_tcp(tcp.into(), &stop)
            )
        });
        (dns, address)
    }

    async fn ask(proxy: SocketAddr, query: &[u8], tcp: bool) -> Message {
        let reply = if tcp {
            let mut stream = TcpStream::connect(proxy).await.unwrap();
            write_frame(&mut stream, query).await.unwrap();
            read_frame(&mut stream, u16::MAX).await.unwrap()
        } else {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            socket.connect(proxy).await.unwrap();
            socket.send(query).await.unwrap();
            let mut buffer = vec![0; 4096];
            let length = socket.recv(&mut buffer).await.unwrap();
            buffer.truncate(length);
            buffer
        };
        Message::from_vec(&reply).unwrap()
    }

    #[tokio::test]
    async fn large_query_ends_the_connection() {
        let (_dns, proxy) = start(false).await;
        let mut packet = query("n0.test.", RecordType::A).to_vec().unwrap();
        for (length, fits) in [(4096, true), (4097, false)] {
            packet.resize(length, 0);
            let mut stream = TcpStream::connect(proxy).await.unwrap();
            write_frame(&mut stream, &packet).await.unwrap();
            let reply = read_frame(&mut stream, u16::MAX).await;
            assert_eq!(reply.is_ok(), fits, "{length}");
        }
    }

    #[tokio::test]
    async fn answer_of_a_governed_resolver_can_be_large() {
        let (dns, proxy) = start(true).await;
        for (tcp, name, count) in [
            (false, "ok.test.", 1),
            (false, "large.test.", 0),
            (true, "large.test.", 32),
        ] {
            let query = query(name, RecordType::A).to_vec().unwrap();
            let reply = ask(proxy, &query, tcp).await;
            assert_eq!(reply.answers.len(), count, "{tcp} {name}");
            assert_eq!(reply.metadata.truncation, count == 0, "{tcp} {name}");
            assert_eq!(reply.metadata.response_code, ResponseCode::NoError);
            assert!(dns.hooks.learned.lock().unwrap().pop().is_some());
        }
    }

    #[tokio::test]
    async fn forwards_and_learns() {
        let (dns, proxy) = start(false).await;
        for tcp in [false, true] {
            let mut query = query("aLiAs.TeSt.", RecordType::A);
            let mut edns = Edns::new();
            edns.set_max_payload(1232);
            edns.options_mut()
                .insert(hickory_proto::rr::rdata::opt::EdnsOption::Unknown(
                    65001,
                    b"secret".to_vec(),
                ));
            query.set_edns(edns);
            query.add_additional(a("secret.example.", 1));
            let mut packet = query.to_vec().unwrap();
            packet.extend(b"secret");

            let reply = ask(proxy, &packet, tcp).await;
            assert_eq!(reply.metadata.id, query.metadata.id);
            assert_eq!(reply.queries[0].name().to_ascii(), "aLiAs.TeSt.");
            assert_eq!(reply.answers.len(), 2);
            assert!(reply.additionals.is_empty());
            let lesson = dns.hooks.learned.lock().unwrap().pop().unwrap();
            assert_eq!(lesson.0, ["alias.test", "end.test"]);
            assert_eq!(lesson.1, [(ip4(7), Duration::from_secs(60))]);
            assert!(!lesson.2);

            let note = self::query("note.test.", RecordType::TXT);
            let reply = ask(proxy, &note.to_vec().unwrap(), tcp).await;
            assert_eq!(reply.answers.len(), 1);
            let lesson = dns.hooks.learned.lock().unwrap().pop().unwrap();
            assert_eq!(lesson, (vec!["note.test".to_owned()], vec![], true));
        }
    }

    #[tokio::test]
    async fn pod_selects_no_bit_of_a_fixed_query() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = Dns::new(Policy {
            resolver: upstream.local_addr().unwrap(),
            governed: false,
            learned: Mutex::default(),
        });
        let mut packet = query("fIxEd.TeSt.", RecordType::A);
        packet.metadata.recursion_desired = false;
        packet.metadata.checking_disabled = true;
        packet.metadata.authentic_data = true;
        let mut edns = Edns::new();
        edns.set_max_payload(1234);
        edns.set_dnssec_ok(true);
        packet.set_edns(edns);
        let bytes = packet.to_vec().unwrap();
        let server = async {
            let mut ids = Vec::new();
            for _ in 0..3 {
                let mut buffer = [0; 4096];
                let (length, from) = upstream.recv_from(&mut buffer).await.unwrap();
                let got = Message::from_vec(&buffer[..length]).unwrap();
                ids.push(got.metadata.id);
                let mut expected = recursive(Query::query(name("fixed.test."), RecordType::A));
                expected.metadata.id = got.metadata.id;
                assert_eq!(buffer[..length], expected.to_vec().unwrap());
                let reply = reply(&got, vec![a("fixed.test.", 1)], vec![]);
                let reply = reply.to_vec().unwrap();
                upstream.send_to(&reply, from).await.unwrap();
            }
            ids
        };
        let client = async {
            for _ in 0..3 {
                let reply = dns.answer(&(), &bytes, Some(UDP_PAYLOAD)).await.unwrap();
                let reply = Message::from_vec(&reply).unwrap();
                assert_eq!(reply.metadata.id, packet.metadata.id);
                assert_eq!(reply.queries[0].name().to_ascii(), "fIxEd.TeSt.");
                assert!(!reply.metadata.recursion_desired && reply.edns.is_some());
                assert_eq!(reply.answers.len(), 1);
            }
        };
        let (ids, ()) = tokio::join!(server, client);
        assert!(ids.iter().any(|id| *id != packet.metadata.id), "{ids:?}");
    }

    #[tokio::test]
    async fn fails_closed() {
        let (dns, proxy) = start(false).await;
        let mut update = query("ok.test.", RecordType::A);
        update.metadata.op_code = OpCode::Notify;
        let mut two = query("ok.test.", RecordType::A);
        two.add_query(Query::query(name("secret.example."), RecordType::A));
        for (query, code) in [
            (
                query("secret.example.", RecordType::A),
                ResponseCode::Refused,
            ),
            (query("ok.test.", RecordType::AXFR), ResponseCode::Refused),
            (query("full.test.", RecordType::A), ResponseCode::ServFail),
            (query("text.test.", RecordType::TXT), ResponseCode::ServFail),
            (update, ResponseCode::NotImp),
            (two, ResponseCode::FormErr),
        ] {
            for tcp in [false, true] {
                let reply = ask(proxy, &query.to_vec().unwrap(), tcp).await;
                assert_eq!(reply.metadata.response_code, code);
                assert_eq!(reply.metadata.id, query.metadata.id);
                assert!(reply.answers.is_empty());
            }
        }
        assert!(dns.hooks.learned.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn queries_before_the_stop_get_their_answers() {
        let upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dns = Dns::new(Policy {
            resolver: upstream.local_addr().unwrap(),
            governed: false,
            learned: Mutex::default(),
        });
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let proxy = socket.local_addr().unwrap();
        let request = query("ok.test.", RecordType::A).to_vec().unwrap();
        let client = || async {
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            client.connect(proxy).await.unwrap();
            client.send(&request).await.unwrap();
            client
        };
        let early = client().await;
        let stop = CancellationToken::new();
        stop.cancel();
        let clients = async {
            let mut buffer = [0; 4096];
            let (length, from) = upstream.recv_from(&mut buffer).await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
            let refused = client().await.recv(&mut [0]).await.unwrap_err();
            assert_eq!(refused.kind(), io::ErrorKind::ConnectionRefused);
            let query = Message::from_vec(&buffer[..length]).unwrap();
            let reply = reply(&query, vec![a("ok.test.", 1)], vec![]);
            let reply = reply.to_vec().unwrap();
            upstream.send_to(&reply, from).await.unwrap();
            let length = early.recv(&mut buffer).await.unwrap();
            let answer = Message::from_vec(&buffer[..length]).unwrap();
            assert_eq!(answer.answers.len(), 1);
        };
        let all = async { tokio::join!(dns.serve_udp(Arc::new(socket.into()), &stop), clients) };
        let (served, ()) = timeout(Duration::from_secs(2), all).await.unwrap();
        served.unwrap();
    }

    #[tokio::test]
    async fn resolves_policy_names() {
        let (dns, _) = start(false).await;
        let names = ["alias.test".to_owned()];
        let refresh = dns.keep_resolved(&(), &names);
        assert!(timeout(Duration::from_secs(1), refresh).await.is_err());
        let learned = dns.hooks.learned.lock().unwrap();
        assert_eq!(learned.len(), 2, "A and AAAA");
        assert!(
            learned
                .iter()
                .all(|(names, ..)| names == &["alias.test", "end.test"])
        );
    }

    proptest! {
        #[test]
        fn hostile_replies_do_not_panic(
            noise in prop::collection::vec(any::<u8>(), 0..300),
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..8),
        ) {
            let query = query("n0.test.", RecordType::A);
            let answers = vec![cname("n0.test.", "b.test."), a("b.test.", 1), https("b.test.", ".", 2)];
            let mut packet = reply(&query, answers, vec![a("x.test.", 3)]).to_vec().unwrap();
            for (index, byte) in changes {
                let index = index.index(packet.len());
                packet[index] = byte;
            }
            for packet in [noise, packet] {
                if let Ok(mut message) = Message::from_vec(&packet) {
                    let answer = resolve(&mut message, &query.queries[0]);
                    let left = message.all_sections().filter(|r| has_address(r)).count();
                    prop_assert!(answer.is_none_or(|a| a.addresses.len() >= left || left == 0
                        || message.answers.iter().any(|r| matches!(r.data, RData::HTTPS(_) | RData::SVCB(_)))));
                    let _ = failure(&message, ResponseCode::Refused);
                    let _ = message.to_vec();
                }
            }
        }
    }
}
