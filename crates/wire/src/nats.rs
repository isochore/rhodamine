//! NATS proxy that stamps published messages and observes delivered messages.

use std::fmt;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::io::{AsyncWriteExt, BufReader, split};

use crate::cloudevents::from_base64;
use crate::jsonrpc::parse;
use crate::kafka::{MessageHooks, TWO_ENVELOPES};

const HEADER: &str = "x-rhodamine-flow-bin";
const VERSION: &str = "NATS/1.0";
const MAX_LINE: usize = 64 << 10;
const MAX_PAYLOAD: usize = 64 << 20;
/// Space for the envelope in the payload limit that the server announces.
const HEADROOM: u64 = 2048;
const TLS_HANDSHAKE: u8 = 0x16;
const STORED_MESSAGE: &[u8] = br#"{"type":"io.nats.jetstream.api.v1.stream_msg_get_response""#;
/// JetStream operations that give no stored messages, or give them with their headers.
const OPERATIONS: &[&str] = &[
    "INFO",
    "STREAM.CREATE",
    "STREAM.UPDATE",
    "STREAM.NAMES",
    "STREAM.LIST",
    "STREAM.INFO",
    "STREAM.DELETE",
    "STREAM.PURGE",
    "STREAM.MSG.GET",
    "STREAM.MSG.DELETE",
    "DIRECT.GET",
    "CONSUMER.CREATE",
    "CONSUMER.DURABLE.CREATE",
    "CONSUMER.NAMES",
    "CONSUMER.LIST",
    "CONSUMER.INFO",
    "CONSUMER.DELETE",
    "CONSUMER.PAUSE",
    "CONSUMER.RESET",
    "CONSUMER.UNPIN",
    "CONSUMER.MSG.NEXT",
];

/// The connection changes to TLS, so the proxy cannot read the messages.
///
/// The client has the `INFO` line of the server. The proxy did not consume other bytes, so the
/// caller can apply the guards for opaque traffic and continue with a copy on the same streams.
pub struct Opaque {
    /// Bytes of the client that the caller must send to the server first.
    pub client: Vec<u8>,
}

impl fmt::Display for Opaque {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("the NATS connection changes to TLS")
    }
}

impl fmt::Debug for Opaque {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "Opaque({} bytes)", self.client.len())
    }
}

impl std::error::Error for Opaque {}

/// Copies a NATS client connection in both directions until one side fails or both sides end.
/// The error is [`Opaque`] if the connection changes to TLS.
pub async fn proxy<C, S>(client: C, server: S, hooks: &impl MessageHooks) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, mut client_write) = split(client);
    let (server_read, server_write) = split(server);
    let (mut client_read, mut server_read) =
        (BufReader::new(client_read), BufReader::new(server_read));

    let line = read_line(&mut server_read).await?;
    let line = line.context("the server sent no INFO")?;
    let (op, args) = split_op(&line);
    ensure!(op == "INFO", "the server sent no INFO");
    let info: Map<String, Value> = parse(args)?;
    let is_set = |name| info.get(name) == Some(&Value::Bool(true));
    if is_set("tls_required") {
        ensure!(
            server_read.buffer().is_empty(),
            "the server sent data before TLS"
        );
        client_write
            .write_all(format!("{line}\r\n").as_bytes())
            .await?;
        client_write.flush().await?;
        return Err(Opaque { client: Vec::new() }.into());
    }
    client_write.write_all(&limit_info(args)?).await?;
    client_write.flush().await?;
    if is_set("tls_available") && client_read.fill_buf().await?.first() == Some(&TLS_HANDSHAKE) {
        let client = client_read.buffer().to_vec();
        return Err(Opaque { client }.into());
    }

    tokio::try_join!(
        publish(client_read, server_write, hooks),
        deliver(server_read, client_write, hooks),
    )?;
    Ok(())
}

async fn publish(
    mut client: impl AsyncBufRead + Unpin,
    mut server: impl AsyncWrite + Unpin,
    hooks: &impl MessageHooks,
) -> Result<()> {
    let mut connected = false;
    while let Some(line) = read_line(&mut client).await? {
        let (op, args) = split_op(&line);
        // The server removes headers for a client that did not ask for them in CONNECT.
        ensure!(connected || op == "CONNECT", "an operation before CONNECT");
        match op.as_str() {
            "CONNECT" => {
                server.write_all(&require_headers(args)?).await?;
                connected = true;
            }
            "PUB" | "HPUB" => {
                let message = Message::read(&mut client, args, op == "HPUB", hooks).await?;
                let headers = Headers::parse(&message.headers)?;
                check_request(&message, &headers)
                    .inspect_err(|error| tracing::warn!(%error, "NATS request refused"))?;
                let topic = headers.subject.unwrap_or(message.subject);
                let digest = Sha256::digest(&message.payload).into();
                let envelope = hooks.stamp(topic, headers.event_id, digest)?;
                let envelope = STANDARD.encode(envelope);
                let block = format!("{}{HEADER}: {envelope}\r\n\r\n", headers.others);
                let total = block.len() + message.payload.len();
                let size = block.len();
                let command = format!("HPUB {} {size} {total}\r\n{block}", message.address);
                server.write_all(command.as_bytes()).await?;
                server.write_all(&message.payload).await?;
                server.write_all(b"\r\n").await?;
            }
            "SUB" | "UNSUB" | "PING" | "PONG" => {
                server.write_all(format!("{line}\r\n").as_bytes()).await?;
            }
            _ => bail!("a client operation is not known"),
        }
        server.flush().await?;
    }
    Ok(server.shutdown().await?)
}

async fn deliver(
    mut server: impl AsyncBufRead + Unpin,
    mut client: impl AsyncWrite + Unpin,
    hooks: &impl MessageHooks,
) -> Result<()> {
    while let Some(line) = read_line(&mut server).await? {
        let (op, args) = split_op(&line);
        match op.as_str() {
            "INFO" => client.write_all(&limit_info(args)?).await?,
            "MSG" | "HMSG" => {
                let message = Message::read(&mut server, args, op == "HMSG", hooks).await?;
                let _decoded = message
                    .is_response()
                    .then(|| hooks.reserve(2 * message.payload.len()));
                let _decoded = _decoded.transpose()?;
                if let Err(error) = observe(&message, hooks) {
                    tracing::warn!(%error, "NATS message rejected");
                    continue;
                }
                client.write_all(format!("{line}\r\n").as_bytes()).await?;
                client.write_all(message.headers.as_bytes()).await?;
                client.write_all(&message.payload).await?;
                client.write_all(b"\r\n").await?;
            }
            "PING" | "PONG" | "+OK" | "-ERR" => {
                client.write_all(format!("{line}\r\n").as_bytes()).await?;
            }
            _ => bail!("a server operation is not known"),
        }
        client.flush().await?;
    }
    Ok(client.shutdown().await?)
}

/// Refuses a message that makes the server send data without its envelope.
fn check_request(message: &Message, headers: &Headers) -> Result<()> {
    ensure!(
        !headers.has_trace,
        "the header Nats-Trace-Dest is not permitted"
    );
    ensure!(
        is_permitted(message.subject),
        "the JetStream operation is not permitted"
    );
    // The server can map each subject to an operation, but it does not change the payload.
    ensure!(
        !asks_without_headers(&message.payload),
        "a request with no_hdr or deliver_subject is not permitted"
    );
    Ok(())
}

fn is_permitted(subject: &str) -> bool {
    let Some(rest) = subject.strip_prefix("$JS.") else {
        return true;
    };
    if rest.starts_with("ACK.") || rest.starts_with("FC.") {
        return true;
    }
    let in_domain = || rest.split_once('.')?.1.strip_prefix("API.");
    let operation = rest.strip_prefix("API.").or_else(in_domain);
    let is = |name: &&str| {
        let rest = operation.and_then(|operation| operation.strip_prefix(*name));
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
    };
    OPERATIONS.iter().any(is)
}

/// Finds `no_hdr` of a read or `deliver_subject` of a snapshot in an object at the top level.
///
/// The server accepts more than one value and ignores the case of names. It also accepts text that
/// `serde_json` rejects, so this function does not need valid JSON.
fn asks_without_headers(payload: &[u8]) -> bool {
    let mut rest = payload.trim_ascii_start();
    if !rest.starts_with(b"{") && !rest.starts_with(b"null") {
        return false;
    }
    let mut depth = 0_usize;
    while let Some(start) = rest.iter().position(|b| b"{}[]\"".contains(b)) {
        let (byte, text) = (rest[start], &rest[start..]);
        rest = &text[1..];
        match byte {
            b'{' | b'[' => depth += 1,
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {
                let mut escaped = false;
                let end = rest.iter().position(|b| {
                    let is_end = *b == b'"' && !escaped;
                    escaped = *b == b'\\' && !escaped;
                    is_end
                });
                let Some(end) = end else { return false };
                rest = &rest[end + 1..];
                if depth == 1 && rest.trim_ascii_start().starts_with(b":") {
                    let name = serde_json::from_slice::<String>(&text[..end + 2]);
                    let name = name.unwrap_or_default().to_uppercase();
                    if name == "NO_HDR" || name == "DELIVER_SUBJECT" {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn observe(message: &Message, hooks: &impl MessageHooks) -> Result<()> {
    observe_parts(message.subject, &message.headers, &message.payload, hooks)?;
    // The JetStream API can return a stored message in JSON. Its label is in that JSON.
    if message.is_response() {
        #[derive(Deserialize)]
        struct Response {
            message: Option<Stored>,
        }
        #[derive(Deserialize)]
        struct Stored {
            subject: String,
            #[serde(default)]
            hdrs: String,
            #[serde(default)]
            data: String,
        }
        let response: Response = parse(utf8(&message.payload)?)?;
        if let Some(stored) = response.message {
            let headers = from_base64(&stored.hdrs)?;
            let payload = from_base64(&stored.data)?;
            // A stream can store an answer. The label of the message in it would be lost.
            ensure!(
                !payload.starts_with(STORED_MESSAGE),
                "a stored message is an answer with a stored message"
            );
            observe_parts(&stored.subject, utf8(&headers)?, &payload, hooks)?;
        }
    }
    Ok(())
}

fn observe_parts(
    subject: &str,
    headers: &str,
    payload: &[u8],
    hooks: &impl MessageHooks,
) -> Result<()> {
    let headers = Headers::parse(headers)?;
    let topic = headers.subject.unwrap_or(subject);
    let digest = Sha256::digest(payload).into();
    let envelope = match headers.envelopes[..] {
        [] => None,
        [envelope] => Some(from_base64(envelope)?),
        _ => Some(TWO_ENVELOPES.to_vec()),
    };
    hooks
        .observe(topic, headers.event_id, digest, envelope.as_deref())?
        .accepted()
}

/// Reads one line without its end. Gives nothing at the end of the stream.
async fn read_line(stream: &mut (impl AsyncBufRead + Unpin)) -> Result<Option<String>> {
    let mut line = Vec::new();
    let mut limited = stream.take(MAX_LINE as u64);
    limited.read_until(b'\n', &mut line).await?;
    if line.is_empty() {
        return Ok(None);
    }
    ensure!(
        line.pop() == Some(b'\n'),
        "a line is too long or has no end"
    );
    line.pop_if(|byte| *byte == b'\r');
    ensure!(!line.contains(&b'\r'), "a line has a carriage return");
    Ok(Some(utf8(&line)?.to_owned()))
}

// `FromUtf8Error` keeps the input, and this error does not.
fn utf8(bytes: &[u8]) -> Result<&str> {
    Ok(std::str::from_utf8(bytes)?)
}

fn split_op(line: &str) -> (String, &str) {
    let (op, args) = line.split_once([' ', '\t']).unwrap_or((line, ""));
    (op.to_ascii_uppercase(), args)
}

/// Lowers the payload limit, so that a client does not send a message that becomes too large.
fn limit_info(args: &str) -> Result<Vec<u8>> {
    let mut info: Map<String, Value> = parse(args)?;
    let headers = info.get("headers") == Some(&Value::Bool(true));
    ensure!(headers, "the NATS server does not support headers");
    if let Some(limit) = info.get_mut("max_payload") {
        let bytes = limit.as_u64().context("max_payload is not valid")?;
        *limit = bytes.saturating_sub(HEADROOM).into();
    }
    Ok(format!("INFO {}\r\n", Value::Object(info)).into_bytes())
}

fn require_headers(args: &str) -> Result<Vec<u8>> {
    let mut options: Map<String, Value> = parse(args)?;
    let headers = options.get("headers") == Some(&Value::Bool(true));
    ensure!(headers, "the NATS client does not support headers");
    // The server ignores the case of names and uses the last value.
    options.shift_remove("headers");
    options.insert("headers".to_owned(), true.into());
    Ok(format!("CONNECT {}\r\n", Value::Object(options)).into_bytes())
}

struct Message<'a> {
    subject: &'a str,
    address: String, // subject and reply subject
    headers: String,
    payload: Vec<u8>,
    _memory: Box<dyn Send>,
}

impl<'a> Message<'a> {
    /// Reads the arguments and the content of `PUB`, `HPUB`, `MSG`, or `HMSG`. The `address` is
    /// valid for a published message only.
    async fn read(
        stream: &mut (impl AsyncRead + Unpin),
        args: &'a str,
        has_headers: bool,
        hooks: &impl MessageHooks,
    ) -> Result<Self> {
        let mut args: Vec<&str> = args.split_ascii_whitespace().collect();
        let mut size = || -> Result<usize> {
            let size: usize = args.pop().context("a message has no size")?.parse()?;
            ensure!(size <= MAX_PAYLOAD, "a message is too large");
            Ok(size)
        };
        let total = size()?;
        let header = if has_headers { size()? } else { 0 };
        ensure!(header <= total, "the header size is not valid");
        ensure!((1..=3).contains(&args.len()), "the subject is not valid");

        // The adapter makes other text from the headers.
        let memory = hooks.reserve(total + 4 * header)?;
        let mut headers = Vec::with_capacity(header);
        let mut payload = Vec::with_capacity(total - header + 2);
        stream.take(header as u64).read_to_end(&mut headers).await?;
        let body = (total - header) as u64;
        stream.take(body + 2).read_to_end(&mut payload).await?;
        let complete = headers.len() == header && payload.len() as u64 == body + 2;
        ensure!(
            complete && payload.ends_with(b"\r\n"),
            "a message has no end"
        );
        payload.truncate(payload.len() - 2);
        Ok(Self {
            subject: args[0],
            address: args.join(" "),
            headers: utf8(&headers)?.to_owned(),
            payload,
            _memory: memory,
        })
    }

    /// Reports if the payload is a stored message in a response of the JetStream API.
    fn is_response(&self) -> bool {
        self.payload.starts_with(STORED_MESSAGE)
    }
}

#[derive(Default)]
struct Headers<'a> {
    /// The version line and all lines that are not envelopes.
    others: String,
    envelopes: Vec<&'a str>,
    event_id: &'a str,
    /// The original subject, if JetStream delivers a stored message on a different subject.
    subject: Option<&'a str>,
    /// The server copies the headers into an event for a different subject.
    has_trace: bool,
}

impl<'a> Headers<'a> {
    fn parse(block: &'a str) -> Result<Self> {
        let mut headers = Self::default();
        if block.is_empty() {
            headers.others = format!("{VERSION}\r\n");
            return Ok(headers);
        }
        let lines = block.strip_suffix("\r\n\r\n");
        let mut lines = lines.context("the headers have no end")?.split("\r\n");
        let version = lines.next().unwrap_or_default();
        ensure!(version.starts_with(VERSION), "the headers have no version");
        ensure!(!version.contains(['\r', '\n']), "a header has a line break");
        headers.others.extend([version, "\r\n"]);
        for line in lines {
            // A reader that is less strict could find an envelope after a single line break.
            ensure!(!line.contains(['\r', '\n']), "a header has a line break");
            let (name, value) = line.split_once(':').context("a header has no name")?;
            let (name, value) = (name.trim(), value.trim());
            if name.eq_ignore_ascii_case(HEADER) {
                headers.envelopes.push(value);
                continue;
            }
            if name.eq_ignore_ascii_case("ce-id") && headers.event_id.is_empty() {
                headers.event_id = value;
            }
            if name == "Nats-Subject" && headers.subject.is_none() {
                headers.subject = Some(value);
            }
            headers.has_trace |= name.eq_ignore_ascii_case("Nats-Trace-Dest");
            headers.others.extend([line, "\r\n"]);
        }
        Ok(headers)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use proptest::prelude::*;
    use tokio::io::{DuplexStream, duplex};

    use super::*;
    use crate::kafka::Delivery;

    type Seen = (String, String, [u8; 32], Option<Vec<u8>>);

    #[derive(Default)]
    struct Recorder {
        observed: Mutex<Vec<Seen>>,
        memory: Option<usize>,
    }

    impl MessageHooks for Recorder {
        fn stamp(&self, topic: &str, id: &str, digest: [u8; 32]) -> Result<Vec<u8>> {
            Ok([topic.as_bytes(), b"|", id.as_bytes(), b"|", &digest[..2]].concat())
        }

        fn observe(
            &self,
            topic: &str,
            id: &str,
            digest: [u8; 32],
            envelope: Option<&[u8]>,
        ) -> Result<Delivery> {
            ensure!(id != "undecided", "no key ring");
            if let Some(envelope) = envelope
                && envelope != self.stamp(topic, id, digest)?
            {
                return Ok(Delivery::Drop);
            }
            let envelope = envelope.map(<[u8]>::to_vec);
            let seen = (topic.into(), id.into(), digest, envelope);
            self.observed.lock().unwrap().push(seen);
            Ok(Delivery::Deliver)
        }

        fn reserve(&self, bytes: usize) -> Result<Box<dyn Send>> {
            ensure!(bytes <= self.memory.unwrap_or(usize::MAX), "no memory");
            Ok(Box::new(()))
        }
    }

    const INFO: &str = "INFO {\"headers\":true,\"max_payload\":1048576}\r\n";
    const CONNECT: &str = "CONNECT {\"headers\":true}\r\n";

    fn envelope(topic: &str, id: &str, payload: &[u8]) -> String {
        let digest = Sha256::digest(payload).into();
        let envelope = Recorder::default().stamp(topic, id, digest).unwrap();
        format!("{HEADER}: {}", STANDARD.encode(envelope))
    }

    fn message(op: &str, address: &str, headers: &[&str], payload: &str) -> String {
        let block = format!("NATS/1.0\r\n{}\r\n\r\n", headers.join("\r\n"));
        let total = block.len() + payload.len();
        format!(
            "{op} {address} {} {total}\r\n{block}{payload}\r\n",
            block.len()
        )
    }

    /// Runs the proxy on complete input of both sides. Gives its result, the bytes for the
    /// client, and the bytes for the server.
    async fn run(
        hooks: &Recorder,
        from_client: &str,
        from_server: &str,
    ) -> (Result<()>, String, String) {
        async fn side(mut stream: DuplexStream, input: &str) -> String {
            let _ = stream.write_all(input.as_bytes()).await;
            let _ = stream.shutdown().await;
            let mut output = String::new();
            stream.read_to_string(&mut output).await.unwrap();
            output
        }
        let (client, proxy_client) = duplex(1 << 20);
        let (proxy_server, server) = duplex(1 << 20);
        let run = async { proxy(proxy_client, proxy_server, hooks).await };
        tokio::join!(run, side(client, from_client), side(server, from_server))
    }

    #[tokio::test]
    async fn stamps_published_messages() {
        let a = envelope("a", "", b"hi");
        let b = envelope("b", "7", b"");
        let c = envelope("stored", "", b"x");
        for (published, expected) in [
            (
                "PUB a 2\r\nhi\r\n".to_owned(),
                message("HPUB", "a", &[&a], "hi"),
            ),
            (
                "pub\ta  reply\t2\nhi\r\n".to_owned(),
                message("HPUB", "a reply", &[&a], "hi"),
            ),
            (
                message(
                    "HPUB",
                    "b",
                    &["X-Rhodamine-Flow-Bin : Zm9y", "ce-id: 7", "K:v"],
                    "",
                ),
                message("HPUB", "b", &["ce-id: 7", "K:v", &b], ""),
            ),
            (
                message("HPUB", "c", &["Nats-Subject: stored"], "x"),
                message("HPUB", "c", &["Nats-Subject: stored", &c], "x"),
            ),
            (
                "SUB a.> q 1\r\nUNSUB 1 5\r\nPING\r\n".to_owned(),
                "SUB a.> q 1\r\nUNSUB 1 5\r\nPING\r\n".to_owned(),
            ),
        ] {
            let hooks = Recorder::default();
            let input = format!("{CONNECT}{published}");
            let (result, client, server) = run(&hooks, &input, INFO).await;
            result.unwrap();
            assert_eq!(
                client,
                "INFO {\"headers\":true,\"max_payload\":1046528}\r\n"
            );
            assert_eq!(server, format!("{CONNECT}{expected}"));
        }
    }

    #[tokio::test]
    async fn observes_delivered_messages() {
        let hooks = Recorder::default();
        let stored = format!("NATS/1.0\r\n{}\r\n\r\n", envelope("kv.x", "", b"secret"));
        let stored = format!(
            r#"{{"type":"io.nats.jetstream.api.v1.stream_msg_get_response","message":{{"subject":"kv.x","seq":1,"hdrs":"{}","data":"{}"}}}}"#,
            STANDARD.encode(stored),
            STANDARD.encode("secret"),
        );
        let direct = envelope("kv.y", "", b"v");
        let delivered = [
            "MSG a 1 2\r\nhi\r\n".to_owned(),
            message(
                "HMSG",
                "b 1 reply",
                &["ce-id: 7", &envelope("b", "7", b"x")],
                "x",
            ),
            message("HMSG", "_INBOX.1 2", &["Nats-Subject: kv.y", &direct], "v"),
            format!("MSG _INBOX.2 2 {}\r\n{stored}\r\n", stored.len()),
            "HMSG _INBOX.3 2 30 30\r\nNATS/1.0 503 No Responders\r\n\r\n\r\n".to_owned(),
            "PONG\r\n+OK\r\n-ERR 'x'\r\n".to_owned(),
        ]
        .concat();
        let (result, client, _) = run(&hooks, CONNECT, &format!("{INFO}{delivered}")).await;
        result.unwrap();
        assert!(client.ends_with(&delivered), "{client}");
        let observed = hooks.observed.into_inner().unwrap();
        let observed: Vec<_> = observed
            .iter()
            .map(|(topic, id, _, envelope)| (topic.as_str(), id.as_str(), envelope.is_some()))
            .collect();
        let expected = [
            ("a", "", false),
            ("b", "7", true),
            ("kv.y", "", true),
            ("_INBOX.2", "", false),
            ("kv.x", "", true),
            ("_INBOX.3", "", false),
        ];
        assert_eq!(observed, expected);
    }

    #[tokio::test]
    async fn drops_a_stored_message_in_a_stored_response() {
        let response = |payload: &str| {
            let message = STANDARD.encode(payload);
            let message = format!(r#"{{"subject":"a","seq":1,"data":"{message}"}}"#);
            let start = str::from_utf8(STORED_MESSAGE).unwrap();
            format!(r#"{start},"message":{message}}}"#)
        };
        for (payload, delivered) in [(response("x"), true), (response(&response("x")), false)] {
            let answer = format!("{INFO}MSG a 1 {}\r\n{payload}\r\n", payload.len());
            let (result, client, _) = run(&Recorder::default(), CONNECT, &answer).await;
            result.unwrap();
            assert_eq!(client.contains("MSG"), delivered, "{payload}");
        }
    }

    #[tokio::test]
    async fn refuses_requests_for_messages_without_headers() {
        let publish = async |subject: &str, payload: &str| {
            let input = format!(
                "{CONNECT}PUB {subject} r {}\r\n{payload}\r\n",
                payload.len()
            );
            let (result, _, server) = run(&Recorder::default(), &input, INFO).await;
            assert_eq!(result.is_ok(), server.contains("HPUB"), "{subject}");
            result.is_ok()
        };
        for subject in [
            "$JS.API.INFO",
            "$JS.API.STREAM.CREATE.S",
            "$JS.API.STREAM.NAMES",
            "$JS.API.STREAM.MSG.GET.S",
            "$JS.API.DIRECT.GET.S",
            "$JS.API.DIRECT.GET.S.orders.1",
            "$JS.API.CONSUMER.CREATE.S.c.orders.>",
            "$JS.API.CONSUMER.MSG.NEXT.S.c",
            "$JS.hub.API.CONSUMER.MSG.NEXT.S.c",
            "$JS.ACK.S.c.1.2.3.4.5",
            "$JS.ACK.API.c.1.2.3.4.5",
            "$JS.FC.S.c.x",
            "$KV.b.k",
            "orders",
        ] {
            assert!(publish(subject, "").await, "{subject}");
        }
        for subject in [
            "$JS.API.STREAM.SNAPSHOT.S",
            "$JS.hub.API.STREAM.SNAPSHOT.S",
            "$JS.API.STREAM.RESTORE.S",
            "$JS.SNAPSHOT.RESTORE.S.x",
            "$JS.API.STREAM.CREATED.S",
            "$JS.API.API.INFO",
            "$JS.a.b.API.INFO",
            "$JS.API",
            "$JS.",
        ] {
            assert!(!publish(subject, "").await, "{subject}");
        }
        for (payload, permitted) in [
            (r#"{"seq":1}"#, true),
            (r#"{"seq":1,"no_hdr":true}"#, false),
            (r#"{"deliver_subject":"x"}"#, false),
            (r#" {"a\"{":[{"b":"}"}],"No_\u0048dr" : true}"#, false),
            (r#"null {"seq":1} {"no_hdr":true}"#, false),
            (
                "{\"\\ud800\":\"\u{e9}\",\"deliver_\u{17f}ubject\":\"x\"}",
                false,
            ),
            (r#"{"seq":1,"no_hdr":true"#, false),
            (r#"{"config":{"deliver_subject":"x"}}"#, true),
            (r#"{"a":"no_hdr","b":["no_hdr"]}"#, true),
            (r#"[{"no_hdr":true}]"#, true),
            (r#"{"a":"\"no_hdr\":true"}"#, true),
            (r#"the "no_hdr": {"no_hdr":true}"#, true),
            (r#"{"no_hdr"#, true),
        ] {
            for subject in ["$JS.API.STREAM.MSG.GET.S", "mapped"] {
                assert_eq!(publish(subject, payload).await, permitted, "{payload}");
            }
        }
    }

    #[tokio::test]
    async fn drops_a_message_that_is_not_valid() {
        let hooks = Recorder::default();
        let delivered = [
            message("HMSG", "b 1", &[&envelope("other", "", b"x")], "x"),
            message("HMSG", "b 1", &["x-rhodamine-flow-bin: !"], "x"),
            message("HMSG", "b 1", &["ce-id: undecided"], "x"),
            message(
                "HMSG",
                "b 1",
                &[&envelope("b", "", b"x"), &envelope("b", "", b"x")],
                "x",
            ),
            "MSG b 1 1\r\ny\r\n".to_owned(),
        ]
        .concat();
        let (result, client, _) = run(&hooks, CONNECT, &format!("{INFO}{delivered}")).await;
        result.unwrap();
        assert!(client.ends_with("}\r\nMSG b 1 1\r\ny\r\n"), "{client}");
    }

    #[tokio::test]
    async fn forces_headers_for_the_client() {
        let connect = "CONNECT {\"HEADERS\":false,\"headers\":true,\"header\u{17f}\":false}\r\n";
        let (result, _, server) = run(&Recorder::default(), connect, INFO).await;
        result.unwrap();
        assert!(server.ends_with(",\"headers\":true}\r\n"), "{server}");
    }

    #[tokio::test]
    async fn fails_closed() {
        let break_in_value = message("HPUB", "a", &["K: v\nx-rhodamine-flow-bin: Zm9y"], "");
        let trace = message("HPUB", "a", &["K: secret", "Nats-Trace-Dest: b"], "");
        let no_headers = "INFO {\"headers\":false,\"max_payload\":1}\r\n";
        for (case, from_client, from_server) in [
            ("server without headers", "", no_headers),
            ("no INFO", "", "PING\r\n"),
            (
                "client without headers",
                "CONNECT {\"headers\":false}\r\n",
                INFO,
            ),
            ("no CONNECT", "SUB a 1\r\n", INFO),
            (
                "unknown operation",
                "CONNECT {\"headers\":true}\r\nsecret a\r\n",
                INFO,
            ),
            ("line break", &format!("{CONNECT}{break_in_value}"), INFO),
            ("trace", &format!("{CONNECT}{trace}"), INFO),
            ("bad size", &format!("{CONNECT}HPUB a 9 2\r\nhi\r\n"), INFO),
            (
                "large size",
                &format!("{CONNECT}PUB a 999999999999\r\n"),
                INFO,
            ),
            ("no payload end", &format!("{CONNECT}PUB a 2\r\nhi!!"), INFO),
            (
                "long line",
                &format!("{CONNECT}SUB {} 1\r\n", "a".repeat(MAX_LINE)),
                INFO,
            ),
        ] {
            let (result, _, server) = run(&Recorder::default(), from_client, from_server).await;
            let error = result.expect_err(case);
            assert!(!format!("{error:?}").contains("secret"), "{case}");
            assert!(["", CONNECT].contains(&server.as_str()), "{case}: {server}");
        }
    }

    #[tokio::test]
    async fn stops_at_the_memory_limit() {
        let stored = r#"{"type":"io.nats.jetstream.api.v1.stream_msg_get_response"}"#;
        let stored = format!("{INFO}MSG a 1 {}\r\n{stored}\r\n", stored.len());
        let (publish, deliver) = ("PUB a 100\r\n", "MSG a 1 100\r\n");
        for (from_client, from_server) in [
            (format!("{CONNECT}{publish}"), INFO.to_owned()),
            (CONNECT.to_owned(), format!("{INFO}{deliver}")),
            (CONNECT.to_owned(), stored),
        ] {
            let hooks = Recorder {
                memory: Some(99),
                ..Recorder::default()
            };
            let (result, client, _) = run(&hooks, &from_client, &from_server).await;
            assert_eq!(result.unwrap_err().to_string(), "no memory");
            assert!(!client.contains("MSG"));
        }
    }

    #[tokio::test]
    async fn reports_tls() {
        for (info, from_client, buffered) in [
            ("INFO {\"tls_required\":true}\r\n", "\u{16}\u{3}\u{1}", ""),
            (
                "INFO {\"headers\":true,\"tls_available\":true}\r\n",
                "\u{16}\u{3}\u{1}",
                "\u{16}\u{3}\u{1}",
            ),
        ] {
            let (result, client, server) = run(&Recorder::default(), from_client, info).await;
            let opaque = result.unwrap_err().downcast::<Opaque>().unwrap();
            assert_eq!(opaque.client, buffered.as_bytes());
            assert_eq!((client.as_str(), server.as_str()), (info, ""));
        }
    }

    proptest! {
        #[test]
        fn hostile_input_does_not_panic(
            parts in prop::collection::vec(prop::sample::select(vec![
                CONNECT, "PUB a 2\r\nhi\r\n", "HPUB a 12 12\r\nNATS/1.0\r\n\r\n\r\n", "HPUB",
                "MSG a 1 2\r\nhi\r\n", "HMSG a 1 12 13\r\nNATS/1.0\r\n\r\nx\r\n", "INFO {}\r\n",
                " ", "\r\n", "\n", "NATS/1.0", ":", "0", "9", "-1", "+OK", "\u{e9}", INFO,
                "x-rhodamine-flow-bin: Zm9y\r\n", "a", "\t", "PUB a 9\r\n{\"\\\"{}\":[\r\n",
            ]), 0..16),
        ) {
            let runtime = tokio::runtime::Builder::new_current_thread().build().unwrap();
            runtime.block_on(async {
                let (hooks, input) = (Recorder::default(), parts.concat());
                let _ = run(&hooks, &format!("{CONNECT}{input}"), INFO).await;
                let _ = run(&hooks, CONNECT, &format!("{INFO}{input}")).await;
                let _ = run(&hooks, CONNECT, &input).await;
            });
            let _ = Headers::parse(&parts.concat());
        }
    }
}
