//! Labels of messages that a broker stores, and of the bodies of MCP and A2A responses.

use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use anyhow::{Result, bail};
use bytes::Bytes;
use http_body::{Body as HttpBody, Frame};
use http_body_util::BodyExt;
use lattice::proto::{FlowEnvelope, Usage};
use lattice::{VerifyError, decode_header, message_binding};
use prost::Message;

use crate::jsonrpc::Events;
use crate::kafka::{Delivery, MessageHooks};
use crate::pod::Reservation;
use crate::relay::{Gate, Intake, denied};
use crate::sync::{lock, read};
use crate::tls::Channel;
use crate::web::{self, Body};

/// Stamps and reads `STORED` envelopes for one connection or one request.
pub struct Messages {
    gate: Mutex<Gate>,
    intake: Arc<Mutex<Intake>>,
}

impl Messages {
    /// Makes the hooks. If the gate has the label of a request, all messages get that label.
    pub fn new(gate: Gate, intake: Arc<Mutex<Intake>>) -> Self {
        Self {
            gate: Mutex::new(gate),
            intake,
        }
    }
}

impl MessageHooks for Messages {
    fn reserve(&self, bytes: usize) -> Result<Box<dyn Send>> {
        let gate = lock(&self.gate);
        Ok(Box::new(gate.subject.pod.reserve(&gate.node, bytes)?))
    }

    fn stamp(&self, topic: &str, event_id: &str, payload_sha256: [u8; 32]) -> Result<Vec<u8>> {
        let mut gate = lock(&self.gate);
        let label = match gate.sent {
            Some(label) => label,
            None => gate.label()?,
        };
        if gate.check(label)?.is_some() {
            return Err(denied("a guard does not accept the label of a message").into());
        }
        let binding = message_binding(topic, event_id, &payload_sha256);
        Ok(gate
            .node
            .sign(&gate.subject.pod, Usage::Stored, label, binding, None)?
            .encode_to_vec())
    }

    fn observe(
        &self,
        topic: &str,
        event_id: &str,
        payload_sha256: [u8; 32],
        envelope: Option<&[u8]>,
    ) -> Result<Delivery> {
        let mut intake = lock(&self.intake);
        // A message without an envelope has the label of the broker.
        intake.chunk()?;
        let Some(envelope) = envelope else {
            return Ok(Delivery::Deliver);
        };
        let binding = message_binding(topic, event_id, &payload_sha256);
        let verified = FlowEnvelope::decode(envelope)
            .map_err(|_| VerifyError::Malformed)
            .and_then(|e| {
                Ok((
                    intake.node.verify(&e, Usage::Stored, &binding, None)?,
                    e.source_workload_id,
                ))
            });
        match verified {
            Ok((label, source)) => {
                intake.join(label, vec![source])?;
                Ok(Delivery::Deliver)
            }
            // The controller can have a new key or a new dictionary that did not arrive.
            Err(
                VerifyError::UnknownKey | VerifyError::KeyExpired | VerifyError::DictionaryEpoch,
            ) if !read(&intake.node.store).current => {
                bail!("there is no current key ring")
            }
            Err(error) => {
                intake
                    .node
                    .rejected(&intake.subject.pod, &intake.about, error.as_str());
                Ok(Delivery::Drop)
            }
        }
    }
}

/// The envelopes in one HTTP message. The body can carry a copy of the envelope in the header.
pub struct Envelopes {
    usage: Usage,
    binding: [u8; 32],
    channel: Option<Arc<Channel>>,
    header: Option<FlowEnvelope>,
}

/// Removes the parts of an envelope that its copy in a body does not have.
fn without_destination(envelope: FlowEnvelope) -> FlowEnvelope {
    FlowEnvelope {
        key_epoch: 0,
        destination: Vec::new(),
        signature: Vec::new(),
        ..envelope
    }
}

impl Envelopes {
    /// Makes the state for a message with this binding, which came through `channel`.
    pub fn new(usage: Usage, binding: [u8; 32], channel: Option<Arc<Channel>>) -> Self {
        Self {
            usage,
            binding,
            channel,
            header: None,
        }
    }

    fn open(&self, intake: &mut Intake, value: &[u8]) -> io::Result<FlowEnvelope> {
        let verified = decode_header(value).and_then(|e| {
            let channel = self.channel.as_deref();
            let label = intake.node.verify(&e, self.usage, &self.binding, channel)?;
            Ok((label, e))
        });
        match verified {
            Ok((label, envelope)) => {
                intake.join(label, vec![envelope.source_workload_id.clone()])?;
                Ok(envelope)
            }
            Err(error) => {
                intake
                    .node
                    .rejected(&intake.subject.pod, &intake.about, error.as_str());
                Err(io::Error::new(io::ErrorKind::InvalidData, error.as_str()))
            }
        }
    }

    /// Verifies the envelope in the header, and joins its label.
    pub fn header(&mut self, intake: &mut Intake, value: &[u8]) -> io::Result<FlowEnvelope> {
        let envelope = self.open(intake, value)?;
        self.header = Some(without_destination(envelope.clone()));
        Ok(envelope)
    }

    /// Verifies the envelopes from a body, and joins their labels. Returns the first new one.
    pub fn body(&self, intake: &mut Intake, values: &[String]) -> io::Result<Option<FlowEnvelope>> {
        // The label of a copy came with the header.
        let is_copy = |value: &&String| {
            let envelope = decode_header(value.as_bytes()).ok();
            self.header.is_some() && envelope.map(without_destination) == self.header
        };
        let mut first = None;
        for value in values.iter().filter(|v| !is_copy(v)) {
            let envelope = self.open(intake, value.as_bytes())?;
            first.get_or_insert(envelope);
        }
        Ok(first)
    }
}

/// A stream of server-sent events without the envelopes of a different component.
pub struct EventStream {
    body: Body,
    events: Option<Events>,
    memory: Reservation,
    envelopes: Envelopes,
    intake: Intake,
    trailers: Option<Frame<Bytes>>,
}

impl EventStream {
    /// Wraps the body of a response.
    pub fn wrap(body: Body, envelopes: Envelopes, intake: Intake) -> io::Result<Body> {
        let stream = Self {
            body,
            events: Some(Events::default()),
            memory: intake.subject.pod.reserve(&intake.node, 0)?,
            envelopes,
            intake,
            trailers: None,
        };
        Ok(stream.boxed_unsync())
    }

    fn accept(&mut self, (data, found): (Vec<u8>, Vec<String>)) -> Result<Option<Frame<Bytes>>> {
        self.envelopes.body(&mut self.intake, &found)?;
        self.memory
            .resize(self.events.as_ref().map_or(0, Events::capacity))?;
        if data.is_empty() {
            return Ok(None);
        }
        let Intake { node, subject, .. } = &self.intake;
        Ok(Some(Frame::data(web::held(node, &subject.pod, data)?)))
    }
}

impl HttpBody for EventStream {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        let this = &mut *self;
        while let Some(events) = &mut this.events {
            let frame = ready!(Pin::new(&mut this.body).poll_frame(cx)).transpose()?;
            this.intake.chunk()?;
            let data = frame.map(Frame::into_data);
            let chunk = data.iter().flatten().map(Bytes::len).sum::<usize>();
            this.memory
                .resize(Events::COPIES * (events.pending() + chunk))?;
            let output = match data {
                Some(Ok(chunk)) => events.push(&chunk)?,
                rest => {
                    this.trailers = rest.and_then(Result::err);
                    this.events.take().unwrap_or_default().finish()?
                }
            };
            if let Some(frame) = this.accept(output)? {
                return Poll::Ready(Some(Ok(frame)));
            }
        }
        Poll::Ready(this.trailers.take().map(Ok))
    }
}
