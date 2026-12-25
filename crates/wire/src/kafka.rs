//! Kafka proxy that stamps the records of `Produce` requests, observes the records of `Fetch`
//! responses, and removes the records that a hook drops.
//!
//! It reads these two messages in place and not into the structures of `kafka-protocol`. A small
//! hostile frame can make those structures many times larger than the frame, and a new encoding
//! could change fields that the proxy does not own.

use std::borrow::Cow;
use std::io::{self, Read, Write};

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use kafka_protocol::messages::{ApiKey, ApiVersionsResponse};
use kafka_protocol::protocol::{Decodable, Encodable};
use lz4_flex::frame::{BlockMode, BlockSize, FrameDecoder, FrameEncoder, FrameInfo};
use prost::encoding::encode_varint;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::io::{AsyncWriteExt, BufReader, copy, split};
use tokio::sync::mpsc;
use tokio::task::yield_now;

const HEADER: &str = "x-rhodamine-flow-bin";
/// A message with more than one envelope has this value in their place. It is not a valid envelope.
pub const TWO_ENVELOPES: &[u8] = b"\xff";
const MAX_FRAME: usize = 100 << 20;
const MAX_CONTROL_FRAME: usize = 1 << 20;
/// Size of the records of a batch without compression. A batch of this size must fit in the memory
/// limit of a pod, or one producer could stop a consumer.
const MAX_BATCH: usize = 32 << 20;
const MAX_EVENT_ID: usize = 64 << 10;
const MAX_IN_FLIGHT: usize = 1024;
const RECORDS_PER_TURN: u32 = 64;
// From version 13, both messages have topic IDs and no names. A client can learn an ID on a
// different connection, so the proxy could not always find the name for the binding.
const MAX_PRODUCE: i16 = 12;
const MAX_FETCH: i16 = 12;

/// Tells an adapter if the pod can receive a message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    /// The pod receives the message.
    Deliver,
    /// The envelope is not valid, so the pod does not receive the message.
    Drop,
}

impl Delivery {
    /// Makes an error from a dropped message, for a protocol that rejects one message at a time.
    pub(crate) fn accepted(self) -> Result<()> {
        ensure!(self == Self::Deliver, "the envelope is not valid");
        Ok(())
    }
}

/// Signs and checks the label of each message in a broker protocol.
pub trait MessageHooks: Send + Sync {
    /// Gives a signed envelope for a message that the pod sends.
    fn stamp(&self, topic: &str, event_id: &str, payload_sha256: [u8; 32]) -> Result<Vec<u8>>;

    /// Joins the label of a message before the pod receives it. An error means that the hook
    /// cannot decide now, and the pod can read the message again later.
    fn observe(
        &self,
        topic: &str,
        event_id: &str,
        payload_sha256: [u8; 32],
        envelope: Option<&[u8]>,
    ) -> Result<Delivery>;

    /// Takes a part of the memory limit of the pod. The part returns when the value drops.
    fn reserve(&self, bytes: usize) -> Result<Box<dyn Send>>;
}

/// Data that takes its size from the memory limit of the pod before it grows.
struct Buffer<'h, H> {
    data: Vec<u8>,
    limit: usize,
    /// The number of copies of the data that exist at the same time.
    copies: usize,
    hooks: &'h H,
    parts: Vec<Box<dyn Send>>,
    full: Option<Full>,
}

/// The reason why a [`Buffer`] could not grow.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Full {
    Limit,
    PodMemory,
}

impl<'h, H: MessageHooks> Buffer<'h, H> {
    fn new(limit: usize, hooks: &'h H) -> Self {
        Self {
            data: Vec::new(),
            limit,
            copies: 1,
            hooks,
            parts: Vec::new(),
            full: None,
        }
    }

    /// Makes space for more bytes.
    fn grow(&mut self, bytes: usize) -> Result<()> {
        let needed = self.data.len().saturating_add(bytes);
        if needed > self.limit {
            self.full = Some(Full::Limit);
            bail!("the data is too large");
        }
        let capacity = self.data.capacity();
        if needed > capacity {
            let target = (needed + needed / 4).max(4096).min(self.limit);
            let part = self.hooks.reserve(self.copies * (target - capacity));
            self.full = part.is_err().then_some(Full::PodMemory);
            self.parts.push(part?);
            self.data.reserve_exact(target - self.data.len());
        }
        Ok(())
    }

    fn extend(&mut self, bytes: &[u8]) -> Result<()> {
        self.grow(bytes.len())?;
        self.data.extend_from_slice(bytes);
        Ok(())
    }

    /// Adds a Kafka field that is not null.
    fn put_bytes(&mut self, bytes: &[u8], flexible: bool) -> Result<()> {
        if flexible {
            let mut length = Vec::new();
            encode_varint(u32::try_from(bytes.len() + 1)?.into(), &mut length);
            self.extend(&length)?;
        } else {
            self.extend(&i32::try_from(bytes.len())?.to_be_bytes())?;
        }
        self.extend(bytes)
    }
}

impl<H: MessageHooks> Write for Buffer<'_, H> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.extend(bytes).map_err(io::Error::other)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Pending {
    api: ApiKey,
    version: i16,
    correlation: [u8; 4],
}

/// Copies a Kafka connection in both directions until one side fails or both sides end.
pub async fn proxy<C, S>(client: C, server: S, hooks: &impl MessageHooks) -> Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin,
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (client_read, client_write) = split(client);
    let (server_read, server_write) = split(server);
    let (sent, pending) = mpsc::channel(MAX_IN_FLIGHT);
    tokio::try_join!(
        requests(BufReader::new(client_read), server_write, sent, hooks),
        responses(BufReader::new(server_read), client_write, pending, hooks),
    )?;
    Ok(())
}

async fn requests(
    mut client: impl AsyncBufRead + Unpin,
    mut server: impl AsyncWrite + Unpin,
    sent: mpsc::Sender<Pending>,
    hooks: &impl MessageHooks,
) -> Result<()> {
    while !client.fill_buf().await?.is_empty() {
        let mut head = [0; 8];
        let rest = frame_size(&mut client, head.len()).await?;
        client.read_exact(&mut head).await?;
        let [k0, k1, v0, v1, correlation @ ..] = head;
        let (key, version) = (i16::from_be_bytes([k0, k1]), i16::from_be_bytes([v0, v1]));
        let Ok(api) = ApiKey::try_from(key) else {
            bail!("the API key {key} is not known");
        };
        if !is_readable(api, version) {
            bail!("the proxy cannot read {api:?} version {version}");
        }
        let pending = Pending {
            api,
            version,
            correlation,
        };
        if api == ApiKey::Produce {
            let (frame, acks) = {
                let frame = read_frame(&mut client, &head, rest, hooks).await?;
                stamp_produce(&frame.data, version, hooks).await?
            };
            // The broker does not send a response if acks is 0.
            if acks != 0 {
                sent.send(pending).await?;
            }
            write_frame(&mut server, &frame.data).await?;
        } else {
            sent.send(pending).await?;
            pass(&mut client, &mut server, &head, rest).await?;
        }
        server.flush().await?;
    }
    Ok(server.shutdown().await?)
}

async fn responses(
    mut server: impl AsyncBufRead + Unpin,
    mut client: impl AsyncWrite + Unpin,
    mut pending: mpsc::Receiver<Pending>,
    hooks: &impl MessageHooks,
) -> Result<()> {
    while !server.fill_buf().await?.is_empty() {
        let mut head = [0; 4];
        let rest = frame_size(&mut server, head.len()).await?;
        server.read_exact(&mut head).await?;
        let request = pending.try_recv().context("a response has no request")?;
        ensure!(request.correlation == head, "a response is out of order");
        match request.api {
            ApiKey::Fetch => {
                let frame = read_frame(&mut server, &head, rest, hooks).await?;
                let changed = observe_fetch(&frame.data, request.version, hooks).await?;
                write_frame(&mut client, &changed.unwrap_or(frame).data).await?;
            }
            ApiKey::ApiVersions => {
                ensure!(rest <= MAX_CONTROL_FRAME, "a frame is too large");
                let frame = read_frame(&mut server, &head, rest, hooks).await?;
                let _memory = hooks.reserve(rest)?;
                let frame = limit_versions(&frame.data, request.version)?;
                write_frame(&mut client, &frame).await?;
            }
            _ => pass(&mut server, &mut client, &head, rest).await?,
        }
        client.flush().await?;
    }
    Ok(client.shutdown().await?)
}

/// Reads the length field. Gives the number of bytes after the part of `head` bytes.
async fn frame_size(stream: &mut (impl AsyncRead + Unpin), head: usize) -> Result<usize> {
    let size = usize::try_from(stream.read_i32().await?)?;
    ensure!(size <= MAX_FRAME, "a frame is too large");
    size.checked_sub(head).context("a frame is too short")
}

async fn read_frame<'h, H: MessageHooks>(
    stream: &mut (impl AsyncRead + Unpin),
    head: &[u8],
    rest: usize,
    hooks: &'h H,
) -> Result<Buffer<'h, H>> {
    let mut frame = Buffer::new(head.len() + rest, hooks);
    frame.extend(head)?;
    frame.grow(rest)?;
    let read = stream
        .take(rest as u64)
        .read_to_end(&mut frame.data)
        .await?;
    ensure!(read == rest, "the connection ended in a frame");
    Ok(frame)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> Result<()> {
    stream.write_i32(frame.len().try_into()?).await?;
    Ok(stream.write_all(frame).await?)
}

async fn pass(
    from: &mut (impl AsyncRead + Unpin),
    to: &mut (impl AsyncWrite + Unpin),
    head: &[u8],
    rest: usize,
) -> Result<()> {
    to.write_i32((head.len() + rest).try_into()?).await?;
    to.write_all(head).await?;
    let copied = copy(&mut from.take(rest as u64), to).await?;
    ensure!(copied == rest as u64, "the connection ended in a frame");
    Ok(())
}

/// Gives the last version that the proxy can read. APIs that move records in a different format
/// have none.
fn last_version(api: ApiKey) -> Option<i16> {
    match api {
        ApiKey::Produce => Some(MAX_PRODUCE),
        ApiKey::Fetch => Some(MAX_FETCH),
        ApiKey::ShareFetch | ApiKey::FetchSnapshot | ApiKey::Envelope => None,
        _ => Some(i16::MAX),
    }
}

fn is_readable(api: ApiKey, version: i16) -> bool {
    let first = match api {
        ApiKey::Produce => 3,
        ApiKey::Fetch => 4,
        // After version 0, the client sends SASL tokens without a request header.
        ApiKey::SaslHandshake => 1,
        _ => 0,
    };
    last_version(api).is_some_and(|last| (first..=last).contains(&version))
}

/// Removes versions that the proxy cannot read. The first version does not change, because
/// librdkafka uses it to find the features of a broker.
fn limit_versions(frame: &[u8], version: i16) -> Result<Vec<u8>> {
    const UNSUPPORTED_VERSION: [u8; 2] = 35i16.to_be_bytes();
    let (head, body) = frame.split_at(4);
    // A broker that does not support the request version answers with version 0.
    let version = if body.starts_with(&UNSUPPORTED_VERSION) {
        0
    } else {
        version
    };
    let mut body = Bytes::copy_from_slice(body);
    let Ok(mut response) = ApiVersionsResponse::decode(&mut body, version) else {
        bail!("an ApiVersions response with version {version} is not valid");
    };
    response.api_keys.retain_mut(|api| {
        let last = ApiKey::try_from(api.api_key).ok().and_then(last_version);
        last.is_some_and(|last| {
            api.max_version = api.max_version.min(last);
            api.min_version <= api.max_version
        })
    });
    let mut frame = head.to_vec();
    response.encode(&mut frame, version)?;
    Ok(frame)
}

async fn stamp_produce<'h, H: MessageHooks>(
    frame: &[u8],
    version: i16,
    hooks: &'h H,
) -> Result<(Buffer<'h, H>, i16)> {
    let mut input = Reader::new(frame, version >= 9);
    input.take(8)?;
    let client_id = input.i16()?;
    input.take(client_id.max(0) as usize)?;
    input.tags()?;
    input.string()?; // transactional ID
    let acks = input.i16()?;
    input.take(4)?;
    let mut output = Buffer::new(usize::MAX, hooks);
    let mut copied = 0;
    for _ in 0..input.length()?.unwrap_or(0) {
        let topic = input.string()?.context("a topic has no name")?;
        for _ in 0..input.length()?.unwrap_or(0) {
            input.take(4)?;
            let start = input.at;
            if let Some(records) = input.bytes()? {
                let records = stamp_records(topic, records, hooks).await?;
                output.extend(&frame[copied..start])?;
                output.put_bytes(&records.data, input.flexible)?;
                copied = input.at;
            }
            input.tags()?;
        }
        input.tags()?;
    }
    input.tags()?;
    ensure!(input.is_empty(), "a request has data after its end");
    output.extend(&frame[copied..])?;
    Ok((output, acks))
}

/// Observes all records. Gives the frame for the client, if it is different from the input.
async fn observe_fetch<'h, H: MessageHooks>(
    frame: &[u8],
    version: i16,
    hooks: &'h H,
) -> Result<Option<Buffer<'h, H>>> {
    let mut input = Reader::new(frame, version >= 12);
    input.take(4)?;
    input.tags()?;
    input.take(if version >= 7 { 10 } else { 4 })?; // throttle time, error, session
    let mut output = Buffer::new(usize::MAX, hooks);
    let mut copied = 0;
    let mut room = 2 * frame.len();
    for _ in 0..input.length()?.unwrap_or(0) {
        let topic = input.string()?.context("a topic has no name")?;
        for _ in 0..input.length()?.unwrap_or(0) {
            input.take(if version >= 5 { 30 } else { 22 })?; // index, error, offsets
            for _ in 0..input.length()?.unwrap_or(0) {
                input.take(16)?; // aborted transaction
                input.tags()?;
            }
            if version >= 11 {
                input.take(4)?; // preferred replica
            }
            let start = input.at;
            if let Some(records) = input.bytes()?
                && let Some(records) = observe_records(topic, records, &mut room, hooks).await?
            {
                output.extend(&frame[copied..start])?;
                output.put_bytes(&records.data, input.flexible)?;
                copied = input.at;
            }
            input.tags()?;
        }
        input.tags()?;
    }
    input.tags()?;
    ensure!(input.is_empty(), "a response has data after its end");
    if copied == 0 {
        return Ok(None);
    }
    output.extend(&frame[copied..])?;
    Ok(Some(output))
}

/// A record batch with format version 2.
struct Batch<'a> {
    header: &'a [u8],
    records: &'a [u8],
}

impl<'a> Batch<'a> {
    const HEADER: usize = 61;
    const LENGTH: usize = 12; // size of the fields up to and including the length field
    const CRC: usize = 17;
    const ATTRIBUTES: usize = 21;
    const COUNT: usize = 57;

    /// Splits the first batch from the input. Gives nothing if the batch is not complete.
    fn split(input: &'a [u8]) -> Result<Option<(Self, &'a [u8])>> {
        if let Some(format) = input.get(16) {
            ensure!(*format == 2, "the record format {format} is not supported");
        }
        let Some(length) = input.get(8..Self::LENGTH) else {
            return Ok(None);
        };
        let length = usize::try_from(i32::from_be_bytes(length.try_into()?))?;
        ensure!(
            length >= Self::HEADER - Self::LENGTH,
            "a batch is too short"
        );
        let Some((batch, rest)) = input.split_at_checked(Self::LENGTH + length) else {
            return Ok(None);
        };
        let (header, records) = batch.split_at(Self::HEADER);
        Ok(Some((Self { header, records }, rest)))
    }

    fn attributes(&self) -> u8 {
        self.header[Self::ATTRIBUTES + 1]
    }

    /// Gives the records without compression, after [`inflate`] with this buffer.
    fn raw<'b, H>(&'b self, buffer: &'b Buffer<'_, H>) -> &'b [u8] {
        match self.attributes() & 7 {
            0 => self.records,
            _ => &buffer.data,
        }
    }

    fn is_control(&self) -> bool {
        self.attributes() & 0x20 != 0
    }

    fn count(&self) -> Result<u32> {
        let count = self.header[Self::COUNT..].try_into()?;
        Ok(i32::from_be_bytes(count).try_into()?)
    }

    fn crc_is_valid(&self) -> bool {
        let crc = crc32c(&self.header[Self::ATTRIBUTES..], self.records);
        self.header[Self::CRC..Self::ATTRIBUTES] == crc.to_be_bytes()
    }

    /// Writes the batch with different records. All other fields stay the same, but a batch without
    /// records has no compression: librdkafka aborts if it has. Compaction writes the same.
    fn write<H: MessageHooks>(
        &self,
        count: u32,
        records: &[u8],
        output: &mut Buffer<'_, H>,
    ) -> Result<()> {
        let start = output.data.len();
        output.extend(self.header)?;
        if count > 0 {
            deflate(self.attributes(), records, output)?;
        }
        let (header, records) = output.data[start..].split_at_mut(Self::HEADER);
        if count == 0 {
            header[Self::ATTRIBUTES + 1] &= !7;
        }
        let length = Self::HEADER - Self::LENGTH + records.len();
        header[8..Self::LENGTH].copy_from_slice(&i32::try_from(length)?.to_be_bytes());
        header[Self::COUNT..].copy_from_slice(&count.to_be_bytes());
        let crc = crc32c(&header[Self::ATTRIBUTES..], records);
        header[Self::CRC..Self::ATTRIBUTES].copy_from_slice(&crc.to_be_bytes());
        Ok(())
    }
}

fn crc32c(header: &[u8], records: &[u8]) -> u32 {
    let mut digest = crc_fast::Digest::new(crc_fast::CrcAlgorithm::Crc32Iscsi);
    digest.update(header);
    digest.update(records);
    digest.finalize() as u32
}

async fn stamp_records<'h, H: MessageHooks>(
    topic: &str,
    mut input: &[u8],
    hooks: &'h H,
) -> Result<Buffer<'h, H>> {
    let mut output = Buffer::new(usize::MAX, hooks);
    while !input.is_empty() {
        let (batch, rest) = Batch::split(input)?.context("a batch is not complete")?;
        input = rest;
        ensure!(batch.crc_is_valid(), "the checksum of a batch is wrong");
        ensure!(!batch.is_control(), "a client cannot send a control batch");
        let mut stamped = Buffer::new(MAX_BATCH, hooks);
        let count = batch.count()?;
        {
            let mut buffer = Buffer::new(MAX_BATCH, hooks);
            inflate(batch.attributes(), batch.records, &mut buffer)?;
            let mut records = Reader::new(batch.raw(&buffer), false);
            for index in 0..count {
                let record = Record::read(&mut records)?;
                let envelope = hooks.stamp(topic, &record.event_id, record.digest)?;
                record.write(&envelope, &mut stamped)?;
                if index % RECORDS_PER_TURN == 0 {
                    yield_now().await;
                }
            }
            ensure!(records.is_empty(), "a batch has data after its records");
        }
        batch.write(count, &stamped.data, &mut output)?;
    }
    Ok(output)
}

/// Observes each record. Gives the data for the client, if it is different from the input. The
/// data that the proxy compresses again must fit in the room.
async fn observe_records<'h, H: MessageHooks>(
    topic: &str,
    input: &[u8],
    room: &mut usize,
    hooks: &'h H,
) -> Result<Option<Buffer<'h, H>>> {
    let mut output = Buffer::new(usize::MAX, hooks);
    let mut copied = 0;
    let mut rest = input;
    while !rest.is_empty() {
        let start = input.len() - rest.len();
        let Some((batch, next)) = Batch::split(rest)? else {
            // A broker can cut the last batch, and a client ignores the part that it gets. The
            // proxy cannot observe the records in that part, so it writes zeros in their place.
            let hidden = rest.len().saturating_sub(Batch::HEADER);
            output.extend(&input[copied..])?;
            let end = output.data.len();
            output.data[end - hidden..].fill(0);
            copied = input.len();
            break;
        };
        rest = next;
        if batch.is_control() {
            continue;
        }
        let Some(rejection) = observe_batch(topic, &batch, hooks).await? else {
            continue;
        };
        let Rejection {
            mut kept,
            records,
            mut reason,
        } = rejection;
        // A new checksum would hide that the data is damaged.
        ensure!(batch.crc_is_valid(), "the checksum of a batch is wrong");
        output.extend(&input[copied..start])?;
        let end = output.data.len();
        output.limit = end + *room;
        let written = batch.write(kept, &records.data, &mut output);
        output.limit = usize::MAX;
        if let Err(error) = written {
            if output.full == Some(Full::PodMemory) {
                return Err(error);
            }
            // The compression of a hostile producer can be much better than this one.
            (kept, reason) = (0, "too large");
            output.data.truncate(end);
            batch.write(kept, &[], &mut output)?;
        }
        *room = room.saturating_sub(output.data.len() - end);
        copied = input.len() - rest.len();
        let total = batch.count()?;
        tracing::warn!(topic, reason, kept, total, "Kafka records rejected");
    }
    if copied == 0 {
        return Ok(None);
    }
    output.extend(&input[copied..])?;
    Ok(Some(output))
}

/// A batch from which the client must not get all records.
struct Rejection<'h, H> {
    kept: u32,
    records: Buffer<'h, H>,
    reason: &'static str,
}

/// Observes the records of a batch. If the proxy cannot read the batch, no record is kept. This is
/// not an error, because one producer could then stop each consumer.
async fn observe_batch<'h, H: MessageHooks>(
    topic: &str,
    batch: &Batch<'_>,
    hooks: &'h H,
) -> Result<Option<Rejection<'h, H>>> {
    let nothing = |reason| Rejection {
        kept: 0,
        records: Buffer::new(0, hooks),
        reason,
    };
    let mut good = Buffer::new(usize::MAX, hooks);
    let mut buffer = Buffer::new(MAX_BATCH, hooks);
    if let Err(error) = inflate(batch.attributes(), batch.records, &mut buffer) {
        return match buffer.full {
            Some(Full::PodMemory) => Err(error),
            Some(Full::Limit) => Ok(Some(nothing("too large"))),
            None => Ok(Some(nothing("unreadable"))),
        };
    }
    let raw = batch.raw(&buffer);
    let mut records = Reader::new(raw, false);
    let mut copied = 0;
    let mut dropped = 0;
    let count = batch.count()?;
    for index in 0..count {
        let start = records.at;
        let Ok(record) = Record::read(&mut records) else {
            return Ok(Some(nothing("unreadable")));
        };
        if observe_record(topic, &record, hooks)? == Delivery::Drop {
            good.extend(&raw[copied..start])?;
            copied = records.at;
            dropped += 1;
        }
        if index % RECORDS_PER_TURN == 0 {
            yield_now().await;
        }
    }
    if !records.is_empty() {
        return Ok(Some(nothing("unreadable")));
    }
    if dropped == 0 {
        return Ok(None);
    }
    good.extend(&raw[copied..])?;
    Ok(Some(Rejection {
        kept: count - dropped,
        records: good,
        reason: "envelope",
    }))
}

fn observe_record(topic: &str, record: &Record, hooks: &impl MessageHooks) -> Result<Delivery> {
    let mut envelopes = record.headers().filter_map(|header| header.envelope());
    let envelope = match (envelopes.next(), envelopes.next()) {
        (envelope, None) => envelope,
        _ => Some(TWO_ENVELOPES),
    };
    hooks.observe(topic, &record.event_id, record.digest, envelope)
}

struct Header<'a> {
    bytes: &'a [u8],
    name: &'a [u8],
    value: &'a [u8],
}

impl<'a> Header<'a> {
    fn read(input: &mut Reader<'a>) -> Result<Self> {
        let start = input.at;
        let name = input.field()?.context("a header has no name")?;
        let value = input.field()?.unwrap_or_default();
        let bytes = &input.input[start..input.at];
        Ok(Self { bytes, name, value })
    }

    fn envelope(&self) -> Option<&'a [u8]> {
        let is_envelope = self.name.eq_ignore_ascii_case(HEADER.as_bytes());
        is_envelope.then_some(self.value)
    }
}

struct Record<'a> {
    fields: &'a [u8], // attributes, timestamp, offset, key, and value
    headers: &'a [u8],
    event_id: Cow<'a, str>,
    digest: [u8; 32],
}

impl<'a> Record<'a> {
    fn read(input: &mut Reader<'a>) -> Result<Self> {
        let size = usize::try_from(input.varint()?)?;
        let bytes = input.take(size)?;
        let mut input = Reader::new(bytes, false);
        input.take(1)?;
        input.uvarint(10)?; // timestamp
        input.uvarint(5)?; // offset
        let mut digest = Sha256::new();
        for _ in ["key", "value"] {
            // A null field has the length 0xffffffff, so it is different from an empty field.
            let field = input.field()?;
            let length = field.map_or(Ok(u32::MAX), |field| field.len().try_into())?;
            digest.update(length.to_be_bytes());
            digest.update(field.unwrap_or_default());
        }
        let fields = &bytes[..input.at];
        let count = u32::try_from(input.varint()?)?;
        let headers = &bytes[input.at..];
        let mut event_id = Cow::Borrowed("");
        for _ in 0..count {
            let header = Header::read(&mut input)?;
            if header.name == b"ce_id" && event_id.is_empty() {
                ensure!(header.value.len() <= MAX_EVENT_ID, "an ID is too long");
                event_id = String::from_utf8_lossy(header.value);
            }
        }
        ensure!(input.is_empty(), "a record has data after its headers");
        Ok(Self {
            fields,
            headers,
            event_id,
            digest: digest.finalize().into(),
        })
    }

    fn headers(&self) -> impl Iterator<Item = Header<'a>> + Clone {
        let mut input = Reader::new(self.headers, false);
        std::iter::from_fn(move || {
            let more = !input.is_empty();
            more.then(|| Header::read(&mut input).ok()).flatten()
        })
    }

    /// Writes the record with this envelope and no other envelope.
    fn write<H: MessageHooks>(&self, envelope: &[u8], output: &mut Buffer<'_, H>) -> Result<()> {
        let others = self.headers().filter(|header| header.envelope().is_none());
        let (count, size) = others.clone().fold((1, 0), |(count, size), header| {
            (count + 1, size + header.bytes.len())
        });
        let mut before = Vec::new();
        put_varint(&mut before, count);
        let mut last = Vec::new();
        for part in [HEADER.as_bytes(), envelope] {
            put_varint(&mut last, i32::try_from(part.len())?);
            last.extend_from_slice(part);
        }
        let mut length = Vec::new();
        let total = self.fields.len() + before.len() + size + last.len();
        put_varint(&mut length, i32::try_from(total)?);
        for part in [&length, self.fields, &before] {
            output.extend(part)?;
        }
        for header in others {
            output.extend(header.bytes)?;
        }
        output.extend(&last)
    }
}

/// The first bytes of the block format of snappy-java. Other clients can send one raw block.
const SNAPPY_JAVA: &[u8; 16] = b"\x82SNAPPY\0\0\0\0\x01\0\0\0\x01";

/// Writes the records without compression to `raw`, if the input has compression.
fn inflate<H: MessageHooks>(attributes: u8, data: &[u8], raw: &mut Buffer<'_, H>) -> Result<()> {
    match attributes & 7 {
        0 => {}
        1 => copy_all(flate2::read::MultiGzDecoder::new(data), raw)?,
        2 => match data.strip_prefix(&SNAPPY_JAVA[..8]) {
            None => inflate_snappy(data, raw)?,
            Some(blocks) => {
                let mut blocks = blocks.get(8..).context("a snappy header is too short")?;
                while let Some((size, rest)) = blocks.split_first_chunk() {
                    let block = rest.split_at_checked(u32::from_be_bytes(*size) as usize);
                    let (block, rest) = block.context("a snappy block is too short")?;
                    inflate_snappy(block, raw)?;
                    blocks = rest;
                }
                ensure!(blocks.is_empty(), "a snappy block is too short");
            }
        },
        3 => copy_all(FrameDecoder::new(data), raw)?,
        4 => {
            // The window of the decoder is a second copy of the data.
            raw.copies = 2;
            copy_all(zstd::Decoder::with_buffer(data)?, raw)?;
        }
        other => bail!("the compression type {other} is not known"),
    }
    Ok(())
}

fn copy_all<H: MessageHooks>(mut reader: impl Read, raw: &mut Buffer<'_, H>) -> Result<()> {
    let mut chunk = [0; 16 << 10];
    loop {
        match reader.read(&mut chunk)? {
            0 => return Ok(()),
            size => raw.extend(&chunk[..size])?,
        }
    }
}

fn inflate_snappy<H: MessageHooks>(block: &[u8], raw: &mut Buffer<'_, H>) -> Result<()> {
    let size = snap::raw::decompress_len(block)?;
    raw.grow(size)?;
    let start = raw.data.len();
    raw.data.resize(start + size, 0);
    snap::raw::Decoder::new().decompress(block, &mut raw.data[start..])?;
    Ok(())
}

fn deflate<H: MessageHooks>(attributes: u8, raw: &[u8], output: &mut Buffer<'_, H>) -> Result<()> {
    match attributes & 7 {
        0 => output.extend(raw)?,
        1 => {
            let mut encoder = flate2::write::GzEncoder::new(output, flate2::Compression::default());
            encoder.write_all(raw)?;
            encoder.finish()?;
        }
        2 => {
            output.extend(SNAPPY_JAVA)?;
            let mut encoder = snap::raw::Encoder::new();
            for block in raw.chunks(32 << 10) {
                output.put_bytes(&encoder.compress_vec(block)?, false)?;
            }
        }
        3 => {
            // The Java client reads only independent blocks.
            let info = FrameInfo::new()
                .block_mode(BlockMode::Independent)
                .block_size(BlockSize::Max64KB);
            let mut encoder = FrameEncoder::with_frame_info(info, output);
            encoder.write_all(raw)?;
            encoder.finish()?;
        }
        4 => zstd::stream::copy_encode(raw, output, zstd::DEFAULT_COMPRESSION_LEVEL)?,
        other => bail!("the compression type {other} is not known"),
    }
    Ok(())
}

/// Reads Kafka primitive types from a slice.
#[derive(Clone)]
struct Reader<'a> {
    input: &'a [u8],
    at: usize,
    flexible: bool,
}

impl<'a> Reader<'a> {
    fn new(input: &'a [u8], flexible: bool) -> Self {
        Self {
            input,
            at: 0,
            flexible,
        }
    }

    fn is_empty(&self) -> bool {
        self.at == self.input.len()
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let bytes = self.input[self.at..].get(..count);
        let bytes = bytes.context("a field is longer than its message")?;
        self.at += count;
        Ok(bytes)
    }

    fn i16(&mut self) -> Result<i16> {
        Ok(i16::from_be_bytes(self.take(2)?.try_into()?))
    }

    fn uvarint(&mut self, max: usize) -> Result<u64> {
        let mut value = 0;
        for index in 0..max {
            let byte = self.take(1)?[0];
            value |= u64::from(byte & 0x7f).wrapping_shl(7 * index as u32);
            if byte & 0x80 == 0 {
                return Ok(value);
            }
        }
        bail!("a variable-length integer is too long")
    }

    fn varint(&mut self) -> Result<i32> {
        let value = u32::try_from(self.uvarint(5)?)?;
        Ok((value >> 1) as i32 ^ -((value & 1) as i32))
    }

    /// Reads the length of an array or of bytes. A null value has none.
    fn length(&mut self) -> Result<Option<usize>> {
        let length = if self.flexible {
            i64::try_from(self.uvarint(5)?)? - 1
        } else {
            i32::from_be_bytes(self.take(4)?.try_into()?).into()
        };
        optional(length)
    }

    fn bytes(&mut self) -> Result<Option<&'a [u8]>> {
        let length = self.length()?;
        length.map(|length| self.take(length)).transpose()
    }

    fn string(&mut self) -> Result<Option<&'a str>> {
        let length = if self.flexible {
            self.length()?
        } else {
            optional(self.i16()?.into())?
        };
        let bytes = length.map(|length| self.take(length)).transpose()?;
        Ok(bytes.map(std::str::from_utf8).transpose()?)
    }

    /// Reads a key, a value, or a header part of a record.
    fn field(&mut self) -> Result<Option<&'a [u8]>> {
        let length = optional(self.varint()?.into())?;
        length.map(|length| self.take(length)).transpose()
    }

    fn tags(&mut self) -> Result<()> {
        if self.flexible {
            for _ in 0..self.uvarint(5)? {
                self.uvarint(5)?;
                let size = self.uvarint(5)?;
                self.take(size.try_into()?)?;
            }
        }
        Ok(())
    }
}

fn optional(length: i64) -> Result<Option<usize>> {
    match length {
        -1 => Ok(None),
        length => Ok(Some(length.try_into()?)),
    }
}

fn put_varint(output: &mut Vec<u8>, value: i32) {
    let zigzag = ((value << 1) ^ (value >> 31)) as u32;
    encode_varint(zigzag.into(), output);
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use bytes::BytesMut;
    use kafka_protocol::messages::api_versions_response::ApiVersion;
    use kafka_protocol::messages::fetch_response::{
        AbortedTransaction, FetchableTopicResponse, PartitionData,
    };
    use kafka_protocol::messages::produce_request::{PartitionProduceData, TopicProduceData};
    use kafka_protocol::messages::{
        FetchResponse, ProduceRequest, RequestHeader, ResponseHeader, TopicName, TransactionalId,
    };
    use kafka_protocol::records::{
        Compression, Record as Decoded, RecordBatchDecoder, RecordBatchEncoder,
        RecordEncodeOptions, TimestampType,
    };
    use proptest::prelude::*;
    use tokio::io::duplex;

    use super::*;

    const COMPRESSIONS: [Compression; 5] = [
        Compression::None,
        Compression::Gzip,
        Compression::Snappy,
        Compression::Lz4,
        Compression::Zstd,
    ];

    type Seen = (String, String, [u8; 32], Option<Vec<u8>>);

    #[derive(Default)]
    pub(crate) struct Recorder {
        pub(crate) stamped: Mutex<Vec<Seen>>,
        pub(crate) observed: Mutex<Vec<Seen>>,
        undecided: bool,
        memory: Option<usize>,
        used: Arc<AtomicUsize>,
        peak: AtomicUsize,
    }

    struct Part(Arc<AtomicUsize>, usize);

    impl Drop for Part {
        fn drop(&mut self) {
            self.0.fetch_sub(self.1, Ordering::Relaxed);
        }
    }

    impl MessageHooks for Recorder {
        fn stamp(&self, topic: &str, id: &str, digest: [u8; 32]) -> Result<Vec<u8>> {
            let mut stamped = self.stamped.lock().unwrap();
            let envelope = format!("envelope {}", stamped.len()).into_bytes();
            stamped.push((topic.into(), id.into(), digest, Some(envelope.clone())));
            Ok(envelope)
        }

        fn observe(
            &self,
            topic: &str,
            id: &str,
            digest: [u8; 32],
            envelope: Option<&[u8]>,
        ) -> Result<Delivery> {
            ensure!(!self.undecided, "no key ring");
            let envelope = envelope.map(<[u8]>::to_vec);
            let delivery = match envelope.as_deref() {
                Some(b"bad" | TWO_ENVELOPES) => Delivery::Drop,
                _ => Delivery::Deliver,
            };
            let seen = (topic.into(), id.into(), digest, envelope);
            self.observed.lock().unwrap().push(seen);
            Ok(delivery)
        }

        fn reserve(&self, bytes: usize) -> Result<Box<dyn Send>> {
            let used = self.used.fetch_add(bytes, Ordering::Relaxed) + bytes;
            let part = Part(self.used.clone(), bytes);
            ensure!(used <= self.memory.unwrap_or(usize::MAX), "no memory");
            self.peak.fetch_max(used, Ordering::Relaxed);
            Ok(Box::new(part))
        }
    }

    fn records(count: usize) -> Vec<Decoded> {
        let record = |i: usize| {
            let mut headers = kafka_protocol::indexmap::IndexMap::new();
            headers.insert("ce_id".into(), Some(format!("id-{i}").into()));
            headers.insert("X-Rhodamine-Flow-Bin".into(), Some("forged".into()));
            headers.insert("empty".into(), None);
            Decoded {
                transactional: true,
                control: false,
                delete_horizon: false,
                partition_leader_epoch: 3,
                producer_id: 77,
                producer_epoch: 5,
                timestamp_type: TimestampType::Creation,
                offset: i as i64,
                sequence: 100 + i as i32,
                timestamp: 1_700_000_000_000 + i as i64,
                key: i.is_multiple_of(2).then(|| "key".into()),
                value: (!i.is_multiple_of(3)).then(|| vec![b'v'; i * 100].into()),
                headers,
            }
        };
        (0..count).map(record).collect()
    }

    fn encode(records: &[Decoded], compression: Compression) -> Bytes {
        let options = RecordEncodeOptions {
            version: 2,
            compression,
        };
        let mut batch = BytesMut::new();
        RecordBatchEncoder::encode(&mut batch, records, &options).unwrap();
        batch.freeze()
    }

    fn produce(version: i16, acks: i16, records: &[Bytes]) -> Vec<u8> {
        let api = ApiKey::Produce;
        let header = RequestHeader::default()
            .with_request_api_key(api as i16)
            .with_request_api_version(version)
            .with_correlation_id(9)
            .with_client_id(Some("client".into()));
        let partition = |(index, records): (usize, &Bytes)| {
            PartitionProduceData::default()
                .with_index(index as i32)
                .with_records(Some(records.clone()))
        };
        let topic = TopicProduceData::default()
            .with_name(TopicName("orders".into()))
            .with_partition_data(records.iter().enumerate().map(partition).collect());
        let request = ProduceRequest::default()
            .with_transactional_id(Some(TransactionalId("tx".into())))
            .with_acks(acks)
            .with_timeout_ms(1234)
            .with_topic_data(vec![topic.clone(), topic]);
        let mut frame = Vec::new();
        header
            .encode(&mut frame, api.request_header_version(version))
            .unwrap();
        request.encode(&mut frame, version).unwrap();
        frame
    }

    fn fetch(version: i16, records: &[Option<Bytes>]) -> Vec<u8> {
        let aborted = AbortedTransaction::default().with_first_offset(4);
        let partition = |(index, records): (usize, &Option<Bytes>)| {
            PartitionData::default()
                .with_partition_index(index as i32)
                .with_aborted_transactions((index == 0).then(|| vec![aborted.clone()]))
                .with_records(records.clone())
        };
        let topic = FetchableTopicResponse::default()
            .with_topic(TopicName("orders".into()))
            .with_partitions(records.iter().enumerate().map(partition).collect());
        let response = FetchResponse::default().with_responses(vec![topic]);
        let mut frame = Vec::new();
        ResponseHeader::default()
            .with_correlation_id(9)
            .encode(&mut frame, ApiKey::Fetch.response_header_version(version))
            .unwrap();
        response.encode(&mut frame, version).unwrap();
        frame
    }

    /// Compares with the encoder and the decoder of `kafka-protocol`, which uses different
    /// compression libraries for lz4.
    #[tokio::test]
    async fn stamps_only_the_header() {
        for version in 3..=MAX_PRODUCE {
            for compression in COMPRESSIONS {
                let hooks = Recorder::default();
                let batches = [
                    encode(&records(7), compression),
                    encode(&records(1), compression),
                ];
                let frame = produce(version, -1, &batches);
                let (stamped, acks) = stamp_produce(&frame, version, &hooks).await.unwrap();
                assert_eq!(acks, -1);

                let mut frame = Bytes::from(stamped.data);
                let header = ApiKey::Produce.request_header_version(version);
                RequestHeader::decode(&mut frame, header).unwrap();
                let mut request = ProduceRequest::decode(&mut frame, version).unwrap();
                assert!(frame.is_empty());
                let mut envelopes = Vec::new();
                let partitions = request
                    .topic_data
                    .iter_mut()
                    .flat_map(|t| &mut t.partition_data);
                for (partition, original) in partitions.zip(batches.iter().cycle()) {
                    let stamped = partition.records.replace(original.clone()).unwrap();
                    assert_eq!(stamped[..8], original[..8]);
                    assert_eq!(stamped[12..17], original[12..17]);
                    assert_eq!(stamped[21..61], original[21..61]);
                    let decoded = RecordBatchDecoder::decode(&mut stamped.clone()).unwrap();
                    let count = decoded.records.len();
                    for (mut record, mut expected) in
                        decoded.records.into_iter().zip(records(count))
                    {
                        envelopes.push(record.headers.shift_remove(HEADER.as_bytes()).unwrap());
                        expected
                            .headers
                            .shift_remove("X-Rhodamine-Flow-Bin".as_bytes());
                        assert_eq!(record, expected);
                    }
                }
                let hooks = hooks.stamped.into_inner().unwrap();
                assert_eq!(hooks.len(), 16);
                assert_eq!(
                    (hooks[3].0.as_str(), hooks[3].1.as_str()),
                    ("orders", "id-3")
                );
                let expected: Vec<_> = hooks.into_iter().map(|h| h.3.map(Bytes::from)).collect();
                assert_eq!(envelopes, expected);
                let mut restored = Vec::new();
                request.encode(&mut restored, version).unwrap();
                assert!(produce(version, -1, &batches).ends_with(&restored));
            }
        }
    }

    #[tokio::test]
    async fn observes_what_it_stamped() {
        for version in 4..=MAX_FETCH {
            for compression in COMPRESSIONS {
                let hooks = Recorder::default();
                let batch = encode(&records(5), compression);
                let stamped = stamp_records("orders", &batch, &hooks).await.unwrap();
                let mut control = encode(&records(1), Compression::None).to_vec();
                control[22] |= 0x20;
                let mut plain = records(1);
                plain[0].headers.clear();
                let plain = encode(&plain, compression);
                let two = [&stamped.data[..], &control, &plain].concat();
                let frame = fetch(version, &[Some(two.into()), None, Some(Bytes::new())]);
                let delivered = observe_fetch(&frame, version, &hooks).await.unwrap();
                assert!(delivered.is_none(), "the frame does not change");
                let mut observed = hooks.observed.into_inner().unwrap();
                let last = observed.pop().unwrap();
                assert_eq!((last.1.as_str(), last.3), ("", None));
                assert_eq!(observed, *hooks.stamped.lock().unwrap());
            }
        }
    }

    #[tokio::test]
    async fn hides_a_batch_that_is_not_complete() {
        let batch = encode(&records(3), Compression::None);
        for cut in [1, 11, 16, 17, 61, 62, batch.len() - 1] {
            let hooks = Recorder::default();
            let input: Bytes = [&batch[..], &batch[..cut]].concat().into();
            let frame = fetch(12, &[Some(input.clone()), Some(batch.clone())]);
            let delivered = observe_fetch(&frame, 12, &hooks).await.unwrap();
            let start = frame.windows(input.len()).position(|w| w == input).unwrap();
            let tail = start + batch.len();
            let mut expected = frame.clone();
            expected[tail + cut.min(61)..tail + cut].fill(0);
            assert_eq!(delivered.unwrap().data, expected, "{cut}");
            assert_eq!(hooks.observed.into_inner().unwrap().len(), 6);
        }
    }

    fn with_envelopes(mut records: Vec<Decoded>, bad: &[usize]) -> Vec<Decoded> {
        for (index, record) in records.iter_mut().enumerate() {
            let value = if bad.contains(&index) { "bad" } else { "good" };
            record.headers.shift_remove(&b"X-Rhodamine-Flow-Bin"[..]);
            record
                .headers
                .insert("x-rhodamine-flow-bin".into(), Some(value.into()));
        }
        records
    }

    fn decode_records(frame: &[u8], version: i16) -> Vec<Bytes> {
        let mut body = Bytes::copy_from_slice(frame);
        ResponseHeader::decode(&mut body, ApiKey::Fetch.response_header_version(version)).unwrap();
        let response = FetchResponse::decode(&mut body, version).unwrap();
        assert!(body.is_empty());
        let partitions = response.responses.into_iter().flat_map(|t| t.partitions);
        partitions.filter_map(|p| p.records).collect()
    }

    #[tokio::test]
    async fn removes_only_the_bad_records() {
        for version in 4..=MAX_FETCH {
            for compression in COMPRESSIONS {
                let good = encode(&with_envelopes(records(3), &[]), compression);
                for bad in [&[2][..], &[0, 4], &[0, 1, 2, 3, 4]] {
                    let all = with_envelopes(records(5), bad);
                    let batch = encode(&all, compression);
                    let input: Bytes = [&good[..], &batch, &good, &good[..70]].concat().into();
                    let frame = fetch(version, &[Some(input), Some(good.clone())]);
                    let hooks = Recorder::default();
                    let delivered = observe_fetch(&frame, version, &hooks).await.unwrap();

                    let [first, second] = &decode_records(&delivered.unwrap().data, version)[..]
                    else {
                        panic!("two partitions");
                    };
                    assert_eq!(second, &good);
                    let rest = first.strip_prefix(&good[..]).unwrap();
                    let (changed, rest) = Batch::split(rest).unwrap().unwrap();
                    assert!(rest.starts_with(&good));
                    assert_eq!(rest.len(), good.len() + 70);
                    assert!(changed.crc_is_valid());
                    assert_eq!(changed.count().unwrap() as usize, all.len() - bad.len());
                    // The offsets, the attributes, the times, and the producer do not change.
                    assert_eq!(changed.header[..8], batch[..8]);
                    assert_eq!(changed.header[12..17], batch[12..17]);
                    assert_eq!(changed.header[23..57], batch[23..57]);

                    let mut kept = all.clone();
                    let mut index = 0..;
                    kept.retain(|_| !bad.contains(&index.next().unwrap()));
                    let changed = first.slice(good.len()..first.len() - rest.len());
                    let attributes = Batch::split(&changed).unwrap().unwrap().0.attributes();
                    if kept.is_empty() {
                        assert_eq!(attributes, batch[22] & !7);
                        assert_eq!(changed.len(), Batch::HEADER);
                    } else {
                        let decoded = RecordBatchDecoder::decode(&mut changed.clone()).unwrap();
                        assert_eq!(decoded.records, kept);
                        assert_eq!(attributes, batch[22]);
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn two_envelopes_drop_a_record() {
        let decoded: Result<lattice::proto::FlowEnvelope, _> =
            prost::Message::decode(TWO_ENVELOPES);
        assert!(decoded.is_err());
        let hooks = Recorder::default();
        let mut records = with_envelopes(records(1), &[]);
        let headers = &mut records[0].headers;
        headers.insert("X-RHODAMINE-FLOW-BIN".into(), Some("good".into()));
        let batch = encode(&records, Compression::None);
        let kept = observe_records("t", &batch, &mut MAX_FRAME.clone(), &hooks).await;
        assert_eq!(kept.unwrap().unwrap().data.len(), Batch::HEADER);
    }

    #[tokio::test]
    async fn a_batch_that_it_cannot_read_does_not_stop_the_consumer() {
        let good = encode(&records(2), Compression::None);
        let change = |at: usize, value: u8| {
            let mut batch = good.to_vec();
            batch[at] = value;
            let crc = crc32c(&batch[21..61], &batch[61..]).to_be_bytes();
            batch[17..21].copy_from_slice(&crc);
            batch
        };
        let bomb = {
            let mut header = good[..Batch::HEADER].to_vec();
            header[22] = 0x14;
            let zeros = std::io::repeat(0).take(MAX_BATCH as u64 + 1);
            let records = zstd::encode_all(zeros, 1).unwrap();
            header[8..12].copy_from_slice(&(records.len() as i32 + 49).to_be_bytes());
            let crc = crc32c(&header[21..], &records).to_be_bytes();
            header[17..21].copy_from_slice(&crc);
            [header, records].concat()
        };
        let hooks = Recorder::default();
        let bad = encode(&with_envelopes(records(1), &[0]), Compression::None).to_vec();
        for (case, batch, reason) in [
            ("record length", change(61, 0xff), "unreadable"),
            ("missing record", change(60, 3), "unreadable"),
            ("hidden record", change(60, 1), "unreadable"),
            ("compressed data", change(22, 0x14), "unreadable"),
            ("large data", bomb, "too large"),
            ("envelope", bad, "envelope"),
        ] {
            let (split, _) = Batch::split(&batch).unwrap().unwrap();
            let rejection = observe_batch("t", &split, &hooks).await.unwrap().unwrap();
            assert_eq!((rejection.kept, rejection.reason), (0, reason), "{case}");
            let input = [&batch[..], &good].concat();
            let output = observe_records("t", &input, &mut MAX_FRAME.clone(), &hooks).await;
            let output = output.unwrap().unwrap();
            let (first, rest) = Batch::split(&output.data).unwrap().unwrap();
            assert_eq!(first.count().unwrap(), 0, "{case}");
            assert_eq!(rest, good, "{case}");
        }

        // There is no space for the good record of the first batch.
        let batch = encode(&with_envelopes(records(2), &[0]), Compression::None);
        let output = observe_records("t", &batch, &mut 10, &hooks).await.unwrap();
        assert_eq!(output.unwrap().data.len(), Batch::HEADER);

        let mut damaged = batch.to_vec();
        damaged[30] ^= 1;
        let output = observe_records("t", &damaged, &mut MAX_FRAME.clone(), &hooks).await;
        assert!(output.is_err(), "a new checksum hides the damage");
    }

    fn packed(codec: u8, raw: &[u8]) -> Vec<u8> {
        let hooks = Recorder::default();
        let mut output = Buffer::new(usize::MAX, &hooks);
        deflate(codec, raw, &mut output).unwrap();
        output.data
    }

    #[tokio::test]
    async fn stops_at_the_memory_limit_before_it_allocates() {
        const LIMIT: usize = 1 << 20;
        let mut record = with_envelopes(records(1), &[0]);
        record[0].value = Some(vec![0; 16 * LIMIT].into());
        for compression in &COMPRESSIONS[1..] {
            let batch = encode(&record, *compression);
            assert!(batch.len() < LIMIT);
            let hooks = Recorder {
                memory: Some(LIMIT),
                ..Recorder::default()
            };
            let (records, _) = Batch::split(&batch).unwrap().unwrap();
            let mut raw = Buffer::new(MAX_BATCH, &hooks);
            inflate(records.attributes(), records.records, &mut raw).unwrap_err();
            assert!(raw.full == Some(Full::PodMemory) && raw.data.capacity() <= LIMIT);
            drop(raw);

            // The records are not lost: the client can read them again later.
            let observed = observe_records("t", &batch, &mut MAX_FRAME.clone(), &hooks).await;
            assert!(observed.is_err());
            assert!(stamp_records("t", &batch, &hooks).await.is_err());
            assert!(hooks.peak.load(Ordering::Relaxed) <= LIMIT);
            assert_eq!(hooks.used.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test]
    async fn reserves_the_stamped_data() {
        // Each record has 8 bytes, and its envelope is much larger.
        let mut record = records(1);
        (record[0].key, record[0].value) = (None, None);
        record[0].headers.clear();
        let batch = encode(&vec![record.remove(0); 10_000], Compression::None);
        for (memory, fits) in [(None, true), (Some(4 * batch.len()), false)] {
            let hooks = Recorder {
                memory,
                ..Recorder::default()
            };
            let stamped = stamp_records("t", &batch, &hooks).await;
            assert_eq!(stamped.is_ok(), fits);
        }
    }

    #[test]
    fn digest_separates_null_and_empty() {
        let digest = |key: Option<&str>, value: Option<&str>| {
            let mut record = records(1).remove(0);
            record.key = key.map(|k| Bytes::copy_from_slice(k.as_bytes()));
            record.value = value.map(|v| Bytes::copy_from_slice(v.as_bytes()));
            let batch = encode(&[record], Compression::None);
            Record::read(&mut Reader::new(&batch[61..], false))
                .unwrap()
                .digest
        };
        let bytes = b"\0\0\0\x01k\0\0\0\x02vw";
        assert_eq!(
            digest(Some("k"), Some("vw")),
            <[u8; 32]>::from(Sha256::digest(bytes))
        );
        assert_ne!(digest(Some(""), None), digest(None, Some("")));
        assert_ne!(digest(Some("ab"), Some("c")), digest(Some("a"), Some("bc")));
    }

    #[tokio::test]
    async fn rejects_batches_that_it_cannot_stamp() {
        let good = encode(&records(2), Compression::None);
        let change = |at: usize, value: u8, fix: bool| {
            let mut batch = good.to_vec();
            batch[at] = value;
            if fix {
                let crc = crc32c(&batch[21..61], &batch[61..]).to_be_bytes();
                batch[17..21].copy_from_slice(&crc);
            }
            Bytes::from(batch)
        };
        for (case, batch) in [
            ("old format", change(16, 1, true)),
            ("checksum", change(70, 0xff, false)),
            ("control batch", change(22, 0x30, true)),
            ("compression type", change(22, 0x15, true)),
            ("hidden record", change(60, 1, true)),
            ("missing record", change(60, 3, true)),
            ("negative count", change(57, 0xff, true)),
            ("partial batch", good.slice(..good.len() - 1)),
        ] {
            let frame = produce(9, 1, &[batch]);
            let hooks = Recorder::default();
            let result = stamp_produce(&frame, 9, &hooks).await;
            assert!(result.is_err(), "{case}");
        }
    }

    #[test]
    fn limits_decompression() {
        let hooks = Recorder::default();
        let zeros = vec![0; 1 << 20];
        let block = snap::raw::Encoder::new().compress_vec(&zeros).unwrap();
        let mut inputs: Vec<_> = (1..=4)
            .map(|codec| (codec, packed(codec, &zeros)))
            .collect();
        inputs.push((2, block));
        for (codec, input) in inputs {
            let mut raw = Buffer::new(1 << 20, &hooks);
            inflate(codec, &input, &mut raw).unwrap();
            assert_eq!(raw.data, zeros);
            let mut raw = Buffer::new((1 << 20) - 1, &hooks);
            assert!(inflate(codec, &input, &mut raw).is_err());
            assert!(raw.full == Some(Full::Limit));
        }
    }

    #[test]
    fn announces_versions_that_it_can_read() {
        let api = |key: i16, min, max| {
            ApiVersion::default()
                .with_api_key(key)
                .with_min_version(min)
                .with_max_version(max)
        };
        let response = ApiVersionsResponse::default().with_api_keys(vec![
            api(ApiKey::Produce as i16, 0, 13),
            api(ApiKey::Fetch as i16, 4, 18),
            api(ApiKey::Metadata as i16, 0, 13),
            api(ApiKey::ShareFetch as i16, 1, 2),
            api(9999, 0, 0),
        ]);
        for (error, version, encoding) in [(0, 0, 0), (0, 3, 3), (0, 4, 4), (35, 4, 0)] {
            let mut frame = vec![0, 0, 0, 9];
            let response = response.clone().with_error_code(error);
            response.encode(&mut frame, encoding).unwrap();
            let limited = limit_versions(&frame, version).unwrap();
            let mut body = Bytes::from(limited).split_off(4);
            let response = ApiVersionsResponse::decode(&mut body, encoding).unwrap();
            let versions = response.api_keys.iter();
            let versions: Vec<_> = versions
                .map(|api| (api.api_key, api.min_version, api.max_version))
                .collect();
            assert_eq!(versions, [(0, 0, 12), (1, 4, 12), (3, 0, 13)]);
        }
    }

    fn framed(frame: &[u8]) -> Vec<u8> {
        [&(frame.len() as i32).to_be_bytes(), frame].concat()
    }

    fn request(api: ApiKey, version: i16, correlation: u8) -> Vec<u8> {
        let mut frame = (api as i16).to_be_bytes().to_vec();
        frame.extend(version.to_be_bytes());
        frame.extend([0, 0, 0, correlation, 0xff, 0xff, 0]);
        framed(&frame)
    }

    #[tokio::test]
    async fn proxies_a_connection() {
        let (client, proxy_client) = duplex(1 << 20);
        let (proxy_server, server) = duplex(1 << 20);
        let hooks = Recorder::default();
        let batch = encode(&records(2), Compression::Zstd);
        let exchange = async {
            let (mut client, mut server) = (client, server);
            let silent = framed(&produce(9, 0, std::slice::from_ref(&batch)));
            let metadata = request(ApiKey::Metadata, 12, 1);
            let poll = request(ApiKey::Fetch, 12, 9);
            client
                .write_all(&[silent, metadata.clone(), poll].concat())
                .await
                .unwrap();
            let size = server.read_i32().await.unwrap();
            let mut stamped = vec![0; size as usize];
            server.read_exact(&mut stamped).await.unwrap();
            let mut passed = vec![0; metadata.len()];
            server.read_exact(&mut passed).await.unwrap();
            assert_eq!(passed, metadata);

            let partial: Bytes = [&batch[..], &batch[..batch.len() - 1]].concat().into();
            let answer = framed(&fetch(12, &[Some(partial)]));
            let first = framed(&[0, 0, 0, 1, 42]);
            server
                .write_all(&[first.clone(), answer.clone()].concat())
                .await
                .unwrap();
            let mut received = vec![0; first.len() + answer.len()];
            client.read_exact(&mut received).await.unwrap();
            assert_eq!(received[..first.len()], first);
            let hidden = batch.len() - 1 - 61;
            assert!(received.windows(hidden).any(|w| w.iter().all(|b| *b == 0)));

            client.shutdown().await.unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
            server.shutdown().await.unwrap();
            client.read_to_end(&mut rest).await.unwrap();
        };
        let (result, ()) = tokio::join!(proxy(proxy_client, proxy_server, &hooks), exchange);
        result.unwrap();
        assert_eq!(hooks.observed.lock().unwrap().len(), 2);
        assert_eq!(hooks.used.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn closes_the_connection_on_an_error() {
        let batch = encode(&records(1), Compression::None);
        let fetch_request = request(ApiKey::Fetch, 12, 9);
        let answer = framed(&fetch(12, &[Some(batch)]));
        let mut unknown = request(ApiKey::Metadata, 1, 1);
        unknown[4..6].copy_from_slice(&[0x7f, 0xff]);
        for (case, from_client, from_server) in [
            ("undecided record", fetch_request.clone(), answer.clone()),
            (
                "response order",
                request(ApiKey::Fetch, 12, 8),
                answer.clone(),
            ),
            ("no request", vec![], answer),
            ("new Fetch", request(ApiKey::Fetch, 13, 1), vec![]),
            ("old Produce", request(ApiKey::Produce, 2, 1), vec![]),
            ("share group", request(ApiKey::ShareFetch, 1, 1), vec![]),
            (
                "SASL without headers",
                request(ApiKey::SaslHandshake, 0, 1),
                vec![],
            ),
            ("unknown API", unknown, vec![]),
            ("large frame", vec![0x7f, 0, 0, 0], vec![]),
            ("negative frame", vec![0xff; 4], vec![]),
            ("partial frame", fetch_request[..9].to_vec(), vec![]),
        ] {
            let (mut client, proxy_client) = duplex(1 << 20);
            let (proxy_server, mut server) = duplex(1 << 20);
            let hooks = Recorder {
                undecided: true,
                ..Recorder::default()
            };
            let exchange = async {
                client.write_all(&from_client).await.unwrap();
                if !from_client.is_empty() && !from_server.is_empty() {
                    server
                        .read_exact(&mut vec![0; from_client.len()])
                        .await
                        .unwrap();
                }
                let _ = server.write_all(&from_server).await;
                let _ = client.shutdown().await;
                let mut received = Vec::new();
                client.read_to_end(&mut received).await.unwrap();
                assert!(received.is_empty(), "{case}");
            };
            let run = async {
                // The streams close when the proxy returns.
                proxy(proxy_client, proxy_server, &hooks).await
            };
            let (result, ()) = tokio::join!(run, exchange);
            assert!(result.is_err(), "{case}");
        }
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        let runtime = tokio::runtime::Builder::new_current_thread().build();
        runtime.unwrap().block_on(future)
    }

    proptest! {
        #[test]
        fn hostile_frames_do_not_panic(
            version in 3..=MAX_PRODUCE,
            compression in prop::sample::select(COMPRESSIONS.to_vec()),
            changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 0..6),
            cut in any::<prop::sample::Index>(),
            noise in prop::collection::vec(any::<u8>(), 0..200),
        ) {
            let batch = encode(&records(3), compression);
            let hooks = Recorder::default();
            let change = |mut frame: Vec<u8>| {
                for (index, byte) in &changes {
                    let index = index.index(frame.len());
                    frame[index] = *byte;
                }
                frame
            };
            let mut inner = change(batch.to_vec());
            let crc = crc32c(&inner[21..61], &inner[61..]).to_be_bytes();
            inner[17..21].copy_from_slice(&crc);
            let request = change(produce(version, 1, std::slice::from_ref(&batch)));
            let response = change(fetch(version.max(4), &[Some(batch)]));
            let short = &request[..cut.index(request.len())];
            block_on(async {
                for frame in [&request[..], short, &noise] {
                    let _ = stamp_produce(frame, version, &hooks).await;
                }
                for frame in [&response[..], &noise] {
                    let _ = observe_fetch(frame, version.max(4), &hooks).await;
                }
                let mut room = MAX_FRAME;
                let _ = stamp_records("t", &inner, &hooks).await;
                let _ = observe_records("t", &inner, &mut room, &hooks).await;
                let _ = observe_records("t", &noise, &mut room, &hooks).await;
            });
            if noise.len() >= 4 {
                let _ = limit_versions(&noise, version % 5);
            }
        }
    }
}
