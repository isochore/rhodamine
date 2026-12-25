use std::{
    cell::{Cell, RefCell},
    rc::Rc,
    time::{Duration, UNIX_EPOCH},
};

use lattice::{FLOW_HEADER, Label, ReplayId, VerifyError};
use log::{error, info, warn};
use proxy_wasm::{
    hostcalls,
    traits::{Context, HttpContext, RootContext},
    types::{Action, ContextType, LogLevel, MetricType, Status},
};

use crate::{
    gateway::{Config, Denial, Gateway, Part, Request},
    nonces,
};

const HEADER_PREFIX: &str = "x-laminar-";
const DECLASSIFIER_HEADER: &str = "x-laminar-declassifier-uri";
const TOKEN_VARIABLE: &str = "ENFORCER_TOKEN";
const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// Interval until the first bundle arrives.
const START_INTERVAL: Duration = Duration::from_millis(500);
const CALL_TIMEOUT: Duration = Duration::from_secs(5);
/// More attempts than workers that can change one shard at the same time.
const MAX_CAS_ATTEMPTS: usize = 256;
/// The host accepts any value for a new key, and never uses this one for an old key.
const ABSENT: u32 = u32::MAX;

proxy_wasm::main! {{
    proxy_wasm::set_log_level(LogLevel::Info);
    proxy_wasm::set_root_context(|_| Box::<Root>::default());
}}

fn count(name: &str) {
    let result = hostcalls::define_metric(MetricType::Counter, &format!("sink_filter.{name}"))
        .and_then(|id| hostcalls::increment_metric(id, 1));
    if let Err(status) = result {
        error!("cannot count {name}: {status:?}");
    }
}

#[derive(Default)]
struct Root {
    config: Rc<Config>,
    authorization: String,
    gateway: Rc<RefCell<Option<Rc<Gateway>>>>,
    etag: RefCell<Vec<u8>>,
    waits: Cell<bool>,
}

impl Root {
    fn configure(&mut self) -> Result<(), String> {
        let config = self.get_plugin_configuration().unwrap_or_default();
        self.config = Rc::new(serde_json::from_slice(&config).map_err(|e| e.to_string())?);
        let token = std::env::var(TOKEN_VARIABLE)
            .ok()
            .filter(|t| !t.trim().is_empty())
            .ok_or_else(|| format!("the environment of the VM has no {TOKEN_VARIABLE}"))?;
        self.authorization = format!("Bearer {}", token.trim());
        Ok(())
    }

    fn receive(&self, body_size: usize) -> Result<(), String> {
        let status = self.get_http_call_response_header_bytes(":status");
        match status.as_deref() {
            Some(b"304") => return Ok(()),
            Some(b"200") => {}
            Some(other) => {
                return Err(format!("status {}", String::from_utf8_lossy(other)));
            }
            None => return Err("no response".into()),
        }
        let body = self
            .get_http_call_response_body(0, body_size)
            .unwrap_or_default();
        let (mut gateway, problems) = Gateway::new(&body).map_err(|e| e.to_string())?;
        // Each worker has its own copy, and a policy set can have 65,536 prefixes.
        let sinks = &self.config.sinks;
        gateway.guards.retain(|name, _| sinks.contains(name));
        for problem in problems {
            error!("the bundle has a resource that is not valid: {problem}");
        }
        if self.gateway.replace(Some(Rc::new(gateway))).is_none() {
            info!("received the first bundle");
            self.set_tick_period(POLL_INTERVAL);
        }
        self.etag.replace(
            self.get_http_call_response_header_bytes("etag")
                .unwrap_or_default(),
        );
        Ok(())
    }
}

impl Context for Root {
    fn on_http_call_response(&mut self, _: u32, _: usize, body_size: usize, _: usize) {
        self.waits.set(false);
        if let Err(e) = self.receive(body_size) {
            count("bundle_error");
            warn!("cannot read the bundle, and the last one stays active: {e}");
        }
    }
}

impl RootContext for Root {
    fn on_configure(&mut self, _: usize) -> bool {
        if let Err(e) = self.configure() {
            error!("the plugin configuration is not valid: {e}");
            return false;
        }
        self.set_tick_period(START_INTERVAL);
        true
    }

    fn on_tick(&mut self) {
        if self.waits.get() {
            return;
        }
        let etag = String::from_utf8_lossy(&self.etag.borrow()).into_owned();
        let mut headers = vec![
            (":method", "GET"),
            (":path", "/v1/bundle"),
            (":authority", self.config.cluster.as_str()),
            ("authorization", &self.authorization),
        ];
        if !etag.is_empty() {
            headers.push(("if-none-match", &etag));
        }
        match self.dispatch_http_call(&self.config.cluster, headers, None, vec![], CALL_TIMEOUT) {
            Ok(_) => self.waits.set(true),
            Err(status) => {
                count("bundle_error");
                warn!("cannot request the bundle: {status:?}");
            }
        }
    }

    fn create_http_context(&self, _: u32) -> Option<Box<dyn HttpContext>> {
        Some(Box::new(Stream {
            config: self.config.clone(),
            gateway: self.gateway.clone(),
            pending: None,
            denied: false,
        }))
    }

    fn get_type(&self) -> Option<ContextType> {
        Some(ContextType::HttpContext)
    }
}

/// A request that waits for its body.
struct Pending {
    gateway: Rc<Gateway>,
    label: Label,
    headers: Vec<(String, Vec<u8>)>,
}

struct Stream {
    config: Rc<Config>,
    gateway: Rc<RefCell<Option<Rc<Gateway>>>>,
    pending: Option<Pending>,
    denied: bool,
}

impl Stream {
    fn deny(&mut self, denial: &Denial) -> Action {
        self.denied = true;
        count(&format!("denied.{}", denial.status));
        warn!("denied a request: {}", denial.reason);
        let headers = denial
            .declassifier
            .iter()
            .map(|uri| (DECLASSIFIER_HEADER, uri.as_str()))
            .collect();
        let body = format!("{}\n", denial.reason);
        self.send_http_response(denial.status, headers, Some(body.as_bytes()));
        Action::Pause
    }

    fn decide(&mut self, request: &Pending, part: Part<'_>) -> Action {
        let outcome = request
            .gateway
            .check(&self.config, request.label, &request.headers, part);
        for guard in outcome.audit {
            count("audit");
            warn!(
                "a request violates the guard {guard} in audit mode: {:?}",
                request.label
            );
        }
        match outcome.denial {
            Some(denial) => self.deny(&denial),
            None => Action::Continue,
        }
    }

    fn record(&self, id: ReplayId, now_ms: i64) -> Result<(), VerifyError> {
        let key = nonces::shard_key(&id);
        for _ in 0..MAX_CAS_ATTEMPTS {
            let (value, cas) = self.get_shared_data(&key);
            let value = nonces::insert(&value.unwrap_or_default(), &id, now_ms)?;
            match self.set_shared_data(&key, Some(&value), Some(cas.unwrap_or(ABSENT))) {
                Ok(()) => return Ok(()),
                Err(Status::CasMismatch) => {}
                Err(_) => break,
            }
        }
        Err(VerifyError::ReplayCacheFull)
    }
}

impl Context for Stream {}

impl HttpContext for Stream {
    fn on_http_request_headers(&mut self, _: usize, end_of_stream: bool) -> Action {
        let headers = self.get_http_request_headers_bytes();
        let values = |name: &str| {
            let all: Vec<_> = headers
                .iter()
                .filter(|(n, _)| n == name)
                .map(|(_, value)| value.as_slice())
                .collect();
            // Two values become one that is not valid, so the envelope is rejected.
            (!all.is_empty()).then(|| all.join(&b','))
        };
        for (name, _) in &headers {
            if name.starts_with(HEADER_PREFIX) {
                self.set_http_request_header(name, None);
            }
        }
        let Some(gateway) = self.gateway.borrow().clone() else {
            return self.deny(&Denial {
                status: 503,
                reason: "the filter has no configuration".into(),
                declassifier: None,
            });
        };
        let method = values(":method").unwrap_or_default();
        let envelope = values(FLOW_HEADER);
        let request = Request {
            method: &method,
            authority: &values(":authority").unwrap_or_default(),
            path: &values(":path").unwrap_or_default(),
            envelope: envelope.as_deref(),
        };
        let now_ms = self
            .get_current_time()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as i64);
        let label =
            match gateway.subject(&self.config, request, now_ms, |id| self.record(id, now_ms)) {
                Ok(label) => label,
                Err(e) => {
                    count(&format!("envelope_rejected.{}", e.as_str()));
                    return self.deny(&Denial {
                        status: 403,
                        reason: e.to_string(),
                        declassifier: None,
                    });
                }
            };
        let needs_body = !end_of_stream && gateway.needs_body(&self.config);
        let request = Pending {
            gateway,
            label,
            headers,
        };
        let action = self.decide(&request, Part::Headers);
        if needs_body && !self.denied {
            // By default, Envoy does not give the body to a filter that stops at the
            // headers. The upstream can thus receive the headers of a request that a
            // guard with `mcpTools` denies, but never a byte of its body.
            self.pending = Some(request);
        }
        action
    }

    fn on_http_request_body(&mut self, body_size: usize, end_of_stream: bool) -> Action {
        let waits = self.denied || self.pending.is_some() && !end_of_stream;
        if waits {
            return Action::Pause;
        }
        // A request without a body calls no tool.
        let Some(request) = self.pending.take().filter(|_| body_size > 0) else {
            return Action::Continue;
        };
        let body = self.get_http_request_body(0, body_size);
        self.decide(&request, Part::Body(body.as_deref()))
    }

    fn on_http_request_trailers(&mut self, _: usize) -> Action {
        // The body ended without the end of the stream, so the filter did not read it.
        match self.pending.take() {
            Some(request) => self.decide(&request, Part::Body(None)),
            None if self.denied => Action::Pause,
            None => Action::Continue,
        }
    }
}
