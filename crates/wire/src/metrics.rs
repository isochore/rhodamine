//! Counters and gauges in the Prometheus text format.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Duration;

use crate::sync::lock;

/// The upper limits in seconds of the buckets for the clock difference, as in the enforcer.
const CLOCK_LIMITS: [f64; 9] = [0.01, 0.05, 0.1, 0.5, 1.0, 2.0, 5.0, 10.0, 60.0];

#[derive(Default)]
struct Clock {
    /// The values at or below each limit.
    buckets: [u64; CLOCK_LIMITS.len()],
    count: u64,
    sum: f64,
}

macro_rules! metrics {
    ($($field:ident $kind:literal $name:literal $help:literal;)*) => {
        /// Values of this process.
        #[derive(Default)]
        pub struct Metrics {
            $(pub $field: AtomicU64,)*
            rejected: Mutex<BTreeMap<&'static str, u64>>,
            clock: Mutex<Clock>,
        }

        impl Metrics {
            /// Returns the text for a scrape.
            pub fn text(&self) -> String {
                let mut out = String::new();
                $(sample(&mut out, $name, $kind, $help, [("", self.$field.load(Relaxed) as f64)]);)*
                let rejected = lock(&self.rejected);
                let labels = Vec::from_iter(rejected.iter().map(|(r, n)| (format!("{{reason=\"{r}\"}}"), *n as f64)));
                sample(
                    &mut out,
                    "rhodamine_wire_envelopes_rejected_total",
                    "counter",
                    "Envelopes that the proxy rejected, and connections without a necessary tunnel.",
                    labels.iter().map(|(l, n)| (l.as_str(), *n)),
                );
                let clock = lock(&self.clock);
                let mut values = Vec::from_iter(CLOCK_LIMITS.iter().zip(clock.buckets).map(|(l, n)| (format!("_bucket{{le=\"{l}\"}}"), n as f64)));
                values.push(("_bucket{le=\"+Inf\"}".into(), clock.count as f64));
                values.push(("_sum".into(), clock.sum));
                values.push(("_count".into(), clock.count as f64));
                sample(
                    &mut out,
                    "rhodamine_wire_clock_difference_seconds",
                    "histogram",
                    "Absolute difference between the time of a signed envelope and the local clock.",
                    values.iter().map(|(l, n)| (l.as_str(), *n)),
                );
                out
            }
        }
    };
}

metrics! {
    outbound_connections "counter" "rhodamine_wire_outbound_connections_total" "Connections from governed applications.";
    inbound_connections "counter" "rhodamine_wire_inbound_connections_total" "Connections to governed applications.";
    memory_refused "counter" "rhodamine_wire_memory_refused_total" "Connections and messages above the memory limit of a pod.";
    requests "counter" "rhodamine_wire_http_requests_total" "HTTP requests in both directions.";
    blocked "counter" "rhodamine_wire_violations_blocked_total" "Flows that a guard stopped.";
    audited "counter" "rhodamine_wire_violations_audited_total" "Flows that violate a guard in audit mode.";
    declassified "counter" "rhodamine_wire_declassifications_total" "Outputs of local declassifiers.";
    reports_dropped "counter" "rhodamine_wire_reports_dropped_total" "Events and receipts that found a full queue, or that were above the limit of their pod.";
    connected "gauge" "rhodamine_wire_agent_connected" "1 while the stream to the agent is open.";
}

fn sample<'a>(
    out: &mut String,
    name: &str,
    kind: &str,
    help: &str,
    values: impl IntoIterator<Item = (&'a str, f64)>,
) {
    // Writing to a String does not fail.
    let _ = writeln!(out, "# HELP {name} {help}\n# TYPE {name} {kind}");
    for (suffix, value) in values {
        let _ = writeln!(out, "{name}{suffix} {value}");
    }
}

impl Metrics {
    /// Counts an event.
    pub fn count(&self, counter: impl Fn(&Self) -> &AtomicU64) {
        counter(self).fetch_add(1, Relaxed);
    }

    /// Counts rejected data that has no valid envelope or tunnel.
    pub fn reject(&self, reason: &'static str) {
        *lock(&self.rejected).entry(reason).or_default() += 1;
    }

    /// Records the difference between the local clock and the time of a signed envelope.
    pub fn clock(&self, difference: Duration) {
        let seconds = difference.as_secs_f64();
        let mut clock = lock(&self.clock);
        for (limit, bucket) in CLOCK_LIMITS.iter().zip(&mut clock.buckets) {
            *bucket += u64::from(seconds <= *limit);
        }
        clock.count += 1;
        clock.sum += seconds;
    }
}
