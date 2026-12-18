//! Bounded request metrics and redacted metadata request log.
//!
//! Exposes request counts, bytes streamed, errors, and cumulative duration using
//! fixed coarse route groups — never unbounded repository names, request bodies,
//! authorization headers, or opaque upload query strings.

use azuniverse_trace::{Redactor, RequestLog, Seen};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

/// Fixed, bounded route cardinality for Prometheus metrics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RouteGroup {
    OciVersion,
    OciManifest,
    OciBlob,
    OciUpload,
    OciList,
    Acr,
    Other,
}

impl RouteGroup {
    #[must_use]
    pub fn classify(path: &str) -> Self {
        if path == "/v2" || path == "/v2/" {
            Self::OciVersion
        } else if path.starts_with("/acr/v1/") {
            Self::Acr
        } else if path.contains("/blobs/uploads") {
            Self::OciUpload
        } else if path.contains("/blobs/") {
            Self::OciBlob
        } else if path.contains("/manifests/") {
            Self::OciManifest
        } else if path == "/v2/_catalog" || path.ends_with("/tags/list") {
            Self::OciList
        } else {
            Self::Other
        }
    }

    #[must_use]
    pub const fn as_label(self) -> &'static str {
        match self {
            Self::OciVersion => "oci_version",
            Self::OciManifest => "oci_manifest",
            Self::OciBlob => "oci_blob",
            Self::OciUpload => "oci_upload",
            Self::OciList => "oci_list",
            Self::Acr => "acr",
            Self::Other => "other",
        }
    }

    const ALL: [Self; 7] = [
        Self::OciVersion,
        Self::OciManifest,
        Self::OciBlob,
        Self::OciUpload,
        Self::OciList,
        Self::Acr,
        Self::Other,
    ];

    const fn index(self) -> usize {
        match self {
            Self::OciVersion => 0,
            Self::OciManifest => 1,
            Self::OciBlob => 2,
            Self::OciUpload => 3,
            Self::OciList => 4,
            Self::Acr => 5,
            Self::Other => 6,
        }
    }
}

#[derive(Default)]
struct GroupCounters {
    requests: AtomicU64,
    errors: AtomicU64,
    duration_ms: AtomicU64,
}

/// Shared bounded metrics and redacted metadata trace log.
pub struct RegistryMetrics {
    groups: [GroupCounters; 7],
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
    in_flight: AtomicU64,
    request_log: RequestLog,
}

impl Default for RegistryMetrics {
    fn default() -> Self {
        Self::new()
    }
}

impl RegistryMetrics {
    #[must_use]
    pub fn new() -> Self {
        // Capacity 256 is strictly below azuniverse_trace::MAX_ENTRIES (10_000).
        let empty = std::iter::empty::<&[u8]>;
        let request_log =
            RequestLog::new(256, Redactor::new(empty())).unwrap_or_else(|_| match RequestLog::new(
                0,
                Redactor::new(empty()),
            ) {
                Ok(log) => log,
                Err(_) => unreachable!(),
            });
        Self {
            groups: std::array::from_fn(|_| GroupCounters::default()),
            bytes_in: AtomicU64::new(0),
            bytes_out: AtomicU64::new(0),
            in_flight: AtomicU64::new(0),
            request_log,
        }
    }

    pub fn inc_in_flight(&self) {
        self.in_flight.fetch_add(1, Ordering::Relaxed);
    }

    pub fn dec_in_flight(&self) {
        self.in_flight.fetch_sub(1, Ordering::Relaxed);
    }

    pub fn add_bytes_in(&self, n: u64) {
        self.bytes_in.fetch_add(n, Ordering::Relaxed);
    }

    pub fn add_bytes_out(&self, n: u64) {
        self.bytes_out.fetch_add(n, Ordering::Relaxed);
    }

    /// Records a completed request using only bounded labels and redacted path metadata.
    ///
    /// Never records query strings (which may hold opaque upload tokens), headers, or bodies.
    pub fn record_request(
        &self,
        method: &str,
        path_without_query: &str,
        status: u16,
        duration: Duration,
        request_id: &str,
        now: SystemTime,
    ) {
        let group = RouteGroup::classify(path_without_query);
        let counters = &self.groups[group.index()];
        counters.requests.fetch_add(1, Ordering::Relaxed);
        if status >= 400 {
            counters.errors.fetch_add(1, Ordering::Relaxed);
        }
        let ms = u64::try_from(duration.as_millis()).unwrap_or(u64::MAX);
        counters.duration_ms.fetch_add(ms, Ordering::Relaxed);

        let error_code = if status >= 400 {
            format!("http_{status}")
        } else {
            String::new()
        };
        let _ = self.request_log.record(
            &Seen {
                service: group.as_label(),
                operation: group.as_label(),
                method,
                path: path_without_query,
                query: "",
                request_id,
                client_request_id: "",
                status,
                error_code: &error_code,
                elapsed: duration,
            },
            now,
        );
    }

    #[must_use]
    pub fn request_log(&self) -> &RequestLog {
        &self.request_log
    }

    #[must_use]
    pub fn bytes_in(&self) -> u64 {
        self.bytes_in.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn bytes_out(&self) -> u64 {
        self.bytes_out.load(Ordering::Relaxed)
    }

    #[must_use]
    pub fn total_requests(&self) -> u64 {
        self.groups
            .iter()
            .map(|g| g.requests.load(Ordering::Relaxed))
            .sum()
    }

    #[must_use]
    pub fn total_errors(&self) -> u64 {
        self.groups
            .iter()
            .map(|g| g.errors.load(Ordering::Relaxed))
            .sum()
    }

    /// Renders bounded Prometheus exposition text for `azuniverse_runtime::Admin`.
    #[must_use]
    pub fn render_prometheus(&self, uptime: Duration) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(1024);
        let _ = writeln!(
            out,
            "# HELP azcrate_uptime_seconds Process uptime in seconds."
        );
        let _ = writeln!(out, "# TYPE azcrate_uptime_seconds gauge");
        let _ = writeln!(out, "azcrate_uptime_seconds {:.3}", uptime.as_secs_f64());

        let _ = writeln!(
            out,
            "# HELP azcrate_requests_in_flight Active requests currently being served."
        );
        let _ = writeln!(out, "# TYPE azcrate_requests_in_flight gauge");
        let _ = writeln!(
            out,
            "azcrate_requests_in_flight {}",
            self.in_flight.load(Ordering::Relaxed)
        );

        let _ = writeln!(
            out,
            "# HELP azcrate_bytes_in_total Total request payload bytes streamed."
        );
        let _ = writeln!(out, "# TYPE azcrate_bytes_in_total counter");
        let _ = writeln!(out, "azcrate_bytes_in_total {}", self.bytes_in());

        let _ = writeln!(
            out,
            "# HELP azcrate_bytes_out_total Total response payload bytes streamed."
        );
        let _ = writeln!(out, "# TYPE azcrate_bytes_out_total counter");
        let _ = writeln!(out, "azcrate_bytes_out_total {}", self.bytes_out());

        let _ = writeln!(
            out,
            "# HELP azcrate_requests_total Requests handled by coarse route group."
        );
        let _ = writeln!(out, "# TYPE azcrate_requests_total counter");
        for group in RouteGroup::ALL {
            let count = self.groups[group.index()].requests.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "azcrate_requests_total{{route=\"{}\"}} {count}",
                group.as_label()
            );
        }

        let _ = writeln!(
            out,
            "# HELP azcrate_errors_total Error responses (HTTP >= 400) by coarse route group."
        );
        let _ = writeln!(out, "# TYPE azcrate_errors_total counter");
        for group in RouteGroup::ALL {
            let count = self.groups[group.index()].errors.load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "azcrate_errors_total{{route=\"{}\"}} {count}",
                group.as_label()
            );
        }

        let _ = writeln!(
            out,
            "# HELP azcrate_request_duration_ms_sum Cumulative response duration in milliseconds."
        );
        let _ = writeln!(out, "# TYPE azcrate_request_duration_ms_sum counter");
        for group in RouteGroup::ALL {
            let ms = self.groups[group.index()]
                .duration_ms
                .load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "azcrate_request_duration_ms_sum{{route=\"{}\"}} {ms}",
                group.as_label()
            );
        }
        out
    }

    #[must_use]
    pub fn into_renderer(self: &Arc<Self>) -> azuniverse_runtime::MetricsRenderer {
        let metrics = Arc::clone(self);
        Arc::new(move |uptime| metrics.render_prometheus(uptime))
    }
}
