//! Scoped diagnostic search over the stored OpenObserve records (P2).
//!
//! The signed NDS server is the only caller: it authenticates the user, decides which scope the
//! request may read, and passes that decision in fixed headers next to its admin token. This
//! service never trusts the request body for identity. SQL is assembled only from validated
//! identifiers and fixed column names, so no request value can carry query syntax, and every hit
//! is projected onto the fixed, redacted `DiagnosticRecord` fields; raw stored rows never leave.
use crate::config::SearchConfig;
use crate::timestamp;
use crate::wire::{
    DiagnosticFilters, DiagnosticRecord, DiagnosticScope, DiagnosticSearchPage,
    DiagnosticSearchRequest, DiagnosticSignal,
};
use serde_json::{Map, Value};
use std::collections::BTreeSet;
use time::{Duration, OffsetDateTime};

/// Stored diagnostics are kept one week; a search never reaches further.
pub const MAX_WINDOW: Duration = Duration::days(7);
const MAX_RESPONSE_BYTES: usize = 1_048_576;
const MAX_METRIC_STREAMS: usize = 32;

/// The scope the server authorized, independent of what the body asked for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    Member { user: String },
    Organization { tenant: String },
    Global,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SearchError {
    Invalid,
    Forbidden,
    Unavailable,
}

/// Identifiers are the only values that reach SQL: they cannot contain quotes, spaces,
/// operators or comment markers.
pub fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// Stream names also appear as URL path segments, so dot-segments are refused.
fn stream_identifier(value: &str) -> bool {
    identifier(value) && !matches!(value, "." | "..")
}

/// Resolves the server's scope headers against the request body: the body may only narrow to
/// what the server authorized.
pub fn scope(
    kind: Option<&str>,
    subject: Option<&str>,
    request: &DiagnosticSearchRequest,
) -> Result<Scope, SearchError> {
    let subject = subject.filter(|s| identifier(s));
    let authorized = match (kind, subject) {
        (Some("member"), Some(user)) => Scope::Member { user: user.into() },
        (Some("organization"), Some(tenant)) => Scope::Organization {
            tenant: tenant.into(),
        },
        (Some("global"), None) => Scope::Global,
        _ => return Err(SearchError::Forbidden),
    };
    match (&request.scope, &authorized) {
        (DiagnosticScope::Member, Scope::Member { .. })
        | (DiagnosticScope::Global, Scope::Global) => Ok(authorized),
        (DiagnosticScope::Organization, Scope::Organization { tenant })
            if request.organization_id.as_deref() == Some(tenant.as_str()) =>
        {
            Ok(authorized)
        }
        _ => Err(SearchError::Forbidden),
    }
}

/// Where one signal is stored and how its columns are named. OpenObserve flattens dotted keys
/// with `_`; for traces it prefixes resource attributes with `service_` (the server attaches
/// `user.id`, `tenant.id` and `device.id` as resource attributes), while logs, metrics and span
/// attributes keep their flattened names.
pub struct Layout {
    pub stream: String,
    /// OpenObserve stream type, sent as `?type=` on every call.
    kind: &'static str,
    user: &'static str,
    tenant: &'static str,
    time: &'static str,
    required: &'static [&'static str],
    /// (record field, stored column)
    projection: &'static [(&'static str, &'static str)],
    filters: &'static [(&'static str, &'static str)],
}

const LOG_PROJECTION: &[(&str, &str)] = &[
    ("service_name", "service_name"),
    ("event_name", "event_name"),
    ("module", "module"),
    ("outcome", "outcome"),
    ("error_type", "error_type"),
    ("severity", "severity"),
    ("operation_id", "operation_id"),
    ("device_id", "device_id"),
    ("user_id", "user_id"),
    ("tenant_id", "tenant_id"),
    ("trace_id", "trace_id"),
    ("span_id", "span_id"),
    ("duration_ms", "duration_ms"),
];
const LOG_FILTERS: &[(&str, &str)] = &[
    ("operation_id", "operation_id"),
    ("event_name", "event_name"),
    ("module", "module"),
    ("device_id", "device_id"),
    ("outcome", "outcome"),
    ("trace_id", "trace_id"),
];
const TRACE_PROJECTION: &[(&str, &str)] = &[
    ("service_name", "service_name"),
    ("name", "operation_name"),
    ("module", "module"),
    ("operation_id", "operation_id"),
    ("device_id", "service_device_id"),
    ("user_id", "service_user_id"),
    ("tenant_id", "service_tenant_id"),
    ("trace_id", "trace_id"),
    ("span_id", "span_id"),
    ("duration_ms", "duration"),
];
const TRACE_FILTERS: &[(&str, &str)] = &[
    ("operation_id", "operation_id"),
    ("module", "module"),
    ("device_id", "service_device_id"),
    ("trace_id", "trace_id"),
];
const METRIC_PROJECTION: &[(&str, &str)] = &[
    ("service_name", "service_name"),
    ("name", "__name__"),
    ("module", "module"),
    ("outcome", "outcome"),
    ("error_type", "error_type"),
    ("device_id", "device_id"),
    ("user_id", "user_id"),
    ("tenant_id", "tenant_id"),
    ("value", "value"),
];
const METRIC_FILTERS: &[(&str, &str)] = &[
    ("event_name", "__name__"),
    ("module", "module"),
    ("device_id", "device_id"),
    ("outcome", "outcome"),
];

pub fn layout(
    signal: &DiagnosticSignal,
    logs: &str,
    traces: &str,
    metric: Option<&str>,
) -> Option<Layout> {
    match signal {
        DiagnosticSignal::Logs => stream_identifier(logs).then(|| Layout {
            stream: logs.into(),
            kind: "logs",
            user: "user_id",
            tenant: "tenant_id",
            time: "_timestamp",
            required: &["_timestamp", "service_name"],
            projection: LOG_PROJECTION,
            filters: LOG_FILTERS,
        }),
        DiagnosticSignal::Traces => stream_identifier(traces).then(|| Layout {
            stream: traces.into(),
            kind: "traces",
            user: "service_user_id",
            tenant: "service_tenant_id",
            time: "_timestamp",
            required: &["_timestamp", "service_name"],
            projection: TRACE_PROJECTION,
            filters: TRACE_FILTERS,
        }),
        DiagnosticSignal::Metrics => metric
            .filter(|s| stream_identifier(s))
            .map(|stream| Layout {
                stream: stream.into(),
                kind: "metrics",
                user: "user_id",
                tenant: "tenant_id",
                time: "_timestamp",
                required: &["_timestamp", "service_name", "value"],
                projection: METRIC_PROJECTION,
                filters: METRIC_FILTERS,
            }),
    }
}

const FILTER_ORDER: [&str; 6] = [
    "operation_id",
    "event_name",
    "module",
    "device_id",
    "outcome",
    "trace_id",
];

fn filter_value<'a>(filters: &'a DiagnosticFilters, field: &str) -> Option<&'a str> {
    match field {
        "operation_id" => filters.operation_id.as_deref(),
        "event_name" => filters.event_name.as_deref(),
        "module" => filters.module.as_deref(),
        "device_id" => filters.device_id.as_deref(),
        "outcome" => filters.outcome.as_deref(),
        "trace_id" => filters.trace_id.as_deref(),
        _ => None,
    }
}

fn allowed_filters(signal: &DiagnosticSignal) -> &'static [(&'static str, &'static str)] {
    match signal {
        DiagnosticSignal::Logs => LOG_FILTERS,
        DiagnosticSignal::Traces => TRACE_FILTERS,
        DiagnosticSignal::Metrics => METRIC_FILTERS,
    }
}

fn validate_filters<'a>(
    allowed: &[(&str, &'static str)],
    request: &'a DiagnosticSearchRequest,
) -> Result<Vec<(&'static str, &'a str)>, SearchError> {
    let mut conditions = Vec::new();
    if let Some(filters) = &request.filters {
        for field in FILTER_ORDER {
            let Some(value) = filter_value(filters, field) else {
                continue;
            };
            if !identifier(value) {
                return Err(SearchError::Invalid);
            }
            if matches!(request.signal, DiagnosticSignal::Metrics)
                && field == "event_name"
                && !stream_identifier(value)
            {
                return Err(SearchError::Invalid);
            }
            let column = allowed
                .iter()
                .find(|(name, _)| *name == field)
                .map(|(_, column)| *column)
                .ok_or(SearchError::Invalid)?;
            conditions.push((column, value));
        }
    }
    Ok(conditions)
}

/// The time window in microseconds, bounded to the retention and to the present.
pub fn window(
    request: &DiagnosticSearchRequest,
    now: OffsetDateTime,
) -> Result<(i64, i64), SearchError> {
    let parse = |value: &str| timestamp::parse(value).map_err(|_| SearchError::Invalid);
    let (start, end) = (parse(&request.start)?, parse(&request.end)?);
    if end <= start || end - start > MAX_WINDOW || end > now + Duration::minutes(1) {
        return Err(SearchError::Invalid);
    }
    Ok((timestamp::micros(start), timestamp::micros(end)))
}

/// The one SQL statement for this request and scope, or `None` when a condition names a column
/// the stream has never stored, so no record can match. OpenObserve refuses any reference to an
/// unknown column (`SearchFieldNotFound`), so the projection is also limited to stored columns.
pub fn sql(
    layout: &Layout,
    scope: &Scope,
    request: &DiagnosticSearchRequest,
    stored: &BTreeSet<String>,
) -> Result<Option<String>, SearchError> {
    if !(1..=200).contains(&request.limit) || !stream_identifier(&layout.stream) {
        return Err(SearchError::Invalid);
    }
    let mut conditions = Vec::new();
    match scope {
        Scope::Member { user } => conditions.push((layout.user, user.as_str())),
        Scope::Organization { tenant } => conditions.push((layout.tenant, tenant.as_str())),
        Scope::Global => {}
    }
    conditions.extend(validate_filters(layout.filters, request)?);
    if layout
        .required
        .iter()
        .any(|column| !stored.contains(*column))
        || conditions
            .iter()
            .any(|(column, _)| !stored.contains(*column))
    {
        return Ok(None);
    }
    let columns = std::iter::once(layout.time)
        .chain(
            layout
                .projection
                .iter()
                .map(|(_, column)| *column)
                .filter(|column| stored.contains(*column)),
        )
        .collect::<Vec<_>>()
        .join(", ");
    let filter = if conditions.is_empty() {
        String::new()
    } else {
        let terms = conditions
            .iter()
            .map(|(column, value)| format!("{column} = '{value}'"))
            .collect::<Vec<_>>();
        format!(" WHERE {}", terms.join(" AND "))
    };
    Ok(Some(format!(
        "SELECT {columns} FROM \"{}\"{filter} ORDER BY {} DESC",
        layout.stream, layout.time
    )))
}

fn text(hit: &Map<String, Value>, column: &str) -> Option<String> {
    hit.get(column)
        .and_then(Value::as_str)
        .filter(|value| {
            !value.is_empty() && value.len() <= 128 && !value.chars().any(char::is_control)
        })
        .map(str::to_owned)
}

/// Projects one stored hit onto the record; anything outside the fixed fields is dropped, and
/// a hit without a valid time, service, or metric value is skipped rather than invented.
pub fn project(
    layout: &Layout,
    signal: &DiagnosticSignal,
    hit: &Map<String, Value>,
) -> Option<DiagnosticRecord> {
    let micros = hit.get(layout.time)?.as_i64()?;
    let timestamp = timestamp::format_millis(micros)?;
    let column = |field: &str| {
        layout
            .projection
            .iter()
            .find(|(name, _)| *name == field)
            .map(|(_, column)| *column)
    };
    let field = |name: &str| column(name).and_then(|c| text(hit, c));
    let duration_ms = column("duration_ms")
        .and_then(|c| hit.get(c))
        .and_then(Value::as_f64)
        .map(|value| match signal {
            // OpenObserve records span duration in microseconds.
            DiagnosticSignal::Traces => value / 1000.0,
            _ => value,
        })
        .filter(|value| (0.0..=86_400_000.0).contains(value));
    let value = column("value")
        .and_then(|c| hit.get(c))
        .and_then(Value::as_f64)
        .filter(|value| value.is_finite());
    if matches!(signal, DiagnosticSignal::Metrics) && value.is_none() {
        return None;
    }
    let name = match column("name").and_then(|c| hit.get(c)) {
        Some(_) => field("name"),
        None if matches!(signal, DiagnosticSignal::Metrics) => {
            stream_identifier(&layout.stream).then(|| layout.stream.clone())
        }
        None => None,
    };
    Some(DiagnosticRecord {
        timestamp,
        signal: signal.clone(),
        service_name: field("service_name")?,
        event_name: field("event_name"),
        module: field("module"),
        outcome: field("outcome"),
        error_type: field("error_type"),
        severity: field("severity"),
        operation_id: field("operation_id"),
        device_id: field("device_id"),
        user_id: field("user_id"),
        tenant_id: field("tenant_id"),
        trace_id: field("trace_id"),
        span_id: field("span_id"),
        name,
        duration_ms,
        value,
    })
}

async fn fetch(
    request: reqwest::RequestBuilder,
    config: &SearchConfig,
) -> Result<Option<Value>, SearchError> {
    let mut response = request
        .basic_auth(&config.user, Some(config.password.expose()))
        .send()
        .await
        .map_err(|_| SearchError::Unavailable)?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !response.status().is_success() {
        return Err(SearchError::Unavailable);
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| SearchError::Unavailable)?
    {
        if bytes.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(SearchError::Unavailable);
        }
        bytes.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| SearchError::Unavailable)
}

async fn metric_streams(
    http: &reqwest::Client,
    config: &SearchConfig,
) -> Result<(Vec<String>, bool), SearchError> {
    let mut url = config
        .url
        .join(&format!("api/{}/streams", config.organization))
        .map_err(|_| SearchError::Unavailable)?;
    url.query_pairs_mut().append_pair("type", "metrics");
    let Some(document) = fetch(http.get(url), config).await? else {
        return Ok((Vec::new(), false));
    };
    let list = document
        .get("list")
        .and_then(Value::as_array)
        .ok_or(SearchError::Unavailable)?;
    let mut names = BTreeSet::new();
    for entry in list {
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if !stream_identifier(name) {
            continue;
        }
        // OpenObserve stores Histogram datapoints in _bucket/_count/_sum streams;
        // the parent Histogram stream holds metadata only with an empty schema.
        let histogram_parent = entry
            .get("metrics_meta")
            .and_then(|meta| meta.get("metric_type"))
            .and_then(Value::as_str)
            == Some("Histogram");
        if !histogram_parent {
            names.insert(name.to_owned());
        }
    }
    let truncated = names.len() > MAX_METRIC_STREAMS;
    let streams = names.into_iter().take(MAX_METRIC_STREAMS).collect();
    Ok((streams, truncated))
}

#[allow(clippy::too_many_arguments)]
async fn query_stream(
    http: &reqwest::Client,
    config: &SearchConfig,
    layout: &Layout,
    scope: &Scope,
    request: &DiagnosticSearchRequest,
    start: i64,
    end: i64,
    limit: usize,
) -> Result<(Vec<(i64, DiagnosticRecord)>, bool), SearchError> {
    let endpoint = |path: String| {
        let mut url = config
            .url
            .join(&path)
            .map_err(|_| SearchError::Unavailable)?;
        url.query_pairs_mut().append_pair("type", layout.kind);
        Ok::<_, SearchError>(url)
    };
    let schema = fetch(
        http.get(endpoint(format!(
            "api/{}/streams/{}/schema",
            config.organization, layout.stream
        ))?),
        config,
    )
    .await?;
    let stored = schema
        .as_ref()
        .and_then(|document| document.get("schema"))
        .and_then(Value::as_array)
        .map(|fields| {
            fields
                .iter()
                .filter_map(|field| field.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .collect::<BTreeSet<_>>()
        })
        .unwrap_or_default();
    let Some(statement) = sql(layout, scope, request, &stored)? else {
        return Ok((Vec::new(), false));
    };
    let body = serde_json::json!({
        "query": {
            "sql": statement,
            "start_time": start,
            "end_time": end,
            "from": 0,
            "size": i64::from(request.limit) + 1,
        }
    });
    let document = fetch(
        http.post(endpoint(format!("api/{}/_search", config.organization))?)
            .json(&body),
        config,
    )
    .await?
    .ok_or(SearchError::Unavailable)?;
    let hits = document
        .get("hits")
        .and_then(Value::as_array)
        .ok_or(SearchError::Unavailable)?;
    let mut records = Vec::with_capacity(limit);
    let mut extra_valid = false;
    for hit in hits.iter().filter_map(Value::as_object) {
        let Some(micros) = hit.get(layout.time).and_then(Value::as_i64) else {
            continue;
        };
        let Some(record) = project(layout, &request.signal, hit) else {
            continue;
        };
        if records.len() < limit {
            records.push((micros, record));
        } else {
            extra_valid = true;
            break;
        }
    }
    Ok((records, extra_valid || hits.len() > limit))
}

/// Reads one page from OpenObserve with the service's own search account: first each stream's
/// stored columns, then bounded SQL pages projected onto fixed records.
pub async fn search(
    http: &reqwest::Client,
    config: &SearchConfig,
    scope: &Scope,
    request: &DiagnosticSearchRequest,
    now: OffsetDateTime,
) -> Result<DiagnosticSearchPage, SearchError> {
    let started = std::time::Instant::now();
    if !(1..=200).contains(&request.limit) {
        return Err(SearchError::Invalid);
    }
    validate_filters(allowed_filters(&request.signal), request)?;
    let (start, end) = window(request, now)?;
    let limit = usize::try_from(request.limit).map_err(|_| SearchError::Invalid)?;
    let page = |records, truncated| DiagnosticSearchPage {
        records,
        truncated,
        took_ms: i32::try_from(started.elapsed().as_millis().min(600_000)).unwrap_or(600_000),
    };
    if !matches!(request.signal, DiagnosticSignal::Metrics) {
        let layout = layout(&request.signal, &config.logs, &config.traces, None)
            .ok_or(SearchError::Invalid)?;
        let (rows, truncated) =
            query_stream(http, config, &layout, scope, request, start, end, limit).await?;
        let records = rows.into_iter().map(|(_, record)| record).collect();
        return Ok(page(records, truncated));
    }
    let (streams, mut truncated) = match request
        .filters
        .as_ref()
        .and_then(|filters| filters.event_name.as_deref())
    {
        Some(name) => (vec![name.to_owned()], false),
        None => metric_streams(http, config).await?,
    };
    let mut rows = Vec::new();
    for stream in streams {
        let layout = layout(&request.signal, &config.logs, &config.traces, Some(&stream))
            .ok_or(SearchError::Invalid)?;
        let (stream_rows, stream_truncated) =
            query_stream(http, config, &layout, scope, request, start, end, limit).await?;
        truncated |= stream_truncated;
        rows.extend(stream_rows);
    }
    rows.sort_by(|(left_ts, left), (right_ts, right)| {
        right_ts
            .cmp(left_ts)
            .then_with(|| left.name.cmp(&right.name))
            .then_with(|| left.service_name.cmp(&right.service_name))
            .then_with(|| left.error_type.cmp(&right.error_type))
            .then_with(|| left.user_id.cmp(&right.user_id))
            .then_with(|| left.tenant_id.cmp(&right.tenant_id))
            .then_with(|| left.device_id.cmp(&right.device_id))
            .then_with(|| {
                left.value
                    .unwrap_or(0.0)
                    .total_cmp(&right.value.unwrap_or(0.0))
            })
    });
    if rows.len() > limit {
        truncated = true;
        rows.truncate(limit);
    }
    let records = rows.into_iter().map(|(_, record)| record).collect();
    Ok(page(records, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> DiagnosticSearchRequest {
        DiagnosticSearchRequest {
            scope: DiagnosticScope::Member,
            organization_id: None,
            signal: DiagnosticSignal::Logs,
            start: "2026-11-01T00:00:00Z".into(),
            end: "2026-11-01T01:00:00Z".into(),
            filters: Some(DiagnosticFilters {
                operation_id: Some("op-1".into()),
                event_name: Some("module.admission.fullauto".into()),
                module: None,
                device_id: None,
                outcome: None,
                trace_id: None,
            }),
            limit: 50,
        }
    }

    fn metric_request(metric: Option<&str>) -> DiagnosticSearchRequest {
        DiagnosticSearchRequest {
            scope: DiagnosticScope::Global,
            organization_id: None,
            signal: DiagnosticSignal::Metrics,
            start: "2026-11-01T00:00:00Z".into(),
            end: "2026-11-01T01:00:00Z".into(),
            filters: metric.map(|name| DiagnosticFilters {
                operation_id: None,
                event_name: Some(name.into()),
                module: None,
                device_id: None,
                outcome: None,
                trace_id: None,
            }),
            limit: 50,
        }
    }

    #[test]
    fn the_server_decides_the_scope_and_the_body_can_only_narrow_to_it() {
        let member = request();
        assert_eq!(
            scope(Some("member"), Some("user-1"), &member),
            Ok(Scope::Member {
                user: "user-1".into()
            })
        );
        // A body that asks for more than the server authorized is refused.
        let mut global = request();
        global.scope = DiagnosticScope::Global;
        assert_eq!(
            scope(Some("member"), Some("user-1"), &global),
            Err(SearchError::Forbidden)
        );
        let mut org = request();
        org.scope = DiagnosticScope::Organization;
        org.organization_id = Some("org-2".into());
        assert_eq!(
            scope(Some("organization"), Some("org-1"), &org),
            Err(SearchError::Forbidden)
        );
        org.organization_id = Some("org-1".into());
        assert!(scope(Some("organization"), Some("org-1"), &org).is_ok());
        assert_eq!(scope(None, None, &member), Err(SearchError::Forbidden));
        assert_eq!(
            scope(Some("member"), Some("x' OR '1'='1"), &member),
            Err(SearchError::Forbidden)
        );
        assert_eq!(scope(Some("global"), None, &global), Ok(Scope::Global));
    }

    fn every_column() -> BTreeSet<String> {
        LOG_PROJECTION
            .iter()
            .chain(TRACE_PROJECTION)
            .chain(METRIC_PROJECTION)
            .map(|(_, column)| column.to_string())
            .chain(["_timestamp", "service_tenant_id"].map(String::from))
            .collect()
    }

    #[test]
    fn sql_is_built_from_identifiers_and_fixed_columns_only() {
        let all = every_column();
        let member = Scope::Member {
            user: "user-1".into(),
        };
        let unfiltered = DiagnosticSearchRequest {
            filters: None,
            ..request()
        };
        let logs = layout(&DiagnosticSignal::Logs, "nds", "default", None).unwrap();
        assert_eq!(
            sql(&logs, &member, &request(), &all).unwrap().unwrap(),
            "SELECT _timestamp, service_name, event_name, module, outcome, error_type, severity, \
             operation_id, device_id, user_id, tenant_id, trace_id, span_id, duration_ms FROM \"nds\" \
             WHERE user_id = 'user-1' AND operation_id = 'op-1' AND event_name = 'module.admission.fullauto' \
             ORDER BY _timestamp DESC"
        );
        let traces = layout(&DiagnosticSignal::Traces, "nds", "default", None).unwrap();
        let organization = Scope::Organization {
            tenant: "org-1".into(),
        };
        let statement = sql(&traces, &organization, &unfiltered, &all)
            .unwrap()
            .unwrap();
        assert!(
            statement.contains("FROM \"default\" WHERE service_tenant_id = 'org-1'"),
            "{statement}"
        );
        let global = sql(&logs, &Scope::Global, &unfiltered, &all)
            .unwrap()
            .unwrap();
        assert!(!global.contains("WHERE"), "{global}");
        // Anything that is not an identifier never reaches SQL.
        let mut hostile = request();
        hostile.filters.as_mut().unwrap().module = Some("x' OR 1=1 --".into());
        assert_eq!(
            sql(&logs, &Scope::Global, &hostile, &all),
            Err(SearchError::Invalid)
        );
        // A filter the signal does not record is refused, not silently dropped.
        let mut event_on_traces = request();
        event_on_traces.signal = DiagnosticSignal::Traces;
        assert_eq!(
            sql(&traces, &Scope::Global, &event_on_traces, &all),
            Err(SearchError::Invalid)
        );
        for limit in [0, 201] {
            assert_eq!(
                sql(
                    &logs,
                    &Scope::Global,
                    &DiagnosticSearchRequest { limit, ..request() },
                    &all
                ),
                Err(SearchError::Invalid)
            );
        }
    }

    #[test]
    fn metrics_layout_sql_enforces_scope_schema_and_allowed_filters() {
        let all = every_column();
        let metrics = layout(
            &DiagnosticSignal::Metrics,
            "nds",
            "default",
            Some("nds_observability_requests_rejected"),
        )
        .unwrap();
        let req = DiagnosticSearchRequest {
            filters: Some(DiagnosticFilters {
                operation_id: None,
                event_name: Some("nds_observability_requests_rejected".into()),
                module: Some("observability".into()),
                device_id: None,
                outcome: Some("rejected".into()),
                trace_id: None,
            }),
            ..metric_request(None)
        };
        assert_eq!(
            sql(&metrics, &Scope::Global, &req, &all).unwrap().unwrap(),
            "SELECT _timestamp, service_name, __name__, module, outcome, error_type, device_id, \
             user_id, tenant_id, value FROM \"nds_observability_requests_rejected\" \
             WHERE __name__ = 'nds_observability_requests_rejected' \
             AND module = 'observability' AND outcome = 'rejected' \
             ORDER BY _timestamp DESC"
        );
        let member = Scope::Member {
            user: "user-1".into(),
        };
        let member_sql = sql(&metrics, &member, &metric_request(None), &all)
            .unwrap()
            .unwrap();
        assert!(
            member_sql.contains("WHERE user_id = 'user-1'"),
            "{member_sql}"
        );
        let org = Scope::Organization {
            tenant: "org-1".into(),
        };
        let org_sql = sql(&metrics, &org, &metric_request(None), &all)
            .unwrap()
            .unwrap();
        assert!(org_sql.contains("WHERE tenant_id = 'org-1'"), "{org_sql}");
        // Unscoped collector metrics have no user_id or tenant_id column, so member/org scopes skip them.
        let collector_only: BTreeSet<String> = ["_timestamp", "service_name", "__name__", "value"]
            .map(String::from)
            .into();
        assert_eq!(
            sql(&metrics, &member, &metric_request(None), &collector_only),
            Ok(None)
        );
        assert_eq!(
            sql(&metrics, &org, &metric_request(None), &collector_only),
            Ok(None)
        );
        assert!(
            sql(
                &metrics,
                &Scope::Global,
                &metric_request(None),
                &collector_only
            )
            .unwrap()
            .is_some()
        );
        // A metric stream without a value column (for example an empty Histogram parent) is skipped.
        let without_value: BTreeSet<String> = ["_timestamp", "service_name", "__name__"]
            .map(String::from)
            .into();
        assert_eq!(
            sql(
                &metrics,
                &Scope::Global,
                &metric_request(None),
                &without_value
            ),
            Ok(None)
        );
        // Per-trace and per-operation filters are refused on metrics.
        for bad in [
            DiagnosticFilters {
                operation_id: Some("op-1".into()),
                event_name: None,
                module: None,
                device_id: None,
                outcome: None,
                trace_id: None,
            },
            DiagnosticFilters {
                operation_id: None,
                event_name: None,
                module: None,
                device_id: None,
                outcome: None,
                trace_id: Some("a".repeat(32)),
            },
        ] {
            let bad_req = DiagnosticSearchRequest {
                filters: Some(bad),
                ..metric_request(None)
            };
            assert_eq!(
                sql(&metrics, &Scope::Global, &bad_req, &all),
                Err(SearchError::Invalid)
            );
        }
        // Dot-segment stream names cannot traverse OpenObserve URL paths.
        for traversal in [".", ".."] {
            assert!(
                layout(
                    &DiagnosticSignal::Metrics,
                    "nds",
                    "default",
                    Some(traversal)
                )
                .is_none()
            );
            assert_eq!(
                sql(
                    &metrics,
                    &Scope::Global,
                    &metric_request(Some(traversal)),
                    &all
                ),
                Err(SearchError::Invalid)
            );
        }
    }

    #[test]
    fn only_stored_columns_are_named_and_an_unstored_condition_matches_nothing() {
        let logs = layout(&DiagnosticSignal::Logs, "nds", "default", None).unwrap();
        let young: BTreeSet<String> = ["_timestamp", "service_name", "user_id", "event_name"]
            .map(String::from)
            .into();
        let member = Scope::Member {
            user: "user-1".into(),
        };
        let unfiltered = DiagnosticSearchRequest {
            filters: None,
            ..request()
        };
        assert_eq!(
            sql(&logs, &member, &unfiltered, &young).unwrap().unwrap(),
            "SELECT _timestamp, service_name, event_name, user_id FROM \"nds\" \
             WHERE user_id = 'user-1' ORDER BY _timestamp DESC"
        );
        // `operation_id` was never stored, so the filtered search has no match to find.
        assert_eq!(sql(&logs, &member, &request(), &young), Ok(None));
        let organization = Scope::Organization {
            tenant: "org-1".into(),
        };
        assert_eq!(sql(&logs, &organization, &unfiltered, &young), Ok(None));
        assert_eq!(
            sql(&logs, &Scope::Global, &unfiltered, &BTreeSet::new()),
            Ok(None)
        );
    }

    #[test]
    fn the_window_stays_inside_the_retention_and_the_present() {
        let now = timestamp::parse("2026-11-01T02:00:00Z").unwrap();
        assert!(window(&request(), now).is_ok());
        let mut long = request();
        long.start = "2026-10-24T00:00:00Z".into();
        assert_eq!(window(&long, now), Err(SearchError::Invalid));
        let mut reversed = request();
        reversed.end = reversed.start.clone();
        assert_eq!(window(&reversed, now), Err(SearchError::Invalid));
        let mut future = request();
        future.end = "2026-11-01T03:00:00Z".into();
        assert_eq!(window(&future, now), Err(SearchError::Invalid));
    }

    #[test]
    fn hits_are_projected_onto_fixed_fields_only() {
        let logs = layout(&DiagnosticSignal::Logs, "nds", "default", None).unwrap();
        let hit = serde_json::json!({
            "_timestamp": 1_793_500_000_000_000_i64,
            "service_name": "nddev-device-sync-agent",
            "event_name": "module.admission.fullauto",
            "user_id": "user-1",
            "message": "never returned",
            "secret_canary": "never returned",
            "outcome": "line\nbreak"
        });
        let record = project(&logs, &DiagnosticSignal::Logs, hit.as_object().unwrap()).unwrap();
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["event_name"], "module.admission.fullauto");
        assert!(json.get("message").is_none() && json.get("secret_canary").is_none());
        assert!(
            json.get("outcome").is_none(),
            "control characters are not projected"
        );
        let traces = layout(&DiagnosticSignal::Traces, "nds", "default", None).unwrap();
        let span = serde_json::json!({"_timestamp": 1_793_500_000_000_000_i64, "service_name": "agent",
            "operation_name": "local_use", "duration": 2500, "service_user_id": "user-1"});
        let record = project(
            &traces,
            &DiagnosticSignal::Traces,
            span.as_object().unwrap(),
        )
        .unwrap();
        assert_eq!(
            (
                record.name.as_deref(),
                record.duration_ms,
                record.user_id.as_deref()
            ),
            (Some("local_use"), Some(2.5), Some("user-1"))
        );
        let metrics = layout(
            &DiagnosticSignal::Metrics,
            "nds",
            "default",
            Some("nds_observability_requests_rejected"),
        )
        .unwrap();
        let metric_hit = serde_json::json!({
            "_timestamp": 1_793_500_000_000_000_i64,
            "service_name": "nddev-device-sync-observability",
            "__name__": "nds_observability_requests_rejected",
            "module": "observability",
            "outcome": "rejected",
            "error_type": "capacity",
            "value": 3.0,
            "secret_canary": "never returned"
        });
        let record = project(
            &metrics,
            &DiagnosticSignal::Metrics,
            metric_hit.as_object().unwrap(),
        )
        .unwrap();
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["signal"], "metrics");
        assert_eq!(json["name"], "nds_observability_requests_rejected");
        assert_eq!(json["error_type"], "capacity");
        assert_eq!(json["value"], 3.0);
        assert!(json.get("secret_canary").is_none());
        assert!(json.get("event_name").is_none());
        // Zero is a valid metric datum, and stream name fills missing __name__.
        let zero_hit = serde_json::json!({
            "_timestamp": 1_793_500_000_000_000_i64,
            "service_name": "nddev-device-sync-observability",
            "value": 0
        });
        let zero = project(
            &metrics,
            &DiagnosticSignal::Metrics,
            zero_hit.as_object().unwrap(),
        )
        .unwrap();
        assert_eq!(
            (zero.name.as_deref(), zero.value),
            (Some("nds_observability_requests_rejected"), Some(0.0))
        );
        // Metric hits without a numeric value are skipped rather than invented.
        assert!(
            project(
                &metrics,
                &DiagnosticSignal::Metrics,
                serde_json::json!({
                    "_timestamp": 1_793_500_000_000_000_i64,
                    "service_name": "nddev-device-sync-observability",
                    "__name__": "nds_observability_requests_rejected",
                    "value": "not-a-number"
                })
                .as_object()
                .unwrap()
            )
            .is_none()
        );
        assert!(
            project(
                &logs,
                &DiagnosticSignal::Logs,
                serde_json::json!({"service_name": "x"})
                    .as_object()
                    .unwrap()
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn one_page_is_read_with_the_read_account_and_truncation_is_reported() {
        use axum::{Json, Router, http::HeaderMap, routing::post};
        use std::sync::{Arc, Mutex};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let seen = Arc::new(Mutex::new(None::<(Option<String>, Value)>));
        let captured = seen.clone();
        let fake = Router::new()
            .route(
                "/oo/api/default/streams/nds/schema",
                axum::routing::get(|| async {
                    Json(serde_json::json!({"name": "nds", "schema": [
                        {"name": "_timestamp", "type": "Int64"},
                        {"name": "service_name", "type": "Utf8"},
                        {"name": "event_name", "type": "Utf8"},
                        {"name": "user_id", "type": "Utf8"},
                        {"name": "raw", "type": "Utf8"}]}))
                }),
            )
            .route(
                "/oo/api/default/_search",
                post(
                    move |headers: HeaderMap,
                          axum::extract::RawQuery(query): axum::extract::RawQuery,
                          Json(body): Json<Value>| {
                        let captured = captured.clone();
                        async move {
                            let auth = headers
                                .get("authorization")
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_owned);
                            assert_eq!(query.as_deref(), Some("type=logs"));
                            *captured.lock().unwrap() = Some((auth, body));
                            let hit = |n: i64| {
                                serde_json::json!({"_timestamp": 1_793_500_000_000_000_i64 + n,
                            "service_name": "nddev-device-sync-server", "user_id": "user-1",
                            "event_name": "operation.completed", "raw": "dropped"})
                            };
                            Json(serde_json::json!({"hits": [hit(3), hit(2), hit(1)], "total": 3}))
                        }
                    },
                ),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, fake).await });
        let config = SearchConfig {
            url: reqwest::Url::parse(&format!("http://{address}/oo/")).unwrap(),
            organization: "default".into(),
            logs: "nds".into(),
            traces: "default".into(),
            user: "nds-search@nddev.local".into(),
            password: crate::config::Secret::for_tests("read-only-password"),
        };
        let now = timestamp::parse("2026-11-01T02:00:00Z").unwrap();
        let page = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Member {
                user: "user-1".into(),
            },
            &DiagnosticSearchRequest {
                limit: 2,
                filters: None,
                ..request()
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(page.records.len(), 2);
        assert!(page.truncated);
        let json = serde_json::to_value(&page.records[0]).unwrap();
        assert_eq!(json["timestamp"], "2026-11-01T02:26:40.000Z");
        assert!(json.get("raw").is_none());
        let (auth, body) = seen.lock().unwrap().take().unwrap();
        assert!(auth.unwrap().starts_with("Basic "));
        assert_eq!(body["query"]["size"], 3);
        assert_eq!(body["query"]["start_time"], 1_793_491_200_000_000_i64);
        assert!(
            body["query"]["sql"]
                .as_str()
                .unwrap()
                .contains("WHERE user_id = 'user-1'")
        );
        // An unreachable or failing store is reported as unavailable, never as an empty page.
        let gone = SearchConfig {
            url: reqwest::Url::parse("http://127.0.0.1:9/").unwrap(),
            ..config
        };
        assert_eq!(
            search(
                &reqwest::Client::new(),
                &gone,
                &Scope::Global,
                &DiagnosticSearchRequest {
                    scope: DiagnosticScope::Global,
                    ..request()
                },
                now
            )
            .await
            .err(),
            Some(SearchError::Unavailable)
        );
    }

    #[tokio::test]
    async fn metric_search_discovers_filters_merges_and_isolates_scopes() {
        use axum::{
            Json, Router,
            extract::{Path, RawQuery},
            http::StatusCode,
            response::IntoResponse,
            routing::{get, post},
        };
        use std::sync::{Arc, Mutex};
        let _ = rustls::crypto::ring::default_provider().install_default();
        let queries = Arc::new(Mutex::new(Vec::<String>::new()));
        let recorded = queries.clone();
        let fake = Router::new()
            .route(
                "/oo/api/default/streams",
                get(|RawQuery(query): RawQuery| async move {
                    assert_eq!(query.as_deref(), Some("type=metrics"));
                    Json(serde_json::json!({"list": [
                        {"name": "nds_observability_events_accepted", "metrics_meta": {"metric_type": "Counter"}},
                        {"name": "nds_observability_processing_duration_ms", "metrics_meta": {"metric_type": "Histogram"}},
                        {"name": "nds_scoped_counter", "metrics_meta": {"metric_type": "Counter"}}
                    ]}))
                }),
            )
            .route(
                "/oo/api/default/streams/{stream}/schema",
                get(|Path(stream): Path<String>, RawQuery(query): RawQuery| async move {
                    assert_eq!(query.as_deref(), Some("type=metrics"));
                    match stream.as_str() {
                        "nds_observability_events_accepted" => Json(serde_json::json!({
                            "name": stream,
                            "schema": [
                                {"name": "_timestamp", "type": "Int64"},
                                {"name": "__name__", "type": "Utf8"},
                                {"name": "service_name", "type": "Utf8"},
                                {"name": "value", "type": "Float64"}
                            ]
                        }))
                        .into_response(),
                        "nds_scoped_counter" => Json(serde_json::json!({
                            "name": stream,
                            "schema": [
                                {"name": "_timestamp", "type": "Int64"},
                                {"name": "__name__", "type": "Utf8"},
                                {"name": "service_name", "type": "Utf8"},
                                {"name": "user_id", "type": "Utf8"},
                                {"name": "tenant_id", "type": "Utf8"},
                                {"name": "value", "type": "Float64"}
                            ]
                        }))
                        .into_response(),
                        _ => StatusCode::NOT_FOUND.into_response(),
                    }
                }),
            )
            .route(
                "/oo/api/default/_search",
                post(
                    move |RawQuery(query): RawQuery, Json(body): Json<Value>| {
                        let recorded = recorded.clone();
                        async move {
                            assert_eq!(query.as_deref(), Some("type=metrics"));
                            let sql = body["query"]["sql"].as_str().unwrap().to_owned();
                            recorded.lock().unwrap().push(sql.clone());
                            if sql.contains("FROM \"nds_observability_events_accepted\"") {
                                Json(serde_json::json!({"hits": [
                                    {"_timestamp": 1_793_500_000_000_300_i64, "__name__": "nds_observability_events_accepted",
                                     "service_name": "nddev-device-sync-observability", "value": 9.0, "secret_canary": "drop"},
                                    {"_timestamp": 1_793_500_000_000_100_i64, "__name__": "nds_observability_events_accepted",
                                     "service_name": "nddev-device-sync-observability", "value": 4.0}
                                ]}))
                            } else {
                                Json(serde_json::json!({"hits": [
                                    {"_timestamp": 1_793_500_000_000_200_i64, "__name__": "nds_scoped_counter",
                                     "service_name": "nddev-device-sync-server", "user_id": "user-1",
                                     "tenant_id": "org-1", "value": 7.5}
                                ]}))
                            }
                        }
                    },
                ),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, fake).await });
        let config = SearchConfig {
            url: reqwest::Url::parse(&format!("http://{address}/oo/")).unwrap(),
            organization: "default".into(),
            logs: "nds".into(),
            traces: "default".into(),
            user: "nds-search@nddev.local".into(),
            password: crate::config::Secret::for_tests("read-only-password"),
        };
        let now = timestamp::parse("2026-11-01T02:00:00Z").unwrap();

        // Global discovery merges both metric streams by descending timestamp, skips Histogram parent, and reports truncation.
        let global = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &DiagnosticSearchRequest {
                limit: 2,
                ..metric_request(None)
            },
            now,
        )
        .await
        .unwrap();
        assert!(global.truncated);
        assert_eq!(global.records.len(), 2);
        assert_eq!(
            (global.records[0].name.as_deref(), global.records[0].value),
            (Some("nds_observability_events_accepted"), Some(9.0))
        );
        assert_eq!(
            (global.records[1].name.as_deref(), global.records[1].value),
            (Some("nds_scoped_counter"), Some(7.5))
        );

        // Filtered metric query queries only the requested stream and returns empty cleanly on unknown stream.
        queries.lock().unwrap().clear();
        let filtered = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &metric_request(Some("nds_observability_events_accepted")),
            now,
        )
        .await
        .unwrap();
        assert!(!filtered.truncated);
        assert_eq!(filtered.records.len(), 2);
        assert_eq!(queries.lock().unwrap().len(), 1);
        assert!(
            queries.lock().unwrap()[0]
                .contains("WHERE __name__ = 'nds_observability_events_accepted'")
        );

        let missing = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &metric_request(Some("nds_absent_metric")),
            now,
        )
        .await
        .unwrap();
        assert!(missing.records.is_empty() && !missing.truncated);

        // Member scope skips unscoped collector metric stream without executing _search on it.
        queries.lock().unwrap().clear();
        let member = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Member {
                user: "user-1".into(),
            },
            &DiagnosticSearchRequest {
                scope: DiagnosticScope::Member,
                ..metric_request(None)
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(member.records.len(), 1);
        assert_eq!(
            member.records[0].name.as_deref(),
            Some("nds_scoped_counter")
        );
        assert_eq!(member.records[0].user_id.as_deref(), Some("user-1"));
        assert_eq!(queries.lock().unwrap().len(), 1);
        assert!(queries.lock().unwrap()[0].contains("WHERE user_id = 'user-1'"));

        // Organization scope skips unscoped collector metrics and filters by tenant_id.
        queries.lock().unwrap().clear();
        let org = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Organization {
                tenant: "org-1".into(),
            },
            &DiagnosticSearchRequest {
                scope: DiagnosticScope::Organization,
                organization_id: Some("org-1".into()),
                ..metric_request(None)
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(org.records.len(), 1);
        assert_eq!(org.records[0].tenant_id.as_deref(), Some("org-1"));
        assert_eq!(queries.lock().unwrap().len(), 1);
        assert!(queries.lock().unwrap()[0].contains("WHERE tenant_id = 'org-1'"));

        // Invalid filters and dot-segment stream names are refused upfront without hitting OpenObserve.
        let gone = SearchConfig {
            url: reqwest::Url::parse("http://127.0.0.1:9/").unwrap(),
            ..config
        };
        assert_eq!(
            search(
                &reqwest::Client::new(),
                &gone,
                &Scope::Global,
                &metric_request(Some("..")),
                now,
            )
            .await
            .err(),
            Some(SearchError::Invalid)
        );
        assert_eq!(
            search(
                &reqwest::Client::new(),
                &gone,
                &Scope::Global,
                &DiagnosticSearchRequest {
                    filters: Some(DiagnosticFilters {
                        operation_id: None,
                        event_name: None,
                        module: None,
                        device_id: None,
                        outcome: None,
                        trace_id: Some("a".repeat(32)),
                    }),
                    ..metric_request(None)
                },
                now,
            )
            .await
            .err(),
            Some(SearchError::Invalid)
        );
    }

    #[tokio::test]
    async fn metric_stream_discovery_is_bounded_and_reports_truncation() {
        use axum::{Json, Router, extract::Path, routing::get};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let schema_calls = Arc::new(AtomicUsize::new(0));
        let counted = schema_calls.clone();
        let fake = Router::new()
            .route(
                "/oo/api/default/streams",
                get(|| async {
                    let list: Vec<_> = (0..=MAX_METRIC_STREAMS)
                        .map(|i| {
                            serde_json::json!({
                                "name": format!("nds_metric_{i:02}"),
                                "metrics_meta": {"metric_type": "Counter"}
                            })
                        })
                        .collect();
                    Json(serde_json::json!({"list": list}))
                }),
            )
            .route(
                "/oo/api/default/streams/{stream}/schema",
                get(move |Path(stream): Path<String>| {
                    let counted = counted.clone();
                    async move {
                        counted.fetch_add(1, Ordering::Relaxed);
                        Json(serde_json::json!({"name": stream, "schema": []}))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, fake).await });
        let config = SearchConfig {
            url: reqwest::Url::parse(&format!("http://{address}/oo/")).unwrap(),
            organization: "default".into(),
            logs: "nds".into(),
            traces: "default".into(),
            user: "nds-search@nddev.local".into(),
            password: crate::config::Secret::for_tests("read-only-password"),
        };
        let now = timestamp::parse("2026-11-01T02:00:00Z").unwrap();
        let page = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &metric_request(None),
            now,
        )
        .await
        .unwrap();
        assert!(page.records.is_empty());
        assert!(page.truncated);
        assert_eq!(schema_calls.load(Ordering::Relaxed), MAX_METRIC_STREAMS);
    }

    #[tokio::test]
    async fn unprojectable_metric_hits_do_not_crowd_out_valid_rows() {
        use axum::{
            Json, Router,
            extract::{Path, RawQuery},
            routing::{get, post},
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        let fake = Router::new()
            .route(
                "/oo/api/default/streams",
                get(|RawQuery(query): RawQuery| async move {
                    assert_eq!(query.as_deref(), Some("type=metrics"));
                    Json(serde_json::json!({"list": [
                        {"name": "nds_metric_stale_head", "metrics_meta": {"metric_type": "Gauge"}},
                        {"name": "nds_metric_older", "metrics_meta": {"metric_type": "Gauge"}}
                    ]}))
                }),
            )
            .route(
                "/oo/api/default/streams/{stream}/schema",
                get(
                    |Path(stream): Path<String>, RawQuery(query): RawQuery| async move {
                        assert_eq!(query.as_deref(), Some("type=metrics"));
                        Json(serde_json::json!({
                            "name": stream,
                            "schema": [
                                {"name": "_timestamp", "type": "Int64"},
                                {"name": "__name__", "type": "Utf8"},
                                {"name": "service_name", "type": "Utf8"},
                                {"name": "value", "type": "Float64"}
                            ]
                        }))
                    },
                ),
            )
            .route(
                "/oo/api/default/_search",
                post(
                    |RawQuery(query): RawQuery, Json(body): Json<Value>| async move {
                        assert_eq!(query.as_deref(), Some("type=metrics"));
                        let sql = body["query"]["sql"].as_str().unwrap();
                        let size = body["query"]["size"].as_u64().unwrap() as usize;
                        let rows = if sql.contains("FROM \"nds_metric_stale_head\"") {
                            vec![
                                // Newest row is stale / missing numeric value.
                                serde_json::json!({
                                    "_timestamp": 1_793_500_000_000_500_i64,
                                    "__name__": "nds_metric_stale_head",
                                    "service_name": "nddev-device-sync-observability",
                                    "value": Value::Null
                                }),
                                // Older valid sample within the fetched size=limit+1 window.
                                serde_json::json!({
                                    "_timestamp": 1_793_500_000_000_400_i64,
                                    "__name__": "nds_metric_stale_head",
                                    "service_name": "nddev-device-sync-observability",
                                    "value": 11.5
                                }),
                            ]
                        } else {
                            vec![serde_json::json!({
                                "_timestamp": 1_793_500_000_000_300_i64,
                                "__name__": "nds_metric_older",
                                "service_name": "nddev-device-sync-observability",
                                "value": 2.0
                            })]
                        };
                        let hits: Vec<_> = rows.into_iter().take(size).collect();
                        Json(serde_json::json!({"hits": hits}))
                    },
                ),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, fake).await });
        let config = SearchConfig {
            url: reqwest::Url::parse(&format!("http://{address}/oo/")).unwrap(),
            organization: "default".into(),
            logs: "nds".into(),
            traces: "default".into(),
            user: "nds-search@nddev.local".into(),
            password: crate::config::Secret::for_tests("read-only-password"),
        };
        let now = timestamp::parse("2026-11-01T02:00:00Z").unwrap();

        // Single-stream limit=1 skips the stale newest row and returns the valid older row
        // while keeping conservative truncation reporting because raw hits filled size=limit+1.
        let single = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &DiagnosticSearchRequest {
                limit: 1,
                ..metric_request(Some("nds_metric_stale_head"))
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(single.records.len(), 1);
        assert_eq!(
            (single.records[0].name.as_deref(), single.records[0].value),
            (Some("nds_metric_stale_head"), Some(11.5))
        );
        assert!(single.truncated);

        // Merged multi-stream paging at limit=1 selects the valid 400us sample from
        // nds_metric_stale_head ahead of the 300us sample from nds_metric_older.
        let merged_one = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &DiagnosticSearchRequest {
                limit: 1,
                ..metric_request(None)
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(merged_one.records.len(), 1);
        assert_eq!(
            (
                merged_one.records[0].name.as_deref(),
                merged_one.records[0].value
            ),
            (Some("nds_metric_stale_head"), Some(11.5))
        );
        assert!(merged_one.truncated);

        // Merged multi-stream paging at limit=2 fills both slots instead of under-returning.
        let merged_two = search(
            &reqwest::Client::new(),
            &config,
            &Scope::Global,
            &DiagnosticSearchRequest {
                limit: 2,
                ..metric_request(None)
            },
            now,
        )
        .await
        .unwrap();
        assert_eq!(merged_two.records.len(), 2);
        assert_eq!(
            (
                merged_two.records[0].name.as_deref(),
                merged_two.records[0].value
            ),
            (Some("nds_metric_stale_head"), Some(11.5))
        );
        assert_eq!(
            (
                merged_two.records[1].name.as_deref(),
                merged_two.records[1].value
            ),
            (Some("nds_metric_older"), Some(2.0))
        );
        assert!(!merged_two.truncated);
    }
}
