//! Generates authentic OTLP HTTP/protobuf metric payloads via opentelemetry-otlp
//! for isolated Compose acceptance through Vector; reads owned runtime specs on stdin.
use axum::{Router, body::Bytes, http::StatusCode, routing::post};
use opentelemetry::{KeyValue, metrics::MeterProvider as _};
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::{
    Resource,
    metrics::{PeriodicReader, SdkMeterProvider, Temporality},
};
use serde::Deserialize;
use std::{
    io::BufRead,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Spec {
    name: String,
    service_name: String,
    user_id: String,
    tenant_id: String,
    device_id: String,
    module: String,
    outcome: String,
    canary: String,
    value: f64,
}

fn main() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let specs: Vec<Spec> = std::io::stdin()
        .lock()
        .lines()
        .map(|line| line.expect("readable stdin"))
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(&line).expect("valid metric spec"))
        .collect();
    assert!(!specs.is_empty(), "at least one metric spec required");

    let captured: Arc<Mutex<Vec<Vec<u8>>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = captured.clone();
    let (addr_tx, addr_rx) = mpsc::channel();
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    let server = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("capture runtime");
        runtime.block_on(async move {
            let app = Router::new().route(
                "/v1/metrics",
                post(move |body: Bytes| {
                    let sink = sink.clone();
                    async move {
                        sink.lock().expect("capture lock").push(body.to_vec());
                        (StatusCode::OK, "{}")
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("ephemeral bind");
            addr_tx
                .send(listener.local_addr().expect("local addr"))
                .expect("send addr");
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stop_rx.await;
                })
                .await;
        });
    });

    let addr = addr_rx.recv().expect("server addr");
    let endpoint = format!("http://{addr}/v1/metrics");
    for spec in specs {
        let resource = Resource::builder_empty()
            .with_attributes([
                KeyValue::new("service.name", spec.service_name),
                KeyValue::new("user.id", spec.user_id),
                KeyValue::new("tenant.id", spec.tenant_id),
                KeyValue::new("device.id", spec.device_id),
            ])
            .build();
        let exporter = opentelemetry_otlp::MetricExporter::builder()
            .with_http()
            .with_protocol(Protocol::HttpBinary)
            .with_endpoint(endpoint.clone())
            .with_timeout(Duration::from_secs(2))
            .with_temporality(Temporality::Cumulative)
            .build()
            .expect("otlp metric exporter");
        let provider = SdkMeterProvider::builder()
            .with_resource(resource)
            .with_reader(
                PeriodicReader::builder(exporter)
                    .with_interval(Duration::from_secs(60))
                    .build(),
            )
            .build();
        let meter = provider.meter("nds-acceptance");
        let gauge = meter.f64_gauge(spec.name).build();
        gauge.record(
            spec.value,
            &[
                KeyValue::new("module", spec.module),
                KeyValue::new("outcome", spec.outcome),
                KeyValue::new("secret_canary", spec.canary),
            ],
        );
        provider.shutdown().expect("otlp metric flush");
    }

    let _ = stop_tx.send(());
    server.join().expect("capture server exit");

    let frames = captured.lock().expect("capture lock");
    assert!(!frames.is_empty(), "otlp exporter produced no frames");
    for frame in frames.iter() {
        println!("{}", base16ct::lower::encode_string(frame));
    }
}
