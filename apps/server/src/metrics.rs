use std::sync::LazyLock;

use axum::{extract::Request, middleware::Next, response::Response};
use prometheus::{
    histogram_opts, CounterVec, Encoder, HistogramVec, IntCounter, IntGauge, Registry,
    TextEncoder,
};

static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::new);

pub static MESSAGES_SENT: LazyLock<CounterVec> = LazyLock::new(|| {
    let c = CounterVec::new(
        prometheus::opts!("lumina_messages_sent_total", "Total messages sent"),
        &["delivery_mode"],
    )
    .unwrap();
    REGISTRY.register(Box::new(c.clone())).ok();
    c
});

pub static MESSAGES_DELIVERED: LazyLock<IntCounter> = LazyLock::new(|| {
    let c =
        IntCounter::new("lumina_messages_delivered_total", "Total messages delivered").unwrap();
    REGISTRY.register(Box::new(c.clone())).ok();
    c
});

pub static ACTIVE_CONNECTIONS: LazyLock<IntGauge> = LazyLock::new(|| {
    let g =
        IntGauge::new("lumina_active_connections", "Active WebSocket connections").unwrap();
    REGISTRY.register(Box::new(g.clone())).ok();
    g
});

pub static HTTP_REQUESTS: LazyLock<CounterVec> = LazyLock::new(|| {
    let c = CounterVec::new(
        prometheus::opts!("lumina_http_requests_total", "Total HTTP requests"),
        &["method", "path", "status"],
    )
    .unwrap();
    REGISTRY.register(Box::new(c.clone())).ok();
    c
});

pub static HTTP_REQUEST_DURATION: LazyLock<HistogramVec> = LazyLock::new(|| {
    let h = HistogramVec::new(
        histogram_opts!(
            "lumina_http_request_duration_seconds",
            "HTTP request latency",
            vec![0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0]
        ),
        &["method", "path"],
    )
    .unwrap();
    REGISTRY.register(Box::new(h.clone())).ok();
    h
});

pub static SYNC_DURATION: LazyLock<CounterVec> = LazyLock::new(|| {
    let c = CounterVec::new(
        prometheus::opts!("lumina_sync_duration_seconds", "Sync request duration"),
        &["status"],
    )
    .unwrap();
    REGISTRY.register(Box::new(c.clone())).ok();
    c
});

pub async fn http_metrics_middleware(
    request: Request,
    next: Next,
) -> Response {
    let method = request.method().to_string();
    let path = request.uri().path().to_string();
    let start = std::time::Instant::now();

    let response = next.run(request).await;
    let status = response.status().as_u16().to_string();

    let elapsed = start.elapsed().as_secs_f64();
    HTTP_REQUEST_DURATION
        .with_label_values(&[&method, &path])
        .observe(elapsed);
    HTTP_REQUESTS
        .with_label_values(&[&method, &path, &status])
        .inc();

    response
}

pub fn render() -> String {
    let encoder = TextEncoder::new();
    let mut buf = Vec::new();
    encoder.encode(&REGISTRY.gather(), &mut buf).unwrap();
    String::from_utf8(buf).unwrap_or_default()
}
