# Lumina — Инфраструктура, CI/CD, мониторинг и DevOps

---

## 1. CI/CD PIPELINE

### 1a. Source control

```
Решение: Monorepo

┌──────────────────────────────────────────────────────────┐
│                      lumina.git                           │
├──────────────────────────────────────────────────────────┤
│  apps/                                                    │
│   server/          - lumina-server (Rust + Axum)          │
│   push-relay/      - lumina-push-relay (Rust)             │
│   ios/             - iOS Xcode project                    │
│   android/         - Android Gradle project               │
│   desktop/         - Tauri + Leptos project               │
│   web/             - WASM + Leptos project                │
│                                                           │
│  libs/                                                    │
│   core/            - lumina-core (shared Rust)            │
│                                                           │
│  infra/                                                   │
│   terraform/       - IaC (AWS/GCP)                        │
│   kubernetes/      - Helm charts                          │
│   docker/          - Docker Compose + Dockerfiles         │
│                                                           │
│  docs/             - ADRs, runbooks, protocol spec         │
│  scripts/          - CI helpers, release scripts           │
│  .github/          - GitHub Actions workflows              │
└──────────────────────────────────────────────────────────┘

GitHub Actions (рекомендуется):
  - Бесплатно для open-source (2000 min/month)
  - Self-hosted runners для iOS/Android (macOS)
  - Matrix builds для multi-platform
  - Docker build + push to GHCR
  - Secrets: GITHUB_TOKEN, API keys

Branching: trunk-based development
  main ← feature/* (PR, required: 2 approvals, green CI)
  main ← fix/* (hotfix, bypass approval for P0)
  
  Tags: v1.2.3 (semver)
  Release branches: не нужны (trunk-based)

CODEOWNERS:
  /apps/server/*   @server-team
  /libs/core/*     @core-team
  /apps/ios/*      @ios-team
  /apps/android/*  @android-team
  /infra/*         @ops-team
```

### 1b. Server CI (Rust)

```yaml
# .github/workflows/server.yml
name: Server CI
on:
  push:
    branches: [main, 'release/*']
    paths: ['apps/server/**', 'libs/core/**']
  pull_request:
    paths: ['apps/server/**', 'libs/core/**']

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions-rust-lang/setup-rust-toolchain@v1
        with:
          components: clippy, rustfmt
      - run: cargo clippy --all-targets -- -D warnings
        working-directory: apps/server
      - run: cargo fmt --check
        working-directory: apps/server
      - run: cargo audit
        working-directory: apps/server

  test:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:16-alpine
        env:
          POSTGRES_DB: lumina_test
          POSTGRES_USER: lumina
          POSTGRES_PASSWORD: test
        options: >-
          --health-cmd pg_isready
          --health-interval 10s
      redis:
        image: redis:7-alpine
        options: >-
          --health-cmd "redis-cli ping"
          --health-interval 10s
    steps:
      - uses: actions/checkout@v4
      - uses: actions-rust-lang/setup-rust-toolchain@v1
      - run: cargo test --workspace
        working-directory: apps/server
        env:
          DATABASE_URL: postgres://lumina:test@localhost/lumina_test
          REDIS_URL: redis://localhost:6379
      - run: cargo tarpaulin --out xml --output-dir coverage
        working-directory: apps/server
      - uses: codecov/codecov-action@v4

  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions-rust-lang/setup-rust-toolchain@v1
      - run: docker build -t ghcr.io/lumina/server:${{ github.sha }} .
        working-directory: apps/server
      - run: docker tag ghcr.io/lumina/server:${{ github.sha }}
               ghcr.io/lumina/server:latest
      - run: docker push ghcr.io/lumina/server:${{ github.sha }}
        if: github.ref == 'refs/heads/main'
```

### 1c. Client CI

```yaml
# iOS
ios:
  runs-on: macos-14  # Apple Silicon
  steps:
    - uses: actions/checkout@v4
    - run: brew install swiftlint
    - run: swiftlint --strict
      working-directory: apps/ios
    - run: xcodebuild test -workspace Lumina.xcworkspace
        -scheme Lumina -sdk iphonesimulator
        -destination 'platform=iOS Simulator,name=iPhone 15'
      working-directory: apps/ios
    - run: xcodebuild archive -workspace Lumina.xcworkspace
        -scheme Lumina -configuration Release
        -archivePath Lumina.xcarchive
      working-directory: apps/ios
    - run: xcodebuild -exportArchive -archivePath Lumina.xcarchive
        -exportPath Lumina.ipa -exportOptionsPlist ExportOptions.plist
      working-directory: apps/ios

# Android
android:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - uses: actions/setup-java@v4
      with:
        distribution: 'zulu'
        java-version: '17'
    - run: ./gradlew ktlintCheck
      working-directory: apps/android
    - run: ./gradlew testDebugUnitTest
      working-directory: apps/android
    - run: ./gradlew assembleRelease
      working-directory: apps/android
    - run: ./gradlew bundleRelease
      working-directory: apps/android

# Desktop
desktop:
  strategy:
    matrix:
      os: [ubuntu-latest, macos-14, windows-latest]
  runs-on: ${{ matrix.os }}
  steps:
    - uses: actions/checkout@v4
    - run: cargo tauri build --bundles dmg,msi,AppImage
      working-directory: apps/desktop
    - uses: actions/upload-artifact@v4
      with:
        path: apps/desktop/src-tauri/target/release/bundle/*

# Web
web:
  runs-on: ubuntu-latest
  steps:
    - uses: actions/checkout@v4
    - run: wasm-pack build --target web
      working-directory: libs/core
    - run: npm ci && npm run build
      working-directory: apps/web
    - uses: actions/upload-pages-artifact@v3
      with:
        path: apps/web/dist
```

### 1d. Deployment

```
Strategy: Rolling update (Kubernetes) / Blue-green (Docker Compose)

Server deployment flow:
  1. CI passes (lint + test + build)
  2. Docker image pushed to GHCR
  3. Terraform plan (review changes)
  4. Apply infrastructure changes
  5. Rolling update: maxSurge=25%, maxUnavailable=0%
  6. Health check: /healthz + /readyz
  7. If failed: rollback (kubectl rollout undo)

Database migrations:
  - Run BEFORE new code (backward-compatible schema)
  - sqlx migrate run (idempotent)
  - Zero-downtime migration rules:
    * ADD COLUMN: allowed (NULL default)
    * CREATE INDEX: CONCURRENTLY (no lock)
    * DROP COLUMN: 2-phase (mark unused, then drop)
    * RENAME COLUMN: not allowed (add new, migrate, drop old)
  - Migration tool: sqlx CLI (compile-time verification)

Feature flags:
  - Config-based (config/*.toml)
  - Toggle per environment: dev/staging/production
  - Phase-based: "pq_enabled", "federation_v2", "sealed_sender"
  - No external service (LaunchDarkly) for MVP
  - Phase 2: Unleash (self-hosted, open source)

Rollback:
  1. Revert PR → deploy old image
  2. Database: sqlx migrate revert (if forward-only: fix + forward)
  3. Feature flag: disable new feature
  4. Client: force version rollback through stores
```

### 1e. Release management

```
Semantic versioning:
  Server: vMAJOR.MINOR.PATCH
    MAJOR: breaking API change
    MINOR: new feature (backward-compatible)
    PATCH: bug fix, security patch

  Clients: vMAJOR.MINOR.PATCH+build
    iOS: 1.2.3+42 (CFBundleVersion = 42)
    Android: 1.2.3.42 (versionCode = 42)
    Desktop: 1.2.3 (same semver)
    Web: 1.2.3 (deployed continuously)

Conventional commits:
  feat: add pq key exchange       → MINOR
  fix: correct nonce generation   → PATCH
  breaking: drop v1 API           → MAJOR
  chore: update dependencies      → no release
  docs: update readme             → no release

Release process:
  1. Merge feature PRs → CI passes
  2. Create tag: git tag v1.2.3 && git push --tags
  3. CI builds release artifacts
  4. GitHub Release draft (auto-generated)
  5. Manual review + publish

Changelog: auto-generated from conventional commits
  ## [1.2.3] - 2026-01-15
  ### Added
  - Post-quantum key exchange (Kyber-768 + X25519)
  - Federation discovery via .well-known
  ### Fixed
  - Nonce reuse in OTPK pool rotation
  ### Security
  - Update ed25519-dalek to v2.1
```

---

## 2. INFRASTRUCTURE AS CODE (IaC)

### 2a. Cloud provider

```
Решение: Hetzner Cloud (Phase 1) → Multi-cloud (Phase 2)

Phase 1 (MVP): Hetzner Cloud
  ┌────────────┬────────────┬───────────┬──────────┐
  │ Resource   │ Plan       │ Cost/mo   │ Region   │
  ├────────────┼────────────┼───────────┼──────────┤
  │ API server │ CX31 (2vCPU│ €15       │ Falkenstein│
  │            │ 4GB RAM)   │           │          │
  ├────────────┼────────────┼───────────┼──────────┤
  │ PostgreSQL │ CX31 (2vCPU│ €15       │ Nürnberg │
  │            │ 4GB RAM)   │           │          │
  ├────────────┼────────────┼───────────┼──────────┤
  │ Redis      │ CX21 (2vCPU│ €9        │ Falkenstein│
  │            │ 2GB RAM)   │           │          │
  ├────────────┼────────────┼───────────┼──────────┤
  │ MinIO      │ CX31 (2vCPU│ €15       │ Nürnberg │
  │            │ 4GB + 100GB│           │          │
  ├────────────┼────────────┼───────────┼──────────┤
  │ CI runner  │ CX21 (2vCPU│ €9        │ Falkenstein│
  │            │ 2GB)       │           │          │
  └────────────┴────────────┴───────────┴──────────┘
  Total Phase 1: ~€63/month

Phase 2:
  Primary: Hetzner (EU)
  Replica 1: Hetzner (Finland) — geo-redundancy
  CDN: CloudFlare (global, $200/mo)
  Managed PostgreSQL: — если нужен SLA > 99.9%
  Budget: ~€500/month
```

### 2b. Orchestration

```
Phase 1: Docker Compose
  - Простота: один сервер, 3-4 dev
  - docker-compose.yml + systemd service
  - Traefik reverse proxy (авто-магический TLS)

Phase 2: Kubernetes (k3s или k8s)
  - k3s: легковесный, single binary, содержит etcd
  - Managed: если на AWS (EKS) или GCP (GKE)
  - Self-hosted: k3s на Hetzner Cloud

Cluster architecture:
  ┌─────────────┬──────────────────────┬─────────────┐
  │             │   us-east-1           │  eu-central │
  │ LB          │  HAProxy → k3s nodes  │  ...        │
  ├─────────────┼──────────────────────┤             │
  │ k3s master  │  3x CX31 nodes       │  ...        │
  │ workers     │  5x CX31 nodes       │  ...        │
  ├─────────────┼──────────────────────┤             │
  │ Services    │  lumina-server │     │             │
  │             │  lumina-push-relay   │             │
  │             │  Redis (operator)    │             │
  │             │  MinIO (operator)    │             │
  │             │  PostgreSQL (CNPG)   │             │
  └─────────────┴──────────────────────┴─────────────┘

Why NOT:
  - Nomad: меньше ecosystem, нет service mesh
  - Docker Swarm: устаревает, нет auto-scaling
  - AWS ECS: vendor lock-in, дороже

Service mesh: не нужен в Phase 1-2.
  - Istio/Linkerd добавляют latency
  - gRPC внутри кластера не требуется (модульный монолит)
  - Phase 3: Linkerd для mTLS между микросервисами
```

### 2c. Terraform

```hcl
# main.tf (Hetzner Cloud)
terraform {
  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "~> 1.45"
    }
  }
  backend "s3" {
    bucket = "lumina-terraform-state"
    key    = "production/terraform.tfstate"
    region = "eu-central-1"
  }
}

provider "hcloud" {
  token = var.hcloud_token
}

# VPC / Network
resource "hcloud_network" "lumina" {
  name     = "lumina-net"
  ip_range = "10.0.0.0/16"
}

resource "hcloud_network_subnet" "lumina" {
  network_id   = hcloud_network.lumina.id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = "10.0.1.0/24"
}

# Firewall
resource "hcloud_firewall" "lumina" {
  name = "lumina-fw"

  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "443"
    description = "HTTPS / WebSocket"
  }
  rule {
    direction  = "in"
    protocol   = "udp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "9443"
    description = "WebTransport (QUIC)"
  }
  rule {
    direction  = "in"
    protocol   = "tcp"
    source_ips = ["0.0.0.0/0", "::/0"]
    port       = "9444"
    description = "WebSocket fallback"
  }
}

# Server
resource "hcloud_server" "lumina_api" {
  name        = "lumina-api-1"
  server_type = "cx31"
  image       = "ubuntu-24.04"
  location    = "fsn1"
  firewall_ids = [hcloud_firewall.lumina.id]
  network {
    network_id = hcloud_network.lumina.id
    ip         = "10.0.1.10"
  }
  user_data = templatefile("cloud-init.yml", {
    ssh_key = var.ssh_public_key
  })
}

# DNS
resource "hcloud_dns_zone" "lumina" {
  name    = "lumina.io"
  ttl     = 3600
}

resource "hcloud_dns_record" "api" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "api"
  type    = "A"
  value   = hcloud_server.lumina_api.ipv4_address
  ttl     = 300
}

resource "hcloud_dns_record" "federation" {
  zone_id = hcloud_dns_zone.lumina.id
  name    = "_lumina._tcp.api"
  type    = "SRV"
  value   = "0 0 9443 api.lumina.io"
  ttl     = 300
}
```

### 2d. Networking

```
Reverse proxy: Caddy (Phase 1) / Traefik (Phase 2)

Caddyfile (Phase 1):
  api.lumina.io {
      reverse_proxy localhost:8080
      header {
          Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
          Content-Security-Policy "default-src 'self'; img-src 'self' data:"
          X-Content-Type-Options "nosniff"
          X-Frame-Options "DENY"
          Referrer-Policy "no-referrer"
      }
  }

  wt.lumina.io {
      # WebTransport (QUIC) — Caddy поддерживает
      # reverse_proxy передаёт на QUIC backend
      reverse_proxy localhost:9443
  }

  quic {
      # Caddy автоматически включает HTTP/3
  }

CDN: CloudFlare
  - Pro plan: $20/month
  - DDoS protection (L3-L7)
  - WAF rules для API endpoints
  - SSL/TLS: Full (strict)
  - Caching: only static assets (WEB client)
  - No caching for API (dynamic content)
  - Argo Smart Routing: снижение latency

DDoS protection:
  - CloudFlare: L3/L4 mitigation (up to 1 Tbps)
  - Rate limiting: CloudFlare WAF rules (100 req/s per IP)
  - Application-level: governor + fail2ban
```

### 2e. DNS

```
Provider: CloudFlare DNS
  - Проксирование (orange cloud): для web.lumina.io
  - Только DNS (grey cloud): для api.lumina.io

Records:
  A       api.lumina.io         → IP сервера
  AAAA    api.lumina.io         → IPv6 (если есть)
  A       web.lumina.io         → CloudFlare Pages
  CNAME   app.lumina.io         → cdn.pages.cloudflare.com
  
  SRV     _lumina._tcp.api      → 0 0 9443 api.lumina.io
  TXT     _lumina               → "v=LU1; key=sha256$..."

Health checks (Phase 2):
  - CloudFlare Health Checks: каждые 60s
  - /healthz endpoint: 200 OK
  - Failover: switch to standby IP
```

---

## 3. МОНИТОРИНГ И НАБЛЮДАЕМОСТЬ

### 3a. Metrics

```yaml
# prometheus.yml
global:
  scrape_interval: 15s
  evaluation_interval: 15s

scrape_configs:
  - job_name: 'lumina-server'
    static_configs:
      - targets: ['localhost:8080']  # /metrics
    metrics_path: '/metrics'

  - job_name: 'postgres'
    static_configs:
      - targets: ['localhost:9187']  # postgres_exporter

  - job_name: 'redis'
    static_configs:
      - targets: ['localhost:9121']  # redis_exporter

  - job_name: 'node'
    static_configs:
      - targets: ['localhost:9100']  # node_exporter
```

```yaml
# Grafana dashboard: Lumina Server Summary
panels:
  - title: "Request Rate (RPS)"
    type: timeseries
    targets:
      - expr: rate(lumina_requests_total[5m])
        legend: "{{ endpoint }}"
        
  - title: "Latency (p50/p95/p99)"
    type: heatmap
    targets:
      - expr: lumina_request_duration_seconds_bucket
        legend: "{{ endpoint }}"
        
  - title: "Error Rate"
    type: stat
    targets:
      - expr: sum(rate(lumina_errors_total[5m])) / sum(rate(lumina_requests_total[5m]))
        legend: "Error %"

  - title: "Active Connections"
    type: timeseries
    targets:
      - expr: lumina_connections_active
        legend: "{{ transport }}"

  - title: "Message Queue Depth"
    type: timeseries
    targets:
      - expr: sum(lumina_queue_depth) by (priority)
        legend: "Priority {{ priority }}"

  - title: "Federation Traffic"
    type: timeseries
    targets:
      - expr: rate(lumina_federation_messages_total[5m])
        legend: "{{ domain }}"

  - title: "Database Connections"
    type: gauge
    targets:
      - expr: pg_stat_database_numbackends
        legend: "{{ datname }}"
```

```rust
// Rust metrics (prometheus crate)
use prometheus::{register_counter, register_histogram, register_gauge};

lazy_static! {
    static ref REQUESTS: CounterVec = register_counter_vec!(
        "lumina_requests_total",
        "Total requests by endpoint",
        &["endpoint", "method", "status"]
    ).unwrap();

    static ref LATENCY: HistogramVec = register_histogram_vec!(
        "lumina_request_duration_seconds",
        "Request latency by endpoint",
        &["endpoint"],
        vec![0.01, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0]
    ).unwrap();

    static ref CONNECTIONS: GaugeVec = register_gauge_vec!(
        "lumina_connections_active",
        "Active connections by transport",
        &["transport"]
    ).unwrap();

    static ref QUEUE_DEPTH: GaugeVec = register_gauge_vec!(
        "lumina_queue_depth",
        "Message queue depth by priority",
        &["priority"]
    ).unwrap();
}
```

### 3b. Logging

```
Структура: structured JSON (tracing crate)

Пример лога (INFO):
  {
    "timestamp": "2026-01-15T10:30:00Z",
    "level": "INFO",
    "target": "lumina_server::api",
    "fields": {
      "endpoint": "/api/v1/auth/login",
      "method": "POST",
      "status": 200,
      "latency_ms": 45,
      "user_id_hash": "a1b2c3d4...",  // SHA-256 + salt
      "ip_hash": "e5f6a7b8...",        // SHA-256 + salt
      "trace_id": "abc123..."
    }
  }

Пример лога (ERROR):
  {
    "timestamp": "2026-01-15T10:30:05Z",
    "level": "ERROR",
    "target": "lumina_server::sync",
    "fields": {
      "message": "Failed to deliver message to federation server",
      "domain": "remote.lumina.io",
      "message_id": "0190f5b2-...",
      "error": "connection_timeout",
      "retry_count": 3,
      "trace_id": "def456..."
    }
  }

Centralized logging:
  Phase 1: Grafana Loki + Promtail
    - Бесплатно, интеграция с Grafana
    - LogQL для поиска
    - Retention: 30 дней (hot), 90 дней (cold in S3)

  Phase 2: Если нужно больше → Grafana Cloud ($50/mo)
    - Managed Loki
    - No ops overhead

  NOT: ELK (overkill for 3-4 dev, expensive)
  NOT: Splunk (too expensive for startup)
```

### 3c. Distributed tracing

```
OpenTelemetry + Jaeger

Rust instrumentation:
  use opentelemetry::global;
  use opentelemetry_jaeger::new_exporter;
  use tracing_opentelemetry::layer;

  fn init_tracer() {
      let tracer = opentelemetry_jaeger::new_pipeline()
          .with_service_name("lumina-server")
          .with_endpoint("http://jaeger:14268/api/traces")
          .install_simple()
          .unwrap();
      let telemetry = tracing_opentelemetry::layer().with_tracer(tracer);
      tracing_subscriber::registry()
          .with(telemetry)
          .with(JsonLayer::new())
          .init();
  }

  // Each request gets a trace_id
  // Propagated via: HTTP headers (traceparent), WebTransport metadata

Sampling:
  - Production: 1% of requests (head-based sampling)
  - Errors: 100% (tail-based sampling)
  - Staging: 100%
  - Dev: 100%

Trace propagation (WebTransport):
  // Client → Server: traceparent header in Stream 0 Auth frame
  // Server → Federation: traceparent in federation message
  // Server → Push Relay: traceparent in push notification
```

### 3d. Alerting

```yaml
# prometheus-rules.yml
groups:
  - name: lumina-server
    rules:
      # High error rate
      - alert: HighErrorRate
        expr: |
          sum(rate(lumina_errors_total[5m])) 
          / sum(rate(lumina_requests_total[5m])) > 0.01
        for: 5m
        labels:
          severity: critical
        annotations:
          summary: "Error rate > 1% for 5 minutes"
          runbook: "https://docs.lumina.io/runbooks/high-error-rate"

      # High latency
      - alert: HighLatency
        expr: |
          histogram_quantile(0.99, 
            rate(lumina_request_duration_seconds_bucket[5m])
          ) > 0.5
        for: 5m
        labels:
          severity: warning
        annotations:
          summary: "p99 latency > 500ms"

      # Queue backup
      - alert: QueueDepthHigh
        expr: sum(lumina_queue_depth) > 10000
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Message queue depth > 10K"

      # Database
      - alert: PostgresDown
        expr: pg_up == 0
        for: 1m
        labels:
          severity: critical

      # Resource
      - alert: DiskSpace
        expr: (100 - (node_filesystem_avail_bytes / node_filesystem_size_bytes * 100)) > 80
        for: 5m
        labels:
          severity: warning

      # Federation
      - alert: FederationDown
        expr: |
          rate(lumina_federation_failures_total[15m]) > 0
        for: 10m
        labels:
          severity: warning

      # Push Relay
      - alert: PushRelayDown
        expr: up{job="push-relay"} == 0
        for: 5m
        labels:
          severity: warning

      # Certificate expiry
      - alert: CertExpiring
        expr: (cert_expiry - time()) / 86400 < 14
        for: 1h
        labels:
          severity: warning

On-call:
  Phase 1: Follow-the-sun (UTC-5 to UTC+3)
    - 1 primary, 1 secondary
    - Weekly rotation
    - Slack alerts → phone escalation (15 min)
    - PagerDuty (free tier: 10 users)

Phase 2:
  - PagerDuty (paid) + automated escalation
  - OpsGenie alternative
  - On-call schedule: 24/7 coverage
  - Post-mortem after every P0/P1 incident
```

### 3e. Uptime monitoring

```
Synthetic monitoring (Grafana k6):

  open("scripts/synthetic-check.js")
  import http from 'k6/http';
  import { check, sleep } from 'k6';

  export default function () {
      const res = http.get('https://api.lumina.io/healthz');
      check(res, {
          'status is 200': (r) => r.status === 200,
          'response time < 200ms': (r) => r.timings.duration < 200,
      });
      sleep(60);
  }

  // Проверка каждые 5 минут
  // Multi-region: US, EU, Asia
  // Alert: if 3 consecutive failures

Federation health:
  - Каждый сервер проверяет federation connectivity
  - Scheduled job: каждые 5 минут — ping всех федеративных серверов
  - Метрика: lumina_federation_health{domain="...", status="ok"}
  - Alert: если сервер недоступен > 15 минут

Status page:
  Phase 1: GitHub Status (free for open source)
  Phase 2: Instatus ($15/mo) or self-hosted Cachet
  Components: API, WebTransport, Push, Federation, Web Client
  History: 90 days uptime
```

---

## 4. БЕЗОПАСНОСТЬ И ХАРДЕНИНГ

### 4a. Network security

```
TLS 1.3 everywhere:
  Client → Server: HTTPS + WSS + WebTransport (QUIC/TLS 1.3)
  Server → Server (Federation): mTLS + QUIC/TLS 1.3
  Server → Push (FCM/APNs): HTTPS (Apple/Google endpoints)
  Push Relay → MinIO: HTTPS with client cert

Certificate management:
  Phase 1: Let's Encrypt (ACME) via Caddy
    - Automatic renewal (90 day certs)
    - Zero config (Caddy handles it)
  
  Phase 2: cert-manager in Kubernetes
    - ClusterIssuer: Let's Encrypt production
    - Auto-renew, auto-inject into pods
    - Federation mTLS: собственный CA (step-ca)

HSTS: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload
  - Submit to hstspreload.org
  - All subdomains (api.*, wt.*, web.*)

HTTP security headers:
  Content-Security-Policy: default-src 'self'; img-src 'self' data:;
  X-Content-Type-Options: nosniff
  X-Frame-Options: DENY
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=()
```

### 4b. Server hardening

```dockerfile
# Dockerfile (distroless)
FROM rust:1.85-slim-bookworm AS builder
# ... build ...

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=builder /app/target/release/lumina-server /app/
COPY --from=builder /etc/ssl/certs /etc/ssl/certs
USER 65532:65532
EXPOSE 9443 9444 8080
ENTRYPOINT ["/app/lumina-server"]
```

```
OS hardening (CIS benchmarks):
  - Ubuntu 24.04 LTS minimal
  - Unattended-upgrades: automatic security patches
  - Fail2ban: 5 failed auth = 24h ban
  - Auditd: log all auth attempts
  - AppArmor: confined container profiles
  - Kernel: sysctl hardening (net.ipv4.tcp_syncookies=1, etc.)
  - SSH: key-only, port 2222, fail2ban

Container runtime security:
  - Read-only root filesystem (readOnlyRootFilesystem: true)
  - Drop all capabilities (drop: [ALL])
  - Non-root user (runAsNonRoot: true)
  - Seccomp profile: RuntimeDefault
  - No privilege escalation (allowPrivilegeEscalation: false)

Rust security:
  - #![deny(unsafe_code)] в crypto модулях
  - #![forbid(unsafe_code)] в core crate
  - cargo audit — в CI gate
  - AddressSanitizer — в nightly CI
  - no-std compatible: проверка на panic-free
```

### 4c. Vulnerability management

```
Schedule:
  ┌────────────┬────────────┬────────────────────────┐
  │ Scan       │ Frequency  │ Tool                   │
  ├────────────┼────────────┼────────────────────────┤
  │ Dependencies│ Per PR    │ cargo audit + Dependabot│
  │ Container  │ Weekly     │ Trivy                   │
  │ SAST       │ Per PR     │ semgrep + CodeQL        │
  │ DAST       │ Monthly    │ OWASP ZAP               │
  │ Pen test   │ Quarterly  │ External firm           │
  │ Fuzzing    │ Continuous │ cargo-fuzz (nightly)    │
  └────────────┴────────────┴────────────────────────┘

SLA for vulnerabilities:
  Critical: fix within 24h, emergency release
  High: fix within 7 days, included in next release
  Medium: fix within 30 days
  Low: fix within 90 days

Dependabot configuration:
  version: 2
  updates:
    - package-ecosystem: "cargo"
      directory: "/"
      schedule:
        interval: "weekly"
      open-pull-requests-limit: 5
      labels: ["dependencies", "auto-merge"]
```

### 4d. Compliance

```
GDPR compliance checklist:
  ✅ Data Processing Agreement (DPA) — для enterprise клиентов
  ✅ Privacy Policy — опубликована на lumina.io
  ✅ Data retention policy — 30-90 days (зависит от типа)
  ✅ Right to erasure — /api/v1/account/delete + anonymization
  ✅ Data portability — /api/v1/account/export
  ✅ Encryption at rest — MinIO SSE-S3 + client-side E2EE
  ✅ Encryption in transit — TLS 1.3 everywhere
  ✅ DPA with subprocessors — Hetzner, CloudFlare, GitHub
  ✅ Data Processing Register — кто, где, какие данные

SOC 2 Type II (Phase 2):
  - Controls: security, availability, confidentiality
  - Auditor: A-LIGN or Schellman
  - Timeline: 6 months after Phase 1 launch

ISO 27001 (Phase 3):
  - ISMS: policy, risk assessment, continuous improvement
  - Budget: ~€50K (auditor + implementation)
```

### 4e. Incident response

```
IR Playbook:

1. Detection:
   - Alert: PagerDuty notification
   - Automatic: Prometheus alert fires
   - Manual: user report via security@lumina.io

2. Triage (5 min):
   - Severity: P0 (data breach) / P1 (service down) / P2 (partial) / P3 (minor)
   - Assign: on-call engineer
   - Declare: in #incident Slack channel

3. Contain (15 min):
   - P0: disable feature, roll back deployment, block IP
   - P1: scale up, restart service, failover to replica
   - Communicate: status page update every 30 min

4. Investigate:
   - Logs: Loki + trace_id
   - Metrics: Grafana dashboard
   - Database: pg_stat_activity, slow query log
   - Reproduce: staging environment

5. Recover:
   - Fix: deploy fix, revert DB migration, restore from backup
   - Verify: synthetic check passes
   - Monitor: next 1 hour for recurrence

6. Post-mortem (within 48h):
   - Timeline: what happened, when, who
   - Root cause: 5 Whys
   - Action items: owner + deadline
   - Blameless: focus on system, not people
```

---

## 5. МАСШТАБИРОВАНИЕ

### 5a. Horizontal scaling

```
API Gateway:
  - Stateless (no session affinity)
  - Scale: add more pods behind HAProxy
  - HAProxy: round-robin, health checks
  - Max: 100 concurrent connections per instance

Sync Service:
  - State: device queue (PostgreSQL)
  - Sticky: consistent hash by device_id
  - HAProxy: source IP hash (or cookie)
  - Scale: up to 10 instances per shard

Federation Gateway:
  - State: per-domain connections
  - Sticky: by remote domain
  - Shard: partition by domain hash
  - Scale: up to 5 instances

Push Relay:
  - Stateless (push tokens in Redis)
  - Scale: add more pods
  - Separate from core (can be scaled independently)
```

### 5b. Database scaling

```
PostgreSQL:
  │ Users │ Phase 1 │ Phase 2 │ Phase 3 │
  │───────│─────────│─────────│─────────│
  │ 1K    │ 1 node  │ 1+1 rep │ 1+2 rep │
  │ 10K   │ 1 node  │ 1+1 rep │ 3 nodes  │
  │ 100K  │ —       │ 3+3 rep │ Citus    │
  │ 1M    │ —       │ —       │ Citus    │

Read replicas:
  - Phase 2: 1 replica (read-only queries)
  - Phase 3: 2+ replicas (geo-distributed)
  - Use: key bundle reads, device list, message queue reads
  - NOT: writes (message insert, auth, key upload)

Connection pooling:
  ┌───────────┬───────────┬───────────┐
  │ Service   │ Pool size │ Pool mode │
  ├───────────┼───────────┼───────────┤
  │ API       │ 20        │ session   │
  │ Sync      │ 50        │ transact  │
  │ Auth      │ 10        │ session   │
  │ Admin     │ 5         │ session   │
  └───────────┴───────────┴───────────┘

Citus (Phase 3):
  - Coordinator node: routes queries
  - Worker nodes: 4 shards, each on 2 replicas
  - Shard key: user_id (HASH)
  - Tables: message_queue, one_time_pre_keys
```

### 5c. Federation scaling

```
Per-domain connection management:
  ┌──────────────────┬────────────┐
  │ Metric           │ Value      │
  ├──────────────────┼────────────┤
  │ Max domains      │ 10,000     │
  │ Connections/domain│ 1 (QUIC)  │
  │ Max connections   │ 10,000    │
  │ Queue/domain     │ PostgreSQL │
  │ Retry schedule   │ Sorted set │
  └──────────────────┴────────────┘

Message flow:
  1. Lock domain connection (atomic)
  2. Send via QUIC stream
  3. If success: ack, remove from queue
  4. If fail: retry_count++, schedule next_retry_at
  5. Circuit breaker: 50% failure → open circuit
  6. Cleanup: close idle connections (> 1h no traffic)
```

### 5d. Cost optimization

```
┌────────────┬────────────┬────────────┬────────────┐
│ Resource   │ Phase 1    │ Phase 2    │ Phase 3    │
├────────────┼────────────┼────────────┼────────────┤
│ Compute    │ €63/mo     │ €500/mo    │ €3000/mo   │
│ Bandwidth  │ €5/mo      │ €50/mo     │ €500/mo    │
│ CDN        │ $0 (CloudFl│ $200/mo    │ $500/mo    │
│            │ are free)  │ (Pro)      │ (Business) │
│ Monitoring │ €0 (self)  │ €50/mo     │ €150/mo    │
│ CI/CD      │ €0 (GitHub │ €50/mo     │ €200/mo    │
│            │ Actions)   │ (macOS)    │            │
├────────────┼────────────┼────────────┼────────────┤
│ TOTAL      │ ~$80/mo    │ ~$900/mo   │ ~$5K/mo    │
└────────────┴────────────┴────────────┴────────────┘

Savings:
  - Spot instances для CI runners (70% off)
  - Reserved instances for prod (30% off)
  - Hetzner vs AWS: ~3x cheaper for same specs
  - Bandwidth: CloudFlare caching reduces egress
```

---

## 6. SELF-HOSTED DEPLOYMENT

### 6a. Docker Compose (Phase 1)

```yaml
# docker-compose.prod.yml
version: "3.9"
services:
  caddy:
    image: caddy:2-alpine
    ports:
      - "80:80"
      - "443:443"
      - "9443:9443"
      - "9444:9444"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile
      - caddy_data:/data
    depends_on:
      - lumina-server
    restart: unless-stopped

  lumina-server:
    image: ghcr.io/lumina/server:latest
    pull_policy: always
    environment:
      LUMINA_DOMAIN: ${DOMAIN:-lumina.io}
      LUMINA_DB_URL: postgres://lumina:${DB_PASS}@postgres:5432/lumina
      LUMINA_REDIS_URL: redis://redis:6379
      LUMINA_S3_ENDPOINT: http://minio:9000
      LUMINA_S3_BUCKET: lumina-media
      LUMINA_S3_KEY: ${MINIO_ACCESS_KEY}
      LUMINA_S3_SECRET: ${MINIO_SECRET_KEY}
      LUMINA_PUSH_RELAY_URL: http://push-relay:9445
      RUST_LOG: info,lumina_server=warn
    depends_on:
      postgres:
        condition: service_healthy
      redis:
        condition: service_started
    restart: unless-stopped
    deploy:
      replicas: 2  # HA

  lumina-push-relay:
    image: ghcr.io/lumina/push-relay:latest
    pull_policy: always
    environment:
      LUMINA_PUSH_FCM_KEY: ${FCM_KEY}
      LUMINA_PUSH_APNS_KEY: ${APNS_KEY}
      LUMINA_PUSH_APNS_TEAM: ${APNS_TEAM_ID}
      LUMINA_PUSH_APNS_KEY_ID: ${APNS_KEY_ID}
    depends_on:
      - lumina-server
    restart: unless-stopped

  postgres:
    image: postgres:16-alpine
    volumes:
      - pgdata:/var/lib/postgresql/data
      - pgbackup:/backup
    environment:
      POSTGRES_DB: lumina
      POSTGRES_USER: lumina
      POSTGRES_PASSWORD: ${DB_PASS:?required}
    healthcheck:
      test: ["CMD-SHELL", "pg_isready -U lumina"]
    restart: unless-stopped

  redis:
    image: redis:7-alpine
    command: redis-server --save 900 1 --maxmemory 2gb
    volumes:
      - redisdata:/data
    restart: unless-stopped

  minio:
    image: minio/minio
    command: server /data --console-address ":9001"
    volumes:
      - miniodata:/data
    environment:
      MINIO_ROOT_USER: ${MINIO_ACCESS_USER:-lumina}
      MINIO_ROOT_PASSWORD: ${MINIO_SECRET_KEY:?required}
      MINIO_BROWSER: "off"
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:9000/minio/health/live"]
    restart: unless-stopped

volumes:
  pgdata:
  pgbackup:
  redisdata:
  miniodata:
  caddy_data:
```

### 6b. Kubernetes (Phase 2)

```
Helm chart structure:
  helm/lumina/
  ├── Chart.yaml            # apiVersion: v2, name: lumina, version: 1.0.0
  ├── values.yaml            # default values
  ├── values.prod.yaml       # production overrides
  ├── values.staging.yaml    # staging overrides
  ├── templates/
  │   ├── _helpers.tpl       # template helpers
  │   ├── deployment.yaml    # lumina-server Deployment
  │   ├── service.yaml       # Service + endpoints
  │   ├── ingress.yaml       # Ingress + TLS
  │   ├── hpa.yaml           # HorizontalPodAutoscaler
  │   ├── configmap.yaml     # ConfigMap for non-sensitive
  │   ├── secret.yaml        # ExternalSecret or SealedSecret
  │   ├── pdb.yaml           # PodDisruptionBudget
  │   ├── networkpolicy.yaml # NetworkPolicy
  │   └── servicemonitor.yaml# ServiceMonitor for Prometheus
  └── crds/
      └── postgres.yaml      # CNPG Cluster

Example deployment:
  apiVersion: apps/v1
  kind: Deployment
  metadata:
    name: lumina-server
  spec:
    replicas: {{ .Values.replicaCount }}
    strategy:
      type: RollingUpdate
      rollingUpdate:
        maxSurge: 25%
        maxUnavailable: 0%
    template:
      spec:
        containers:
        - name: lumina-server
          image: {{ .Values.image.repository }}:{{ .Values.image.tag }}
          ports:
          - containerPort: 8080  # HTTP management
          - containerPort: 9443  # WebTransport
          - containerPort: 9444  # WebSocket
          env:
          - name: LUMINA_DB_URL
            valueFrom:
              secretKeyRef:
                name: lumina-db
                key: url
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
            initialDelaySeconds: 30
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
            initialDelaySeconds: 10
          resources:
            requests:
              cpu: 500m
              memory: 512Mi
            limits:
              cpu: 2000m
              memory: 2Gi
          securityContext:
            runAsNonRoot: true
            runAsUser: 65532
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: [ALL]
```

### 6c. Configuration

```toml
# config/production.toml
[server]
domain = "lumina.io"
host = "0.0.0.0"
http_port = 8080
wt_port = 9443
ws_port = 9444

[database]
pool_size = 20
max_connections = 50
migrate_on_start = true

[redis]
pool_size = 10
default_ttl_seconds = 86400

[s3]
bucket = "lumina-media"
region = "eu-central-1"
path_style = true

[crypto]
signed_pre_key_rotation_days = 7
otpk_threshold = 10
otpk_pool_size = 100
pq_enabled = false  # Phase 2 feature flag

[federation]
enabled = true
port = 9443
trust_on_first_use = true
max_connections_per_domain = 1
message_ttl_seconds = 86400

[push]
fcm_enabled = true
apns_enabled = true
batch_interval_ms = 500
urgent_batch_interval_ms = 100

[limits]
default_rate_per_second = 100
auth_rate_per_minute = 5
media_upload_per_hour_mb = 100
```

### 6d. Backup для self-hosted

```bash
#!/bin/bash
# backup.sh — full system backup

set -euo pipefail
DATE=$(date +%Y%m%d_%H%M%S)
BACKUP_DIR="/backup/lumina/$DATE"

mkdir -p "$BACKUP_DIR"

# 1. PostgreSQL
pg_dump -Fc -Z 9 -f "$BACKUP_DIR/lumina.dump" lumina
echo "PostgreSQL backup: OK"

# 2. Redis RDB
cp /var/lib/redis/dump.rdb "$BACKUP_DIR/redis.rdb"
echo "Redis backup: OK"

# 3. MinIO metadata (objects are replicated separately)
mc mirror --overwrite lumina/lumina-media "$BACKUP_DIR/media/"
echo "Media backup: OK"

# 4. Config and certs
cp -r /etc/lumina "$BACKUP_DIR/config"
cp -r /etc/caddy "$BACKUP_DIR/caddy"
echo "Config backup: OK"

# 5. Encrypt
gpg --symmetric --cipher-algo AES256 \
    --passphrase-file /root/backup-key.gpg \
    -o "$BACKUP_DIR.tar.gz.gpg" \
    "$BACKUP_DIR"
rm -rf "$BACKUP_DIR"

# 6. Upload to remote
rclone copy "$BACKUP_DIR.tar.gz.gpg" "s3:lumina-backups/"

# Retention: keep 30 daily, 12 weekly, 12 monthly
echo "Backup completed: $DATE"

# Schedule: cron daily at 2 AM
# 0 2 * * * /root/backup.sh
```

---

## 7. РАЗРАБОТКА И ТЕСТИРОВАНИЕ

### 7a. Development environment

```yaml
# docker-compose.dev.yml
version: "3.9"
services:
  postgres:
    image: postgres:16-alpine
    environment:
      POSTGRES_DB: lumina_dev
      POSTGRES_USER: lumina
      POSTGRES_PASSWORD: dev
    ports:
      - "5432:5432"
    volumes:
      - pgdev:/var/lib/postgresql/data
      - ./migrations:/docker-entrypoint-initdb.d

  redis:
    image: redis:7-alpine
    ports:
      - "6379:6379"

  minio:
    image: minio/minio
    command: server /data --console-address ":9001"
    ports:
      - "9000:9000"
      - "9001:9001"
    environment:
      MINIO_ROOT_USER: lumina
      MINIO_ROOT_PASSWORD: devpassword
    volumes:
      - mindev:/data

  mailpit:  # catch email (для тестов WebAuthn)
    image: axllent/mailpit
    ports:
      - "8025:8025"
      - "1025:1025"

volumes:
  pgdev:
  mindev:

# Run:
# docker compose -f docker-compose.dev.yml up -d
# cargo watch -x run
# cargo watch -x test
```

```
Hot reload:
  Backend: cargo watch -x run
  iOS: Xcode preview (SwiftUI)
  Android: Compose hot reload (Android Studio)
  Desktop: trunk watch (Leptos)
  Web: trunk serve --port 8080

Local TLS:
  mkcert -install
  mkcert -cert-file cert.pem -key-file key.pem localhost *.localhost
  # Caddy dev config with local certs

Mock services:
  WireMock: FCM/APNs mock
  SSLyze: TLS/SSL testing
  Test server: Docker Compose with test data
```

### 7b. Staging environment

```
Staging = production-like, but:
  - Hetzner CX21 (smaller)
  - Test data (anonymized production dump, no real emails/phones)
  - Feature flags: all ON (test new features)
  - Same CI/CD pipeline (deploy on merge to main)
  - Monitoring: same as production, separate Grafana

Deploy to staging:
  # Automatically on every push to main
  # Manual trigger for release branches
  ./scripts/deploy.sh staging

Staging testing:
  - Automated: CI runs E2E tests against staging
  - Manual: QA team reviews before production release
  - Load testing: k6 against staging (not production)
```

### 7c. Testing pyramid

```
             ╱╲
            ╱  ╲          E2E (10%)
           ╱    ╲          Playwright, XCTest, Espresso
          ╱──────╲
         ╱        ╲        Integration (20%)
        ╱          ╲       API tests, DB tests, crypto KAT
       ╱────────────╲
      ╱              ╲     Unit (70%)
     ╱                ╲    cargo test, XCTest, JUnit
    ╱──────────────────╲
```

### 7d. Performance testing

```javascript
// k6 load test: lumina-server
import http from 'k6/http';
import { check, sleep } from 'k6';

export const options = {
    stages: [
        { duration: '2m', target: 100 },   // ramp up
        { duration: '5m', target: 100 },   // steady
        { duration: '2m', target: 500 },   // spike
        { duration: '5m', target: 500 },   // stress
        { duration: '2m', target: 0 },     // ramp down
    ],
    thresholds: {
        http_req_duration: ['p(95)<200', 'p(99)<500'],
        http_req_failed: ['rate<0.01'],
    },
};

export default function () {
    // Registration flow
    const username = `test_${Date.now()}_${__VU}`;
    const res = http.post('https://staging-api.lumina.io/api/v1/auth/register', {
        username, public_key_ed25519: '...', device_name: 'loadtest'
    });
    check(res, { 'register status 201': (r) => r.status === 201 });
    sleep(1);
}
```

```
Chaos engineering (Phase 2):
  Tool: LitmusChaos (Kubernetes)
  Experiments:
    - Pod failure: kill random pod
    - Network latency: +100ms between services
    - Network partition: block traffic to PostgreSQL
    - CPU stress: 80% CPU on API pods
    - Disk failure: read-only filesystem

  Run: weekly, automated
  Alert: if any SLO violated during chaos
```

---

## 8. КЛИЕНТСКИЙ ДЕПЛОЙ

### 8a. Mobile

```
iOS release:
  Beta: TestFlight (internal: 100 users, external: 10K)
  Production: App Store Connect → App Review (1-2 days)
  Fastlane: automate build + upload + metadata

  Fastfile:
    lane :beta do
      increment_build_number
      build_app(scheme: "Lumina", export_method: "app-store")
      upload_to_testflight(skip_waiting_for_build_processing: true)
    end

    lane :release do
      increment_build_number
      build_app(scheme: "Lumina", export_method: "app-store")
      upload_to_app_store
      upload_to_testflight
    end

Android release:
  Beta: Internal testing (100 users) → Closed testing (10K)
  Production: Staged rollout
  Fastlane:
    lane :beta do
      gradle(task: "assembleRelease")
      upload_to_play_store(track: "internal")
    end

Staged rollout:
  Phase 1: 1% (monitor crashes, 24h)
  Phase 2: 5% (monitor, 24h)
  Phase 3: 20% (monitor, 48h)
  Phase 4: 100%
  Rollback: unpublish version, force update
```

### 8b. Desktop

```
Tauri updater:
  // tauri.conf.json
  {
    "updater": {
      "active": true,
      "endpoints": ["https://updates.lumina.io/latest/{{target}}/{{arch}}"],
      "dialog": true,
      "pubkey": "dW50cnVzdGVkIGNvbW1lbnQ..."
    }
  }

Update server:
  GET /latest/linux/amd64 → 200 { "version": "1.2.3", "url": "...", "signature": "..." }
  GET /latest/darwin/universal → 200 { "version": "1.2.3", "url": "...", "signature": "..." }
  GET /latest/windows/x86_64 → 200 { "version": "1.2.3", "url": "...", "signature": "..." }

Code signing:
  macOS: Apple Developer ID (notarization)
  Windows: EV Code Signing Certificate
  Linux: GPG signature (deb/rpm repos)

Auto-update:
  - Download in background
  - Verify signature (Ed25519)
  - Prompt user: "Install now" / "Later" / "Release notes"
  - Install on quit (macOS/Windows) or restart (Linux)
```

### 8c. Web

```
CDN: CloudFlare Pages
  - Connected to GitHub repo
  - Auto-deploy on push to main
  - Preview deployments for PRs
  - Custom domain: web.lumina.io
  - Cache: everything (immutable assets hashed)

Deployment:
  # CI: wasm-pack build, npm build
  # CloudFlare Pages: automatic (GitHub integration)
  # Manual fallback: wrangler pages deploy dist/

Cache strategy:
  Index.html: no-cache (ETag)
  *.wasm: immutable, 1 year (hash in name)
  *.js: immutable, 1 year (hash in name)
  *.css: immutable, 1 year (hash in name)
  /api/*: no-cache (dynamic)
  /static/*: 1 day cache, revalidate
```

### 8d. Version compatibility

```
API versioning:
  /api/v1/ — поддерживается N месяцев после v2 release
  v1 sunset: 410 Gone, with link to migration guide
  v1 → v2 migration: 6 months overlap

Client min version:
  Server returns: X-Lumina-Min-Version: 1.0.0
  Client checks: if current < min → show "Update required"
  Force update: critical security patch → app store redirect

Graceful degradation:
  New feature: ignored by old client (unknown message_type)
  E2EE protocol: old client can't decrypt new format
  Fallback: show "[New message — update app]"
```

---

## 9. ДОКУМЕНТАЦИЯ

### 9a. Architecture Decision Records (ADRs)

```
ADR format (docs/adr/NNNN-title.md):
  # ADR-0001: Monorepo vs Polyrepo
  
  ## Status
  Accepted
  
  ## Context
  Team size, code sharing, CI complexity...
  
  ## Decision
  We will use a monorepo with Cargo workspace...
  
  ## Consequences
  + Single CI pipeline
  + Shared types in lumina-core
  - Large git history
  - All CI runs on any change
  
  ## Alternatives
  - Polyrepo: too much overhead for 3-4 dev team
  - Submodules: dependency hell

List of ADRs:
  ADR-0001: Monorepo structure
  ADR-0002: Signal Protocol for E2EE
  ADR-0003: Protobuf as message format
  ADR-0004: WebTransport over WebSocket
  ADR-0005: PostgreSQL over Kafka for queues
  ADR-0006: Modular monolith over microservices
  ADR-0007: Pinetime over Holochain for federation
  ADR-0008: Rust core with platform FFI
  ADR-0009: sqlx over diesel
  ADR-0010: GitHub Actions over self-hosted CI
```

### 9b. Runbooks

```
Runbook structure (docs/runbooks/alert-name.md):
  # Runbook: HighErrorRate
  
  ## Alert
  Error rate > 1% for 5 minutes
  
  ## Severity
  P1 (partial service degradation)
  
  ## Steps
  1. Check Grafana dashboard: `grafana.lumina.io/d/server-overview`
  2. Identify which endpoint has errors
  3. Check recent deploys (last 1 hour)
  4. Check PostgreSQL connections
  5. Check Redis memory
  6. If deployment rollback:
     `kubectl rollout undo deployment/lumina-server`
  7. If database: check slow queries
  8. If application bug: create GitHub issue, deploy fix
  9. Update status page
 10. Post-mortem

Runbook list:
  - high-error-rate.md
  - high-latency.md
  - queue-depth-high.md
  - postgres-down.md
  - redis-down.md
  - minio-down.md
  - federation-down.md
  - push-relay-down.md
  - cert-expiring.md
  - disk-full.md
  - ddos-detected.md
  - data-breach.md
```

### 9c. Automation

```
Documentation generation:
  rustdoc: cargo doc --no-deps
  OpenAPI: utoipa (Axum + utoipa = Swagger UI)
  Protobuf: protoc + protoc-gen-doc
  
  CI: docs job generates + publishes to docs.lumina.io

  Deploy docs:
    jobs:
      docs:
        runs-on: ubuntu-latest
        steps:
          - run: cargo doc --no-deps
          - run: cp -r target/doc docs/api
          - uses: peaceiris/actions-gh-pages@v3
            with:
              publish_dir: ./docs
              destination_dir: docs
```

---

## OPEN QUESTIONS (для Prompt #7: Real-time и медиа)

1. **WebRTC TURN server:** Какой TURN сервер использовать для звонков
   (coturn, eturnal)? Self-hosted или CloudFlare Calls?

2. **Media streaming:** Как организовать E2EE streaming больших
   файлов (1GB+) через MinIO? Chunked upload с прогрессом?

3. **CDN для медиа:** Можно ли использовать CDN для E2EE медиа
   (уже зашифровано)? CloudFlare Images или просто CloudFront?

4. **WebTransport vs WebRTC DataChannel:** Использовать WebTransport
   для sync и WebRTC для звонков, или всё через WebRTC DataChannel?

5. **Voice/video calls:** SFU (Selective Forwarding Unit) или P2P?
   Какой SFU (mediasoup, Janus, LiveKit)?

6. **Bandwidth estimation:** Как адаптировать качество звонка
   под bandwidth пользователя? Использовать WebRTC CC или
   собственный алгоритм?

7. **Screen sharing:** Как реализовать E2EE screen sharing?
   Только приложения (iOS Broadcast Extension) или весь экран?

8. **Media compression:** Opus для голоса (уже E2EE-safe),
   VP9/AV1 для видео? Какой codec выбрать для кроссплатформенности?

9. **Group calls:** Как организовать E2EE групповые звонки
   (MLS, или SFrame, или Per-sender key)?

10. **Real-time features:** Нужны ли в Phase 2 голосовые
    сообщения (walkie-talkie mode)? Реакции в реальном времени?
