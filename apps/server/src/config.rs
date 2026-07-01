use ed25519_dalek::SigningKey;
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct TlsConfig {
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
    pub enabled: bool,
    pub federation_ca_cert: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct LogConfig {
    pub access_log_path: Option<PathBuf>,
    pub error_log_path: Option<PathBuf>,
    pub access_log_retention_days: u32,
    pub error_log_retention_days: u32,
}

#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub domain: String,
    pub database_url: String,
    pub redis_url: String,
    pub s3_endpoint: String,
    pub s3_bucket: String,
    pub s3_access_key: String,
    pub s3_secret_key: String,
    pub server_public_key: Vec<u8>,
    pub token_expiry_secs: i64,
    pub tls: TlsConfig,
    pub log: LogConfig,
    pub quic_port: u16,
    pub ws_fallback_port: u16,
    pub http_port: u16,
    pub push_relay_enabled: bool,
    pub federation_port: u16,
    pub cdn_enabled: bool,
    pub cdn_endpoint: Option<String>,
    pub cdn_zone_id: Option<String>,
    pub cdn_api_token: Option<String>,
    pub cdn_cache_ttl_secs: u32,
}

impl ServerConfig {
    pub fn from_env(signing_key: &SigningKey) -> anyhow::Result<Self> {
        let data_dir = PathBuf::from(
            std::env::var("LUMINA_DATA_DIR").unwrap_or_else(|_| "data".to_string()),
        );

        Ok(Self {
            domain: std::env::var("LUMINA_DOMAIN").unwrap_or_else(|_| "localhost".to_string()),
            database_url: std::env::var("LUMINA_DB_URL")
                .unwrap_or_else(|_| "postgres://lumina:lumina@localhost:5432/lumina".to_string()),
            redis_url: std::env::var("LUMINA_REDIS_URL")
                .unwrap_or_else(|_| "redis://localhost:6379".to_string()),
            s3_endpoint: std::env::var("LUMINA_S3_ENDPOINT")
                .unwrap_or_else(|_| "http://localhost:9000".to_string()),
            s3_bucket: std::env::var("LUMINA_S3_BUCKET")
                .unwrap_or_else(|_| "lumina-media".to_string()),
            s3_access_key: std::env::var("LUMINA_S3_ACCESS_KEY")
                .unwrap_or_else(|_| "lumina".to_string()),
            s3_secret_key: std::env::var("LUMINA_S3_SECRET_KEY")
                .unwrap_or_else(|_| "devpassword".to_string()),
            server_public_key: signing_key.verifying_key().to_bytes().to_vec(),
            token_expiry_secs: std::env::var("LUMINA_TOKEN_EXPIRY_SECS")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(86400 * 30),
            tls: TlsConfig {
                cert_path: data_dir.join("cert.pem"),
                key_path: data_dir.join("key.pem"),
                enabled: std::env::var("LUMINA_TLS_ENABLED").ok().as_deref() == Some("1"),
                federation_ca_cert: std::env::var("LUMINA_FEDERATION_CA_CERT").ok().map(PathBuf::from),
            },
            log: LogConfig {
                access_log_path: std::env::var("LUMINA_ACCESS_LOG").ok().map(PathBuf::from),
                error_log_path: std::env::var("LUMINA_ERROR_LOG").ok().map(PathBuf::from),
                access_log_retention_days: std::env::var("LUMINA_ACCESS_LOG_RETENTION_DAYS")
                    .ok().and_then(|s| s.parse().ok()).unwrap_or(7),
                error_log_retention_days: std::env::var("LUMINA_ERROR_LOG_RETENTION_DAYS")
                    .ok().and_then(|s| s.parse().ok()).unwrap_or(30),
            },
            quic_port: std::env::var("LUMINA_QUIC_PORT")
                .ok().and_then(|s| s.parse().ok()).unwrap_or(9443),
            ws_fallback_port: std::env::var("LUMINA_WS_PORT")
                .ok().and_then(|s| s.parse().ok()).unwrap_or(9444),
            http_port: std::env::var("LUMINA_HTTP_PORT")
                .ok().and_then(|s| s.parse().ok()).unwrap_or(8080),
            push_relay_enabled: std::env::var("LUMINA_PUSH_RELAY_ENABLED")
                .ok().as_deref() == Some("1"),
            federation_port: std::env::var("LUMINA_FEDERATION_PORT")
                .ok().and_then(|s| s.parse().ok()).unwrap_or(9443),
            cdn_enabled: std::env::var("LUMINA_CDN_ENABLED").ok().as_deref() == Some("1"),
            cdn_endpoint: std::env::var("LUMINA_CDN_ENDPOINT").ok(),
            cdn_zone_id: std::env::var("LUMINA_CDN_ZONE_ID").ok(),
            cdn_api_token: std::env::var("LUMINA_CDN_API_TOKEN").ok(),
            cdn_cache_ttl_secs: std::env::var("LUMINA_CDN_CACHE_TTL")
                .ok().and_then(|s| s.parse().ok()).unwrap_or(31536000),
        })
    }
}
