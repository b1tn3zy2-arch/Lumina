use std::sync::Arc;

use prost::Message;
use quinn::{ClientConfig, Connection, Endpoint};
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::federation::FederationState;
use crate::proto::federation_proto;
use crate::AppState;

pub const FEDERATION_QUIC_PORT: u16 = 9445;

/// Per-remote-domain QUIC connection pool
pub struct FederationQuicPool {
    pub connections: RwLock<std::collections::HashMap<String, Connection>>,
}

impl FederationQuicPool {
    pub fn new() -> Self {
        Self { connections: RwLock::new(std::collections::HashMap::new()) }
    }

    pub async fn get_or_connect(
        &self,
        domain: &str,
        state: &AppState,
    ) -> Result<Connection, String> {
        if let Some(conn) = self.connections.read().await.get(domain) {
            if conn.close_reason().is_none() {
                return Ok(conn.clone());
            }
        }

        let remote = FederationState::discover(domain)
            .await
            .ok_or_else(|| format!("discovery failed for {domain}"))?;

        let addr = format!("{}:{}", remote.host, FEDERATION_QUIC_PORT);
        let _client = make_quic_client(state)?;
        let endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap())
            .map_err(|e| format!("endpoint: {e}"))?;

        let connection = endpoint
            .connect(addr.parse().unwrap(), &remote.host)
            .map_err(|e| format!("connect: {e}"))?
            .await
            .map_err(|e| format!("handshake: {e}"))?;

        let handshake = federation_proto::FederationHandshake {
            domain: state.config.domain.clone(),
            public_key: state.server_secret_key.verifying_key().to_bytes().to_vec(),
            capabilities: vec!["message".into(), "key_query".into()],
        };
        let handshake_bytes = handshake.encode_to_vec();
        let mut send = connection.open_uni().await.map_err(|e| format!("open_uni: {e}"))?;
        send.write_all(&handshake_bytes).await.map_err(|e| format!("write: {e}"))?;
        let _ = send.finish();

        let mut recv = connection.accept_uni().await.map_err(|e| format!("accept_uni: {e}"))?;
        let resp = recv.read_to_end(65536).await.map_err(|e| format!("read: {e}"))?;

        if let Ok(hs_resp) = federation_proto::FederationHandshakeResponse::decode(&resp[..]) {
            if !hs_resp.accepted {
                return Err("handshake rejected".into());
            }
            let fingerprint = Sha256::digest(&hs_resp.public_key);
            if !FederationState::check_tofu(domain, &fingerprint, &state.db.pool)
                .await
                .unwrap_or(false)
            {
                tracing::warn!("TOFU fingerprint mismatch for {domain}");
            }
        }

        self.connections.write().await.insert(domain.to_string(), connection.clone());
        Ok(connection)
    }
}

fn make_quic_client(state: &AppState) -> Result<ClientConfig, String> {
    let cert_pem = std::fs::read_to_string(&state.config.tls.cert_path)
        .map_err(|e| format!("cert: {e}"))?;
    let key_pem = std::fs::read_to_string(&state.config.tls.key_path)
        .map_err(|e| format!("key: {e}"))?;

    let certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("pem certs: {e}"))?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .map_err(|e| format!("pem key: {e}"))?
        .ok_or("no private key")?;

    let mut root_store = rustls::RootCertStore::empty();

    // Load federation CA cert if configured (for mTLS peer verification)
    if let Some(ref ca_path) = state.config.tls.federation_ca_cert {
        let ca_pem = std::fs::read_to_string(ca_path)
            .map_err(|e| format!("federation CA cert: {e}"))?;
        let ca_certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut ca_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("federation CA parse: {e}"))?;
        for ca in ca_certs {
            root_store.add(ca).map_err(|e| format!("root CA add: {e}"))?;
        }
    }

    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(certs, key)
        .map_err(|e| format!("client auth cert: {e}"))?;

    let quic_cfg = quinn::crypto::rustls::QuicClientConfig::try_from(tls_config)
        .map_err(|e| format!("quic config: {e}"))?;

    Ok(ClientConfig::new(Arc::new(quic_cfg)))
}

/// Start federation QUIC listener
pub async fn start_federation_quic_listener(state: AppState) -> anyhow::Result<()> {
    if !state.config.tls.enabled {
        tracing::warn!("TLS disabled — federation QUIC not available");
        return Ok(());
    }

    let cert_pem = tokio::fs::read_to_string(&state.config.tls.cert_path).await?;
    let key_pem = tokio::fs::read_to_string(&state.config.tls.key_path).await?;

    let certs = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())?
        .ok_or_else(|| anyhow::anyhow!("no private key"))?;

    let tls_config = if let Some(ref ca_path) = state.config.tls.federation_ca_cert {
        let ca_pem = tokio::fs::read_to_string(ca_path).await?;
        let ca_certs: Vec<CertificateDer> = rustls_pemfile::certs(&mut ca_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()?;
        let mut root_store = rustls::RootCertStore::empty();
        for ca in ca_certs {
            root_store.add(ca)?;
        }
        use rustls::server::WebPkiClientVerifier;
        let verifier = WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()?;
        rustls::ServerConfig::builder()
            .with_client_cert_verifier(verifier)
            .with_single_cert(certs, key)?
    } else {
        rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key)?
    };

    let quic_cfg = quinn::crypto::rustls::QuicServerConfig::try_from(tls_config)?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_cfg));

    let bind_addr = format!("0.0.0.0:{FEDERATION_QUIC_PORT}");
    let endpoint = quinn::Endpoint::server(server_config, bind_addr.parse()?)?;

    tracing::info!("Federation QUIC listener on {bind_addr}");

    while let Some(incoming) = endpoint.accept().await {
        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_federation_connection(incoming, state).await {
                tracing::warn!("Federation QUIC connection error: {e}");
            }
        });
    }

    Ok(())
}

async fn handle_federation_connection(
    incoming: quinn::Incoming,
    state: AppState,
) -> anyhow::Result<()> {
    let connection = incoming.await?;

    let mut recv = connection.accept_uni().await?;
    let buf = recv.read_to_end(65536).await?;

    let handshake = federation_proto::FederationHandshake::decode(&buf[..])?;
    tracing::info!("Federation handshake from domain: {}", handshake.domain);

    let fp = Sha256::digest(&handshake.public_key);
    let _ = FederationState::check_tofu(
        &handshake.domain,
        &fp,
        &state.db.pool,
    ).await;

    let resp = federation_proto::FederationHandshakeResponse {
        accepted: true,
        public_key: state.server_secret_key.verifying_key().to_bytes().to_vec(),
    };
    let resp_bytes = resp.encode_to_vec();
    let mut send = connection.open_uni().await?;
    send.write_all(&resp_bytes).await?;
    let _ = send.finish();

    loop {
        match connection.accept_uni().await {
            Ok(mut recv) => {
                let state = state.clone();
                let domain = handshake.domain.clone();
                tokio::spawn(async move {
                    if let Ok(data) = recv.read_to_end(1048576).await {
                        if let Ok(msg) = federation_proto::FederationMessage::decode(&data[..]) {
                            crate::federation::receive_federated_quic(msg, &state, &domain).await;
                        }
                    }
                });
            }
            Err(quinn::ConnectionError::ApplicationClosed { .. }) => break,
            Err(e) => {
                tracing::warn!("Federation QUIC recv error: {e}");
                break;
            }
        }
    }

    Ok(())
}

/// Send a federation message over QUIC
pub async fn send_federated_quic(
    from_user: &str,
    to_user: &str,
    blob: &[u8],
    state: &AppState,
) -> Result<(), crate::federation::FederationError> {
    let (_username, domain) = to_user.split_once('@')
        .ok_or_else(|| crate::federation::FederationError::InvalidAddress("missing @".into()))?;

    let pool = FederationQuicPool::new();
    let conn = pool.get_or_connect(domain, state).await
        .map_err(|e| crate::federation::FederationError::TransportError(e))?;

    let msg = federation_proto::FederationMessage {
        message_id: Uuid::now_v7().as_bytes().to_vec(),
        from: from_user.to_string(),
        to: to_user.to_string(),
        encrypted_blob: blob.to_vec(),
        timestamp: chrono::Utc::now().timestamp_millis(),
        ttl: 86400,
    };
    let msg_bytes = msg.encode_to_vec();

    let mut send = conn.open_uni().await
        .map_err(|e| crate::federation::FederationError::TransportError(format!("{e}")))?;
    send.write_all(&msg_bytes).await
        .map_err(|e| crate::federation::FederationError::TransportError(format!("{e}")))?;
    let _ = send.finish();

    Ok(())
}

/// Try QUIC first, fallback to HTTP
pub async fn send_federated_hybrid(
    from_user: &str,
    to_user: &str,
    blob: &[u8],
    state: &AppState,
) -> Result<(), crate::federation::FederationError> {
    if let Ok(()) = send_federated_quic(from_user, to_user, blob, state).await {
        return Ok(());
    }
    crate::federation::send_federated(from_user, to_user, blob).await
}
