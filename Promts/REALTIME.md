# Lumina — Real-Time & Media Specification

> Version: 1.0
> Phase: 1 (foundations) / Phase 2 (full) / Phase 3 (advanced)
> Last Updated: 2026-06-26

## Table of Contents

1. [Voice & Video Calls (Phase 2)](#1-voice--video-calls-phase-2)
2. [Voice Messages (Phase 1/2)](#2-voice-messages-phase-12)
3. [Files & Media (Phase 2 Improvements)](#3-files--media-phase-2-improvements)
4. [Screen Sharing (Phase 2)](#4-screen-sharing-phase-2)
5. [Real-Time Optimizations](#5-real-time-optimizations)
6. [CDN & Media Delivery](#6-cdn--media-delivery)
7. [Real-Time Features (Phase 3)](#7-real-time-features-phase-3)
8. [Performance & Testing](#8-performance--testing)

---

## 1. Voice & Video Calls (Phase 2)

### 1.1 Architecture Decision: P2P vs SFU

| Criteria | P2P (Full Mesh) | SFU | Hybrid |
|---|---|---|---|
| **E2EE** | Native (DTLS-SRTP) | Needs Insertable Streams / SFrame | Both |
| **1:1 Latency** | < 100ms (best) | < 150ms (one hop) | < 100ms |
| **Group (N>2)** | N*(N-1) uplink | N uplink, N-1 downlink | P2P 1:1, SFU group |
| **Server cost** | €0 | €€ (relay bandwidth) | € (SFU only groups) |
| **Max participants** | 4 (practical limit) | 32+ | 16+ |
| **Complexity** | Low | High | Medium |

**Decision: Hybrid** — P2P for 1:1 calls, SFU for group calls (3+ participants).

Rationale:
- 1:1 is ~80% of all calls; P2P gives lowest latency and zero server cost
- Groups use SFU for bandwidth efficiency (N uplink instead of N²)
- SFU selected: **mediasoup** — mature, performant, excellent Rust bindings via `mediasoup-rs`

### 1.2 SFU Selection: mediasoup

```
medasoup-rs ──► Worker ──► Router ──► WebRtcTransport
                                        ├── Producer (audio)
                                        ├── Producer (video)
                                        ├── Consumer (audio × N)
                                        └── Consumer (video × N)
```

```rust
// lumina-server/src/media/router.rs
use mediasoup::prelude::*;
use mediasoup::worker::{Worker, WorkerSettings};
use mediasoup::router::{Router, RouterOptions};
use std::sync::Arc;

pub struct MediaRouter {
    worker: Arc<Worker>,
    router: Arc<Router>,
}

impl MediaRouter {
    pub async fn new() -> Result<Self, MediaError> {
        let worker = Worker::new(WorkerSettings::default()).await?;
        let router = worker
            .create_router(RouterOptions::new(/* media codecs */))
            .await?;
        Ok(Self {
            worker: Arc::new(worker),
            router: Arc::new(router),
        })
    }

    pub async fn create_transport(
        &self,
        direction: TransportDirection,
    ) -> Result<WebRtcTransport, MediaError> {
        let transport = self
            .router
            .create_webrtc_transport(WebRtcTransportOptions {
                listen_ips: vec![ListenIp {
                    ip: "0.0.0.0".parse().unwrap(),
                    announced_ip: Some("media.lumina.chat".parse().unwrap()),
                }],
                enable_udp: true,
                enable_tcp: true,
                prefer_udp: true,
                ..Default::default()
            })
            .await?;
        Ok(transport)
    }
}
```

### 1.3 Signaling Protocol

Calls flow over **WebTransport Stream 4** (dedicated call stream).

```protobuf
// proto/lumina_call.proto
syntax = "proto3";

package lumina.call;

message CallSignal {
  oneof content {
    // C2S — отправитель создаёт/присоединяется
    CallOffer offer = 1;
    CallAnswer answer = 2;
    ICECandidate candidate = 3;
    ICECandidatesDone candidates_done = 4;

    // S2C — адресату
    IncomingCall incoming = 5;
    CallRinging ringing = 6;
    CallAccepted accepted = 7;
    CallRejected rejected = 8;
    CallHangup hangup = 9;

    // SFU-specific
    ProduceRequest produce = 10;
    ConsumeRequest consume = 11;
    RouterRtpCapabilities router_capabilities = 12;

    // Media key exchange (E2EE)
    CallE2eeKeyExchange e2ee_key = 13;
  }
}

message CallOffer {
  string call_id = 1;
  string caller_user_id = 2;
  string caller_device_id = 3;
  repeated string participant_user_ids = 4;
  CallType call_type = 5;
  // P2P: direct SDP offer
  // SFU: SDP offer with mediasoup transport params
  string sdp = 6;
  CallE2eeParams e2ee_params = 7;
}

message CallAnswer {
  string call_id = 1;
  bool accept = 2;
  string sdp = 3;
}

message ICECandidate {
  string call_id = 1;
  uint32 sdp_m_line_index = 2;
  string candidate = 3;
  string username_fragment = 4;
}

enum CallType {
  CALL_TYPE_AUDIO = 0;
  CALL_TYPE_VIDEO = 1;
  CALL_TYPE_SCREEN_SHARE = 2;
}

message CallE2eeParams {
  // Для P2P: ключ выводится из Double Ratchet
  // Для SFU: per-call shared secret, зашифрованный для каждого участника
  bytes encrypted_call_key = 1;
  bytes salt = 2;
  uint32 key_derivation_rounds = 3;
}

message ProduceRequest {
  string call_id = 1;
  string kind = 2; // "audio" | "video" | "screen"
  mediasoup_rtp_parameters rtp_parameters = 3;
}

message ConsumeRequest {
  string call_id = 1;
  string producer_id = 2;
  mediasoup_rtp_parameters rtp_parameters = 3;
}
```

### 1.4 Call Setup Sequence

```
Caller                    Server                  Callee
  │                         │                        │
  │── IncomingCall ────────►│                        │
  │                         │── IncomingCall ────────►│
  │                         │                        │── Show incoming
  │                         │◄── CallRinging ────────│
  │◄── CallRinging ────────│                        │
  │                         │                        │
  │                         │   [Callee picks up]    │
  │                         │◄── CallAnswer(true) ───│
  │                         │                        │
  │── ProduceRequest ──────►│  (SFU: create transport) │
  │◄── RouterCaps ─────────│                        │
  │── SDP offer ──────────►│                        │
  │◄── SDP answer ────────│                        │
  │── ICE candidates ─────►│                        │
  │◄── ICE candidates ────│                        │
  │                         │                        │
  │                         │   [SFU assigns consumer] │
  │                         │── ConsumeRequest ─────►│
  │◄── ICE (relayed) ─────│◄── SDP ────────────────│
  │                         │                        │
  │═══ WebRTC P2P/SFU ═════╪════════════════════════│
  │                         │                        │
  │═══ Insertable Streams ══╪════════════════════════│
  │   (E2EE media frames)   │                        │
  │                         │                        │
```

**P2P path** (1:1, no SFU):
- Signaling same as above, but callee creates local PeerConnection
- No `ProduceRequest` / `ConsumeRequest` — SDP goes directly
- ICE candidates relayed through server

### 1.5 E2EE for Calls

#### 1.5.1 Key Derivation (P2P)

```
P2P Call Key Derivation:
  Double Ratchet root_chain[current] (from most recent message)
    │
    ├── HKDF(chain_key, "lumina.call.v1.p2p.shared")
    │
    └── Call Shared Secret (32 bytes)

  Call Media Key = HKDF(shared_secret, "lumina.call.v1.media")
    │
    ├── AES-GCM key (for Insertable Streams)
    └── Salt (16 bytes, random per participant)
```

```rust
// lumina-core/src/crypto/call.rs
use crate::crypto::ratchet::DoubleRatchet;
use hkdf::Hkdf;
use sha2::Sha256;
use rand::Rng;

pub fn derive_call_media_key(
    ratchet: &DoubleRatchet,
) -> [u8; 32] {
    let shared_secret = ratchet.current_root_key();
    let hkdf = Hkdf::<Sha256>::new(
        None,
        b"lumina.call.v1.p2p.shared",
    );
    let mut call_key = [0u8; 32];
    hkdf.expand(&shared_secret, &mut call_key)
        .expect("expand should not fail with valid length");
    call_key
}

pub fn derive_insertable_streams_key(
    call_key: &[u8; 32],
) -> (CryptoKey, Vec<u8>) {
    let salt: [u8; 16] = rand::thread_rng().gen();
    let hkdf = Hkdf::<Sha256>::new(Some(&salt), b"lumina.call.v1.media");
    let mut media_key = [0u8; 32];
    hkdf.expand(call_key, &mut media_key)
        .expect("expand should not fail");
    let key = CryptoKey::new(media_key);
    (key, salt.to_vec())
}
```

#### 1.5.2 Key Derivation (Group/SFU)

```
Group Call Key Derivation (SFrame):
  Per-participant Sender Key (unique per call + per sender):

  Call Root Key (random 32 bytes, generated by caller)
    │
    ├── HKDF(CRK, "lumina.sframe.v1.sender" || sender_id)
    │
    └── Sender Key = {key, salt} for SFrame

  SFrame encryption:
    frame = SFrameEncrypt(frame_plaintext, sender_key, frame_counter)
    vp8_payload = replace(framedata, frame)
```

**Group Call Key Distribution:**
```
Caller                                      Participants
  │                                              │
  │── CallE2eeKeyExchange(call_id,               │
  │     encrypted_for_participant_1               │
  │       = E2EE(CRK, participant_1_identity_key) │
  │     encrypted_for_participant_2               │
  │       = E2EE(CRK, participant_2_identity_key) │
  │   ) ────► Server ──► ... ──► Participant 1   │
  │                                              │
  │   После присоединения нового участника:       │
  │── CallE2eeKeyExchange(call_id,               │
  │     encrypted_for_new_participant = ...       │
  │   ) ────► Server ──► New                     │
```

#### 1.5.3 Insertable Streams Integration

**Web (JavaScript/Leptos):**

```javascript
// lumina-client/web/src/media/insertable_streams.js
class LuminaCallCrypto {
  constructor(key, salt) {
    this.key = key;
    this.encoder = new TextEncoder();
    this.cryptoKey = null;
  }

  async init() {
    this.cryptoKey = await crypto.subtle.importKey(
      "raw",
      this.key,
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"]
    );
  }

  createEncryptTransform() {
    return new TransformStream({
      transform: async (encodedFrame, controller) => {
        const iv = new Uint8Array(12);
        crypto.getRandomValues(iv);

        const plaintext = new Uint8Array(encodedFrame.data);
        const encrypted = await crypto.subtle.encrypt(
          { name: "AES-GCM", iv },
          this.cryptoKey,
          plaintext
        );

        const encryptedData = new Uint8Array(iv.length + encrypted);
        encryptedData.set(iv);
        encryptedData.set(new Uint8Array(encrypted), iv.length);

        // Padding to constant size
        const padded = new Uint8Array(encodedFrame.data.byteLength);
        padded.set(encryptedData);

        encodedFrame.data = padded.buffer;
        controller.enqueue(encodedFrame);
      }
    });
  }

  createDecryptTransform() {
    return new TransformStream({
      transform: async (encodedFrame, controller) => {
        const data = new Uint8Array(encodedFrame.data);
        const iv = data.slice(0, 12);
        const ciphertext = data.slice(12);

        const decrypted = await crypto.subtle.decrypt(
          { name: "AES-GCM", iv },
          this.cryptoKey,
          ciphertext
        );

        const originalSize = encodedFrame.data.byteLength - 12 - 16;
        encodedFrame.data = new Uint8Array(decrypted.slice(0, originalSize)).buffer;

        controller.enqueue(encodedFrame);
      }
    });
  }

  setupLocalStream(stream) {
    const [track] = stream.getVideoTracks();
    if (!track) return;

    const processor = new MediaStreamTrackProcessor({ track });
    const generator = new MediaStreamTrackGenerator({ kind: "video" });

    processor.readable
      .pipeThrough(this.createEncryptTransform())
      .pipeTo(generator.writable);

    return generator;
  }

  setupRemoteStream(stream) {
    const [track] = stream.getVideoTracks();
    if (!track) return;

    const processor = new MediaStreamTrackProcessor({ track });
    const generator = new MediaStreamTrackGenerator({ kind: "video" });

    processor.readable
      .pipeThrough(this.createDecryptTransform())
      .pipeTo(generator.writable);

    return generator;
  }
}

// Usage
const callCrypto = new LuminaCallCrypto(callKey, salt);
await callCrypto.init();

// Outbound: encrypt
const encryptedTrack = callCrypto.setupLocalStream(localStream);
const pc = new RTCPeerConnection(config);
pc.addTrack(encryptedTrack, localStream);

// Inbound: decrypt
pc.ontrack = (event) => {
  const decryptedTrack = callCrypto.setupRemoteStream(event.streams[0]);
  videoElement.srcObject = new MediaStream([decryptedTrack]);
};
```

**iOS (Swift):**

```swift
// LuminaiOS/Sources/Media/CallCrypto.swift
import WebRTC

class LuminaCallCrypto {
    private let key: Data
    private let salt: Data

    init(key: Data, salt: Data) {
        self.key = key
        self.salt = salt
    }

    func setupEncryption(for videoTrack: RTCVideoTrack) -> RTCVideoTrack? {
        let source = factory.videoSource()
        let adapter = RTCVideoSourceAdapter(source: source)
        let filter = EncryptFilter(key: key, salt: salt)
        adapter.filter = filter
        videoTrack.add(adapter)
        return factory.videoTrack(with: source, trackId: "encrypted")
    }

    func setupDecryption(for videoTrack: RTCVideoTrack) -> RTCVideoTrack? {
        let source = factory.videoSource()
        let adapter = RTCVideoSourceAdapter(source: source)
        let filter = DecryptFilter(key: key, salt: salt)
        adapter.filter = filter
        videoTrack.add(adapter)
        return factory.videoTrack(with: source, trackId: "decrypted")
    }
}

// RTCVideoFrame → AES-GCM encrypt/decrypt in CVPixelBuffer extension
```

**Android (Kotlin):**

```kotlin
// LuminaAndroid/app/src/main/kotlin/chat/lumina/media/CallCrypto.kt
import org.webrtc.*

class LuminaCallCrypto(
    private val key: ByteArray,
    private val salt: ByteArray
) {
    fun createEncryptedVideoTrack(
        factory: PeerConnectionFactory,
        source: VideoSource
    ): VideoTrack {
        val filter = VideoProcessor { frame, processor ->
            val encrypted = encryptFrame(frame)
            processor.onFrame(encrypted)
        }
        source.setVideoProcessor(filter)
        return factory.createVideoTrack("encrypted_video", source)
    }

    private fun encryptFrame(frame: VideoFrame): VideoFrame {
        // I420 → ByteBuffer → AES-GCM → I420 back
        // ...
        return frame // encrypted
    }
}
```

### 1.6 Codec Selection

| Codec | Type | Bitrate | Quality | HW Accel | Platforms | E2EE Compat |
|---|---|---|---|---|---|---|
| **Opus** | Audio | 6-128 Kbps | Excellent | All | All | ✅ Full |
| **VP8** | Video | 100-2000 Kbps | Good | Partial | All | ✅ Full |
| **VP9** | Video | 100-1500 Kbps | Better | Modern GPUs | All (≥2017) | ✅ Full |
| **H.264** | Video | 100-3000 Kbps | Excellent | Most HW | All | ⚠️ Needs plugin |
| **AV1** | Video | 50-800 Kbps | Best | Latest GPUs | iOS 17+, Chrome 90+ | ✅ Full |

**Decision:**

| Use Case | Codec | Rationale |
|---|---|---|
| Audio (all calls) | Opus | Mandatory for WebRTC, excellent quality, E2EE-safe |
| Video 1:1 | VP9 | Best quality/bitrate, software encodable, all modern browsers |
| Video group | VP8 fallback | VP9 may be too CPU-heavy for 8+ participants on mobile |
| Screen share | VP8 | Screen content optimized, low latency |
| Phase 3 upgrade | AV1 | 50% bandwidth reduction, when HW encoders are universal |

### 1.7 Bandwidth Adaptation

**GCC (Google Congestion Control) — default.**

Custom adaptation layer:

```rust
// lumina-core/src/media/bandwidth.rs
use std::time::{Duration, Instant};

pub struct BandwidthEstimator {
    current_bps: u64,
    min_bps: u64,
    max_bps: u64,
    last_packet_loss: f64,
    last_rtt: Duration,
    adaptation_window: VecDeque<(Instant, f64)>, // (time, loss_fraction)
    config: BandwidthConfig,
}

impl BandwidthEstimator {
    pub fn new(config: BandwidthConfig) -> Self {
        Self {
            current_bps: config.initial_bps,
            min_bps: config.min_bps,
            max_bps: config.max_bps,
            last_packet_loss: 0.0,
            last_rtt: Duration::from_millis(50),
            adaptation_window: VecDeque::with_capacity(20),
            config,
        }
    }

    /// Receive RTCP Receiver Report → update estimate
    pub fn on_rtcp_report(
        &mut self,
        packet_loss: f64,
        rtt: Duration,
    ) -> BandwidthRecommendation {
        self.adaptation_window.push_back((Instant::now(), packet_loss));
        self.last_packet_loss = packet_loss;
        self.last_rtt = rtt;

        // Trim older than 3 seconds
        let cutoff = Instant::now() - Duration::from_secs(3);
        while let Some(&(t, _)) = self.adaptation_window.front() {
            if t < cutoff {
                self.adaptation_window.pop_front();
            } else {
                break;
            }
        }

        let avg_loss: f64 = self.adaptation_window
            .iter()
            .map(|&(_, l)| l)
            .sum::<f64>() / self.adaptation_window.len() as f64;

        if avg_loss > self.config.loss_threshold_high {
            // Packet loss too high → decrease
            self.current_bps = (self.current_bps as f64 * 0.85) as u64;
        } else if avg_loss < self.config.loss_threshold_low
            && rtt < Duration::from_millis(100)
        {
            // Low loss, low RTT → increase
            self.current_bps = (self.current_bps as f64 * 1.05) as u64;
        }

        self.current_bps = self.current_bps
            .clamp(self.min_bps, self.max_bps);

        // Map bitrate to simulcast/SVC layers
        let layers = self.select_layers();
        BandwidthRecommendation {
            target_bps: self.current_bps,
            suggested_layers: layers,
        }
    }

    fn select_layers(&self) -> Vec<VideoLayer> {
        if self.current_bps >= 1_500_000 {
            vec![
                VideoLayer { spatial: 2, temporal: 2, bps: 1_500_000 },
                VideoLayer { spatial: 1, temporal: 1, bps: 500_000 },
                VideoLayer { spatial: 0, temporal: 0, bps: 200_000 },
            ]
        } else if self.current_bps >= 500_000 {
            vec![
                VideoLayer { spatial: 1, temporal: 1, bps: 500_000 },
                VideoLayer { spatial: 0, temporal: 0, bps: 200_000 },
            ]
        } else {
            vec![
                VideoLayer { spatial: 0, temporal: 0, bps: 200_000 },
            ]
        }
    }
}

pub struct BandwidthConfig {
    pub initial_bps: u64,        // 800 Kbps
    pub min_bps: u64,            // 50 Kbps
    pub max_bps: u64,            // 4 Mbps
    pub loss_threshold_high: f64, // 0.05 (5%)
    pub loss_threshold_low: f64,  // 0.01 (1%)
}

pub struct BandwidthRecommendation {
    pub target_bps: u64,
    pub suggested_layers: Vec<VideoLayer>,
}

pub struct VideoLayer {
    pub spatial: u8,   // resolution tier
    pub temporal: u8,  // frame rate tier
    pub bps: u64,
}
```

**Simulcast (Phase 2.1):**

```
Sender sends 3 simulcast layers:
  ┌───────────┬──────────────┬──────────┬────────────┐
  │ Layer     │ Resolution   │ Bitrate  │ Framerate  │
  ├───────────┼──────────────┼──────────┼────────────┤
  │ 0 (low)   │ 320 × 180    │ 200 Kbps │ 15 fps     │
  │ 1 (med)   │ 640 × 360    │ 500 Kbps │ 24 fps     │
  │ 2 (high)  │ 1280 × 720   │ 1.5 Mbps │ 30 fps     │
  └───────────┴──────────────┴──────────┴────────────┘

SFU forwards only layers each receiver can handle.
Recipient with bad connection gets layer 0 only.
```

**Priority:**
```
Voice > Video > Screen Share
  │        │         │
  └── Always at       │
      minimum bitrate  │
      (24 Kbps Opus)   │
                       │
                Screen share gets
                leftover bandwidth
```

### 1.8 Group Calls

| Aspect | Decision |
|---|---|
| **Max participants** | 8 (Phase 2), 16 (Phase 2.5), 32 (Phase 3) |
| **SFU** | mediasoup, 1× `Router` per call |
| **E2EE** | SFrame with per-sender key |
| **Audio** | Opus 24 Kbps per participant, Opus DTX for silence |
| **Video** | VP8, up to 720p, only last 4 speakers video-active |
| **Layout** | Grid (≤6), Spotlight (active speaker, large) |
| **Screen share** | 1 active at a time, takes spotlight priority |

**Active Speaker Detection:**

```rust
// lumina-core/src/media/active_speaker.rs
use std::collections::{HashMap, VecDeque};

pub struct ActiveSpeakerDetector {
    // Per-participant audio energy over last N frames
    energy_buffers: HashMap<String, VecDeque<f32>>,
    window_size: usize, // 50 frames @ 50ms = 2.5s
    threshold: f32,
}

impl ActiveSpeakerDetector {
    pub fn new(window_size: usize, threshold: f32) -> Self {
        Self {
            energy_buffers: HashMap::new(),
            window_size,
            threshold,
        }
    }

    pub fn report_energy(
        &mut self,
        participant_id: &str,
        energy: f32,
    ) -> Option<Vec<String>> {
        let buf = self.energy_buffers
            .entry(participant_id.to_string())
            .or_insert_with(|| VecDeque::with_capacity(self.window_size));

        buf.push_back(energy);
        while buf.len() > self.window_size {
            buf.pop_front();
        }

        // Determine if this participant is speaking
        let avg_energy: f32 = buf.iter().sum::<f32>() / buf.len() as f32;
        if avg_energy > self.threshold {
            Some(self.get_ordered_speakers())
        } else {
            None
        }
    }

    fn get_ordered_speakers(&self) -> Vec<String> {
        let mut speakers: Vec<(&String, f32)> = self.energy_buffers
            .iter()
            .map(|(id, buf)| {
                let avg = buf.iter().sum::<f32>() / buf.len() as f32;
                (id, avg)
            })
            .collect();
        speakers.sort_by(|a, b| b.1.partial_cmp(&a.1).unwrap());
        speakers.into_iter().map(|(id, _)| id.clone()).collect()
    }
}
```

### 1.9 TURN Server

**Decision:** **coturn** — mature, open-source, widely deployed.

```
TURN architecture:
  Client ──── STUN (google:19302) ───► Determine NAT type
       │
       ├── If no NAT / Full Cone ───► P2P (no TURN)
       ├── If Symmetric NAT ─────────► coturn:3478 (TURN TCP/UDP)
       └── If TCP-only / Firewall ───► coturn:443 (TURN TLS)

Deployment:
  coturn nodes: 2× CX22 Hetzner (€7.99/mo each)
  Anycast IP via CloudFlare Spectrum
  Bandwidth pool: 20 TB/mo shared
  Auth: REST API with shared secret (temporary credentials, 1h TTL)

  Server generates TURN credentials:
    username = "lumina:<user_id>:<timestamp>"
    password = HMAC-SHA256(shared_secret, username)
```

```rust
// lumina-server/src/media/turn.rs
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha256 = Hmac<Sha256>;

pub fn generate_turn_credentials(
    shared_secret: &[u8],
    user_id: &str,
    ttl_seconds: u64,
) -> TurnCredentials {
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() + ttl_seconds;

    let username = format!("{}:{}", timestamp, user_id);

    let mut mac = HmacSha256::new_from_slice(shared_secret)
        .expect("HMAC should accept any key length");
    mac.update(username.as_bytes());
    let password = hex::encode(mac.finalize().into_bytes());

    TurnCredentials {
        urls: vec![
            "turn:turn.lumina.chat:3478?transport=udp".to_string(),
            "turn:turn.lumina.chat:3478?transport=tcp".to_string(),
            "turns:turn.lumina.chat:443?transport=tcp".to_string(),
        ],
        username,
        password,
    }
}

pub struct TurnCredentials {
    pub urls: Vec<String>,
    pub username: String,
    pub password: String,
}
```

---

## 2. Voice Messages (Phase 1/2)

### 2.1 Recording

| Platform | API | Format | Notes |
|---|---|---|---|
| iOS | AVFoundation `AVAudioRecorder` | Opus in CAF | Convert to Opus/Ogg via AudioConverter |
| Android | `MediaRecorder` with AudioSource.MIC | Opus in Ogg | Use OutputFormat.OGG |
| Desktop (Tauri) | `cpal` (Rust) + `opus` crate | Raw Opus packets | Mux to Ogg via `ogg` crate |
| Web | `MediaRecorder('audio/webm;codecs=opus')` | Opus in WebM | Browser handles encoding |

**Limits:**

| Parameter | Value |
|---|---|
| Max duration | 10 minutes |
| Max file size | 10 MB |
| Min duration | 1 second |
| Sample rate | 48 kHz (Opus) |
| Bitrate | 32 Kbps (voice optimized) |
| Frame size | 20 ms |

### 2.2 Waveform Visualization

```rust
// lumina-core/src/media/waveform.rs
pub struct WaveformGenerator {
    /// Generate N peaks from raw PCM samples
    pub fn generate(
        pcm_samples: &[f32],
        num_peaks: usize,
    ) -> Vec<u8> {
        let samples_per_peak = pcm_samples.len() / num_peaks;
        (0..num_peaks)
            .map(|i| {
                let start = i * samples_per_peak;
                let end = start + samples_per_peak;
                let window = &pcm_samples[start..end.min(pcm_samples.len())];
                let peak = window.iter()
                    .map(|s| s.abs())
                    .fold(0.0f32, f32::max);
                // Map to 0-255
                (peak * 255.0) as u8
            })
            .collect()
    }
}

// Encoded alongside voice message metadata
pub struct VoiceMessageMetadata {
    pub waveform: Vec<u8>,   // 80 peaks = 80 bytes
    pub duration_ms: u32,
    pub sample_rate: u32,
    pub is_opus: bool,
    pub ogg_page_count: Option<u32>,
}
```

### 2.3 E2EE

Voice messages use the same media encryption as file uploads:

```
Media Encryption (XChaCha20-Poly1305):
  ├── media_key = random 32 bytes
  ├── nonce = random 24 bytes
  ├── encrypted_opus_data = XChaCha20-Poly1305(key, nonce, opus_data)
  ├── encrypted_header = XChaCha20-Poly1305(key, nonce+1, ogg_header)
  └── storage:
        MinIO: /media/voice/{message_id}.enc
        Key: stored in message envelope (encrypted_media_key)

Envelope:
  MediaMessage {
    media_key_id = "voice:msg:<message_id>"
    encrypted_media_key = E2EE(media_key, recipient_identity_key)
    encrypted_media_nonce = nonce
    metadata_encrypted = E2EE(metadata, media_key)
  }
```

**Playback flow:**

```
User taps play
  │
  ├── Decrypt media_key from message envelope
  │     (using session's Double Ratchet chain)
  │
  ├── Download voice_message.enc from MinIO (via CDN)
  │
  ├── Decrypt: opus_data = XChaCha20(media_key, nonce, encrypted_data)
  │
  └── Feed to Opus decoder → audio output

Note: Decryption is streaming via partitioned file.
  First 4 KB → decrypt header
  Remaining → decrypt per 64 KB chunk
  Play starts when first 2 chunks are decrypted (< 500ms)
```

### 2.4 Storage

```
MinIO path: /media/voice/{year}/{month}/{day}/{message_id}.enc
Retention: server 30 days, client forever
Cache: CDN 1 year (immutable content)

Voice message lifecycle:
  1. Record → encode Opus/Ogg → encrypt XChaCha20 → upload to MinIO
  2. Send message envelope (encrypted_media_key + metadata)
  3. After 30 days: server deletes from MinIO
  4. Client: never deletes (keeps in local SQLite + cache)
```

---

## 3. Files & Media (Phase 2 Improvements)

### 3.1 Chunked Upload

```protobuf
// proto/lumina_media.proto (extensions)
message MediaUploadRequest {
  string file_id = 1;         // client-generated UUID
  uint64 total_size = 2;
  uint32 chunk_size = 3;      // 5 MB
  uint32 chunk_index = 4;     // 0-based
  bytes chunk_data = 5;       // encrypted chunk
  Sha256Hash chunk_hash = 6;  // SHA-256 of raw (pre-encrypt) chunk
  Sha256Hash file_hash = 7;   // SHA-256 of entire raw file
}

message MediaUploadResponse {
  string file_id = 1;
  uint32 chunk_index = 2;
  UploadStatus status = 3;
  repeated uint32 missing_chunks = 4; // for resume
}

enum UploadStatus {
  UPLOAD_OK = 0;
  UPLOAD_CHUNK_MISMATCH = 1;
  UPLOAD_COMPLETE = 2;       // last chunk assembled server-side
  UPLOAD_HASH_MISMATCH = 3;  // file_hash doesn't match assembled file
}
```

**Client upload logic:**

```rust
// lumina-core/src/media/upload.rs
use futures::stream::{self, StreamExt};
use sha2::{Sha256, Digest};
use std::path::PathBuf;

pub struct ChunkedUploader {
    client: MediaClient, // HTTP/2 client to MinIO gateway
    chunk_size: usize,   // 5 * 1024 * 1024
    max_concurrent: usize, // 3-5 parallel
}

impl ChunkedUploader {
    pub async fn upload_file(
        &self,
        file_path: PathBuf,
        file_id: &str,
        progress: impl Fn(u64, u64), // current_bytes, total_bytes
    ) -> Result<(), UploadError> {
        let file = tokio::fs::read(&file_path).await?;
        let file_size = file.len();
        let num_chunks = (file_size as f64 / self.chunk_size as f64).ceil() as usize;

        // Pre-compute SHA-256
        let file_hash = Sha256::digest(&file);

        // Encrypt entire file with XChaCha20-Poly1305
        let (encrypted, media_key, nonce) = self.encrypt_file(&file)?;

        // Split into encrypted chunks
        let chunks: Vec<Vec<u8>> = encrypted
            .chunks(self.chunk_size)
            .map(|c| c.to_vec())
            .collect();

        // Upload chunks in parallel
        let uploaded: AtomicU64 = AtomicU64::new(0);
        stream::iter(chunks.into_iter().enumerate())
            .map(|(i, chunk)| {
                let client = &self.client;
                let progress = &progress;
                let uploaded = &uploaded;
                async move {
                    client
                        .upload_chunk(UploadChunkRequest {
                            file_id: file_id.to_string(),
                            chunk_index: i as u32,
                            chunk_data: chunk,
                            chunk_hash: Sha256::digest(&file[i * self.chunk_size..])
                                .to_vec(),
                            file_hash: file_hash.to_vec(),
                        })
                        .await?;
                    let done = uploaded.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    progress(done, file_size as u64);
                    Ok::<_, UploadError>(())
                }
            })
            .buffer_unordered(self.max_concurrent)
            .collect::<Vec<_>>()
            .await;

        Ok(())
    }

    fn encrypt_file(
        &self,
        data: &[u8],
    ) -> Result<(Vec<u8>, [u8; 32], [u8; 24]), UploadError> {
        let key = random_32_bytes();
        let nonce = random_24_bytes();
        let encrypted = xchacha20_poly1305_encrypt(&key, &nonce, data);
        Ok((encrypted, key, nonce))
    }
}

// Resume support: client stores upload state
pub struct UploadState {
    pub file_id: String,
    pub total_chunks: u32,
    pub uploaded_chunks: Vec<u32>,
    pub media_key: [u8; 32],
    pub nonce: [u8; 24],
    pub file_hash: [u8; 32],
    // Stored in SQLite `uploads` table
}
```

### 3.2 Streaming Download

```rust
// lumina-core/src/media/download.rs
use reqwest::Client;

pub struct StreamingDownloader {
    client: Client,
    buffer_duration: Duration, // 5 seconds before play
}

impl StreamingDownloader {
    /// Stream-decrypt an encrypted file with range support
    pub async fn stream_file(
        &self,
        url: &str,
        media_key: &[u8; 32],
        nonce: &[u8; 24],
        offset: u64,          // byte offset (for seek)
        length: Option<u64>,  // bytes to read
    ) -> impl Stream<Item = Result<Vec<u8>, DownloadError>> {
        let range_start = offset;
        let range_end = length.map(|l| offset + l - 1);

        let response = match range_end {
            Some(end) => self
                .client
                .get(url)
                .header("Range", format!("bytes={}-{}", range_start, end))
                .send()
                .await?,
            None => self
                .client
                .get(url)
                .header("Range", format!("bytes={}-", range_start))
                .send()
                .await?,
        };

        // Chunked decryption: each chunk is 64 KB
        const CHUNK: usize = 65536;
        let key = *media_key;
        let base_nonce = *nonce;

        response
            .bytes_stream()
            .chunks(CHUNK)
            .map(move |chunk| {
                let chunk = chunk?;
                let block_index = offset / CHUNK as u64;
                let decrypted = xchacha20_poly1305_decrypt_offset(
                    &key,
                    &base_nonce,
                    &chunk,
                    block_index,
                )?;
                Ok(decrypted)
            })
    }

    /// Seek support: files are stored as encrypted blocks of 64 KB
    /// Each block has its own Poly1305 tag → fast random access
    pub fn seek_to(&self, file_size: u64, position: Duration) -> u64 {
        // Opus at 32 Kbps: ~4 KB/s
        let bytes_per_sec = 4000; // 32 Kbps
        let byte_offset = (position.as_secs_f64() * bytes_per_sec as f64) as u64;
        byte_offset.min(file_size)
    }
}
```

### 3.3 Thumbnails & Previews

All thumbnail generation happens **client-side** (privacy-preserving, E2EE-compatible):

| Media Type | Thumbnail | Method | Size |
|---|---|---|---|
| Image (JPEG/PNG/WebP) | Downscaled WebP | `libvips` or platform API | 256×256, ~10 KB |
| Video (MP4/WebM) | 1st frame poster | `ffmpeg` frame grab | 320×240, ~15 KB |
| PDF | 1st page render | `pdfium` or platform | 320×240, ~20 KB |
| Voice message | Waveform peaks | 80 `u8` values | 80 bytes |

```
Upload flow with thumbnail:
  User picks image
    │
    ├── Generate thumbnail (256×256 WebP) on client
    │     lumina-core: ImageProcessor::thumbnail()
    │
    ├── Encrypt thumbnail with separate thumb_key
    │     (derived from media_key via HKDF)
    │
    ├── Upload encrypted thumbnail to MinIO
    │     path: /media/thumb/{file_id}.enc
    │
    └── Send in message envelope:
          MediaMessage {
            media_key_id: "img:msg:<id>"
            thumbnail_key_id: "thumb:msg:<id>"
            ...
          }

Display flow:
  Load conversation
    │
    ├── Decrypt thumbnail_key from envelope
    ├── Download thumbnail from CDN
    ├── Decrypt thumbnail
    └── Show in gallery grid (blurred until full download)
```

### 3.4 Media Gallery

```
SQLite schema (conversation-level gallery):

CREATE TABLE media_gallery_cache (
    message_id    TEXT PRIMARY KEY,
    conversation_id TEXT NOT NULL,
    sender_id     TEXT NOT NULL,
    media_type    INTEGER NOT NULL,  -- 0=image, 1=video, 2=file, 3=voice
    file_id       TEXT NOT NULL,
    thumbnail_id  TEXT,
    file_size     INTEGER NOT NULL,
    mime_type     TEXT NOT NULL,
    timestamp     INTEGER NOT NULL,  -- unix ms
    has_thumbnail INTEGER DEFAULT 0,
    is_expiring   INTEGER DEFAULT 0,
    expires_at    INTEGER            -- for disappearing messages
);

CREATE INDEX idx_gallery_conversation
    ON media_gallery_cache(conversation_id, media_type, timestamp);

UI features:
  ├── Gallery tab in conversation
  ├── Filter chips: All | Images | Videos | Files | Voice
  ├── Search by date range (not content — E2EE)
  ├── Sort: newest first
  └── Pinch to zoom (images/videos)
```

### 3.5 Disappearing Messages (Phase 3)

```
Message lifecycle with timer:

  Send with timer set:
    "self-destruct in 7 days"
      │
      ├── message.expires_at = now + 7d
      ├── media file → MinIO with expires_at metadata
      │     (MinIO lifecycle policy: auto-delete at expires_at)
      └── Client stores in SQLite with timer

  Timer tick (client-side, every 60s):
    SQLite: DELETE FROM messages WHERE timer_expires_at < now()
           AND timer_started_at IS NOT NULL

  After delete:
    ├── Send proof of deletion (signed deletion cert)
    │     message: { type: TIMER_EXPIRED, msg_id, signature }
    │     signature: Ed25519(device_private_key, msg_id + expires_at)
    │
    └── Other participants:
          Client verifies signature
          Deletes from local SQLite
          Sends back ack (signed receipt)

  Server:
    ├── Deletes media from MinIO (auto-expire)
    ├── Removes message envelope from message_queue
    └── Proof of deletion cert stored in audit log (not readable)
```

---

## 4. Screen Sharing (Phase 2)

### 4.1 Platform Implementation

| Platform | API | Notes |
|---|---|---|
| **Web** | `navigator.mediaDevices.getDisplayMedia()` | Built-in, captures window/tab/screen |
| **iOS** | ReplayKit 2 (Broadcast Upload Extension) | Separate process, needs extension target |
| **Android** | `MediaProjectionManager` | Foreground service, user consent dialog |
| **Desktop (Tauri)** | `tauri::api::window::start_dragging()` + | Custom capture via `screenshots` crate |
| | `screen_capture::ScreenCapture` (Rust) | Or pipe to WebRTC via virtual camera |

**Tauri screen capture (Rust):**

```rust
// lumina-client/desktop/src/media/screen_capture.rs
use screenshots::Screen;
use std::sync::Arc;
use tokio::sync::mpsc;

pub struct ScreenCapture {
    screen: Screen,
    frame_rate: u8,      // 5-15 fps
    quality: u8,          // 0-100
    resolution: (u32, u32), // scaled output
}

impl ScreenCapture {
    pub fn new(
        display_index: usize,
        resolution: (u32, u32),
        frame_rate: u8,
    ) -> Result<Self, CaptureError> {
        let screens = Screen::all()?;
        let screen = screens
            .get(display_index)
            .ok_or(CaptureError::NoSuchDisplay)?;
        Ok(Self { screen, frame_rate, quality: 85, resolution })
    }

    pub async fn start_capture(
        &self,
        frame_sender: mpsc::Sender<Vec<u8>>,
    ) -> Result<(), CaptureError> {
        let interval = Duration::from_millis(1000 / self.frame_rate as u64);
        loop {
            let start = Instant::now();
            let image = self.screen.capture()?;
            let rgba = image.rgba();

            // Scale to target resolution
            let scaled = Self::scale_nearest(
                &rgba,
                image.width(),
                image.height(),
                self.resolution.0,
                self.resolution.1,
            );

            // Encode as VP8/VP9 via WebRTC encoder
            if frame_sender.send(scaled).await.is_err() {
                break; // receiver dropped
            }

            // Frame rate limiting
            let elapsed = start.elapsed();
            if elapsed < interval {
                tokio::time::sleep(interval - elapsed).await;
            }
        }
        Ok(())
    }

    fn scale_nearest(
        src: &[u8],
        src_w: u32,
        src_h: u32,
        dst_w: u32,
        dst_h: u32,
    ) -> Vec<u8> {
        // Nearest-neighbor scaling for screen content
        let mut dst = vec![0u8; (dst_w * dst_h * 4) as usize];
        for y in 0..dst_h {
            for x in 0..dst_w {
                let sx = (x * src_w) / dst_w;
                let sy = (y * src_h) / dst_h;
                let si = ((sy * src_w + sx) * 4) as usize;
                let di = ((y * dst_w + x) * 4) as usize;
                dst[di..di + 4].copy_from_slice(&src[si..si + 4]);
            }
        }
        dst
    }
}
```

### 4.2 E2EE

Screen sharing uses the **same Insertable Streams pipeline** as video calls.

| Aspect | Decision |
|---|---|
| **Key** | Same call key (shared with video in same call) |
| **Encryption** | AES-GCM per frame (Insertable Streams) |
| **Quality** | Adaptive: 360p→720p→1080p based on bandwidth |
| **Frame rate** | 15 fps (static content), 5 fps (low bandwidth) |
| **Codec** | VP8 (screen optimized via `screencast` mode) |

**VP8 screencast mode (WebRTC):**

```javascript
// Optimize RTCPeerConnection for screen sharing
const pc = new RTCPeerConnection({
  iceServers: turnCredentials,
  encodedInsertableStreams: true,   // API for stream insertion
});

const screenStream = await navigator.mediaDevices.getDisplayMedia({
  video: {
    // VP8 screencast optimization
    codec: 'vp8',
    width: { ideal: 1920 },
    height: { ideal: 1080 },
    frameRate: { ideal: 15 },
    // CPU optimizations for screen content
    'x-google-max-bitrate': 3000000,
    'x-google-min-bitrate': 500000,
    'x-google-start-bitrate': 2000000,
  },
  audio: true, // capture system audio
});

// Apply Insertable Streams encryption
const crypto = new LuminaCallCrypto(key, salt);
const encryptedTrack = crypto.setupLocalStream(screenStream);

pc.addTrack(encryptedTrack, screenStream);
```

### 4.3 Performance

```yaml
Screen share performance targets:
  Resolution: 1080p (1920 × 1080) target
  Frame rate: 15 fps (interactive), 5 fps (low bandwidth)
  Bandwidth:
    - Static content (presentation): 500 Kbps → 1 Mbps
    - Dynamic content (video/slides): 1 Mbps → 3 Mbps
  Encoding delay: < 50ms (per frame)
  Decoding delay: < 30ms (per frame)
  CPU usage: < 10% (modern CPU), < 20% (mobile)

Optimizations:
  - Skip identical frames (no changes → don't encode)
  - Delta compression: only send changed regions
  - VP8 temporal layer 2: keep base layer at 5 fps always
```

---

## 5. Real-Time Optimizations

### 5.1 WebTransport Optimization

```
QUIC Stream Priorities:

Stream 0: Control (signaling, presence)      ──► Highest priority
Stream 1: Urgent messages (mentions, replies) ──►
Stream 2: Sync (normal messages, queues)       ──►
Stream 3: Media metadata                       ──►
Stream 4: Call signaling                        ──►
Stream 5: File transfers                         ──► Lowest

QUIC Datagrams (unreliable, no retransmit):
  ─── Typing indicators (fire and forget)
  ─── Read receipts (analytics, no retransmit needed)
  ─── Audio level indicators (active speaker)
```

```rust
// lumina-core/src/proto/priority.rs
use quinn::SendStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPriority {
    Control = 0,
    Urgent = 1,
    Sync = 2,
    MediaMeta = 3,
    Call = 4,
    File = 5,
}

impl StreamPriority {
    /// QUIC stream priority (lower = higher priority)
    pub fn as_urgency(&self) -> i32 {
        match self {
            Self::Control => 0,
            Self::Urgent => 1,
            Self::Sync => 2,
            Self::MediaMeta => 3,
            Self::Call => 4,
            Self::File => 5,
        }
    }
}

/// Set QUIC stream priority on a send stream
pub fn set_stream_priority(
    send: &mut SendStream,
    priority: StreamPriority,
) {
    // quinn Native CUBIC + H3 priority system
    send.set_priority(priority.as_urgency())
        .expect("priority should be valid");
}
```

**Connection migration:**

```rust
// lumina-core/src/net/connection_migration.rs
use quinn::Connection;

pub struct ConnectionMigrator {
    connection: Connection,
    last_good_path: Option<SocketAddr>,
    paths: Vec<SocketAddr>, // Known local and remote paths
}

impl ConnectionMigrator {
    /// Called on path degradation detection
    pub async fn on_path_degraded(
        &mut self,
        current_remote: SocketAddr,
    ) {
        // Try alternative path
        for path in &self.paths {
            if *path != current_remote {
                // QUIC connection migration
                // quinn handles this automatically via path validation
                // We just ensure data flows to the new path
                match self.connection.migrate(*path).await {
                    Ok(()) => {
                        self.last_good_path = Some(*path);
                        return;
                    }
                    Err(_) => continue,
                }
            }
        }
    }

    /// Detect WiFi → Cellular transition (platform-specific callback)
    pub fn on_network_changed(&mut self, new_local_addr: SocketAddr) {
        // Platform notifies: iOS NWPathMonitor, Android ConnectivityManager
        self.connection
            .set_local_address(new_local_addr)
            .ok();
    }
}
```

**Flow control backpressure:**

```rust
// Server-side: per-stream flow control
// Each stream has a receive window of 256 KB
// If client sends faster than server can process:
//   → quinn stops reading → TCP-style backpressure
//   → Client sees send() return Poll::Pending
//   → Client applies per-stream backpressure logic

pub struct FlowControlStrategy {
    max_buffered_per_stream: usize, // 256 KB
    active_streams: HashMap<u64, StreamState>,
}

impl FlowControlStrategy {
    pub fn on_stream_data(
        &mut self,
        stream_id: u64,
        data_len: usize,
    ) -> FlowAction {
        let state = self.active_streams
            .entry(stream_id)
            .or_insert_with(|| StreamState {
                total_buffered: 0,
                last_action: Instant::now(),
            });

        state.total_buffered += data_len;

        if state.total_buffered > self.max_buffered_per_stream {
            // Apply backpressure: stop reading this stream
            FlowAction::Pause(stream_id)
        } else {
            FlowAction::Continue
        }
    }
}
```

### 5.2 Push Optimization

```yaml
Push strategies per platform:

iOS:
  - VoIP push (PushKit) for calls — always delivered
  - Silent push (content-available: 1) for sync
  - Rich push (UNNotificationServiceExtension) for message text
  - Coalescing: 3+ messages from same chat → 1 push "3 new messages"

Android:
  - FCM high priority for calls
  - FCM normal priority for messages
  - Collapse key per conversation_id
  - TTL: 0 for calls (deliver or timeout), 28d for messages
  - Notification channels: Calls > Mentions > Messages

Desktop (Tauri):
  - WebSocket-based (always connected)
  - System notification (Tray API or native toasts)
  - Focus mode: no notifications when active in app

Web (WASM):
  - Service Worker push (when tab not focused)
  - No push when tab in focus (WebSocket live)
  - Notification API for system toasts
```

**Coalescing logic (server-side):**

```rust
// lumina-server/src/push/coalesce.rs
use std::collections::HashMap;
use std::time::{Duration, Instant};

pub struct PushCoalescer {
    window: Duration, // 2 seconds
    pending: HashMap<String, CoalescedPush>,
}

struct CoalescedPush {
    device_id: String,
    conversation_ids: Vec<String>,
    message_count: u32,
    first_message_at: Instant,
    has_call: bool,
    has_mention: bool,
}

impl PushCoalescer {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            pending: HashMap::new(),
        }
    }

    pub fn on_message(
        &mut self,
        device_id: &str,
        conversation_id: &str,
        is_mention: bool,
    ) -> Option<PushPayload> {
        let entry = self.pending
            .entry(device_id.to_string())
            .or_insert_with(|| CoalescedPush {
                device_id: device_id.to_string(),
                conversation_ids: Vec::new(),
                message_count: 0,
                first_message_at: Instant::now(),
                has_call: false,
                has_mention: false,
            });

        if !entry.conversation_ids.contains(&conversation_id.to_string()) {
            entry.conversation_ids.push(conversation_id.to_string());
        }
        entry.message_count += 1;
        entry.has_mention |= is_mention;

        if entry.first_message_at.elapsed() >= self.window {
            Some(self.flush(device_id))
        } else {
            None
        }
    }

    pub fn on_call(&mut self, device_id: &str) -> PushPayload {
        // Calls bypass coalescing — immediate delivery
        PushPayload {
            device_id: device_id.to_string(),
            kind: PushKind::IncomingCall,
            ..Default::default()
        }
    }

    fn flush(&mut self, device_id: &str) -> PushPayload {
        let entry = self.pending.remove(device_id).unwrap();
        let (priority, kind) = if entry.has_call {
            (0, PushKind::IncomingCall)
        } else if entry.has_mention {
            (1, PushKind::Mention(entry.conversation_ids.clone()))
        } else {
            (2, PushKind::Messages(entry.conversation_ids, entry.message_count))
        };

        PushPayload {
            device_id: entry.device_id,
            priority,
            kind,
        }
    }
}
```

### 5.3 Battery Optimization (Mobile)

```yaml
Battery optimization strategies:

Connection:
  - WebTransport keepalive: 30s normal, 60s when battery < 20%
  - Screen off → disconnect WebTransport after 5 min
  - Rely on push-only when app backgrounded
  - Reconnect: exponential backoff (1s → 2s → 4s → ... → 60s)

Background sync:
  - iOS: BGTaskScheduler (fetchInterval = 15 min minimum)
  - Android: WorkManager (PeriodicWorkRequest, 15 min minimum)
  - Desktop: WebSocket always connected (no battery concern)
  - Web: Service Worker sync in background

Batch operations:
  - Sync: fetch up to 100 messages in one batch
  - Decrypt: batch-decrypt using single memory allocation
  - Decode: batch-decode Protobuf messages
  - Write: single SQLite transaction for batch

Media download:
  - Download only on unmetered WiFi (user-configurable toggle)
  - Auto-download images on WiFi only
  - Voice messages: always auto-download (small, typically < 5 MB)
  - Videos: never auto-download (tap to download)
```

```rust
// lumina-core/src/battery.rs
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum PowerState {
    Charging,
    Battery(u8), // percentage 0-100
}

pub struct BatteryAwareConfig {
    power_state: PowerState,
}

impl BatteryAwareConfig {
    pub fn from_system() -> Self {
        // Platform-specific battery query
        // iOS: UIDevice.current.batteryLevel
        // Android: BatteryManager
        Self {
            power_state: PowerState::Battery(75), // default
        }
    }

    pub fn keepalive_interval(&self) -> Duration {
        match self.power_state {
            PowerState::Charging => Duration::from_secs(30),
            PowerState::Battery(pct) if pct > 20 => Duration::from_secs(45),
            PowerState::Battery(_) => Duration::from_secs(60),
        }
    }

    pub fn max_concurrent_uploads(&self) -> usize {
        match self.power_state {
            PowerState::Charging => 5,
            PowerState::Battery(pct) if pct > 50 => 3,
            PowerState::Battery(_) => 1,
        }
    }

    pub fn sync_batch_size(&self) -> usize {
        match self.power_state {
            PowerState::Charging => 100,
            PowerState::Battery(_) => 50,
        }
    }
}
```

### 5.4 Network Adaptation

```rust
// lumina-core/src/net/adaptation.rs

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum NetworkQuality {
    Excellent,  // WiFi / 5G
    Good,       // 4G
    Fair,       // 3G / weak WiFi
    Poor,       // 2G / high packet loss
    Offline,    // No connectivity
}

#[derive(Debug, Clone, Copy)]
pub enum ConnectionType {
    Wifi,
    Cellular,
    MeteredCellular,
    Ethernet,
    Unknown,
}

pub struct NetworkAwareConfig {
    quality: NetworkQuality,
    connection_type: ConnectionType,
    is_roaming: bool,
}

impl NetworkAwareConfig {
    pub fn new(quality: NetworkQuality, connection_type: ConnectionType) -> Self {
        Self {
            quality,
            connection_type,
            is_roaming: false,
        }
    }

    /// Should we use padding at all?
    pub fn padding_size(&self) -> usize {
        match self.quality {
            NetworkQuality::Excellent | NetworkQuality::Good => 256, // standard
            NetworkQuality::Fair => 128,  // reduced
            NetworkQuality::Poor => 0,    // no padding (save bandwidth)
            NetworkQuality::Offline => 0,
        }
    }

    /// Should we auto-download media?
    pub fn auto_download_media(&self) -> bool {
        match (self.quality, self.connection_type) {
            // Always on unmetered
            (_, ConnectionType::Wifi) => true,
            (_, ConnectionType::Ethernet) => true,
            // Only if good/excellent on cellular
            (NetworkQuality::Excellent, ConnectionType::Cellular) => true,
            (NetworkQuality::Good, ConnectionType::Cellular) => true,
            // Never on metered/roaming
            (_, ConnectionType::MeteredCellular) => false,
            _ => false,
        }
    }

    /// Should we sync offline messages now?
    pub fn should_sync(&self) -> bool {
        !matches!(self.quality, NetworkQuality::Offline)
            && !self.is_roaming
    }

    pub fn set_roaming(&mut self, roaming: bool) {
        self.is_roaming = roaming;
    }
}
```

---

## 6. CDN & Media Delivery

### 6.1 CDN Architecture

```
Client                         CloudFlare                     Origin (Hetzner)
  │                               │                               │
  │── GET /media/{path}.enc ─────►│                               │
  │                               │── Cache HIT? ───────────────►│
  │                               │◄── 304 Not Modified ─────────│
  │◄── 200 OK (cached) ─────────│                               │
  │                               │                               │
  │                               │── Cache MISS ────────────────►│
  │                               │◄── 200 + body ───────────────│
  │◄── 200 OK (cached for 1y) ───│                               │

Presigned URL flow:
  Client requests upload URL from server
    │
    ├── Server generates presigned URL:
    │     PUT /media/{bucket}/{file_id}.enc
    │     ?X-Amz-Algorithm=AWS4-HMAC-SHA256
    │     &X-Amz-Credential=...
    │     &X-Amz-SignedHeaders=host%3Bx-amz-content-sha256
    │     &X-Amz-Expires=3600
    │     &X-Amz-Signature=...
    │
    ├── TTL: 1 hour (configurable)
    └── Client uploads directly to CloudFlare → forwarded to MinIO
```

**CloudFlare configuration:**

```hcl
# terraform/cloudflare/worker-rules.tf
resource "cloudflare_zone_settings_override" "lumina" {
  zone_id = cloudflare_zone.lumina.id

  settings {
    # Cache everything for 1 year
    browser_cache_ttl = 31536000
    edge_cache_ttl    = 31536000

    # Always online
    always_online = "on"

    # Argo smart routing
    argo_smart_routing = true

    # Polish disabled (E2EE — can't recompress)
    polish = "lossless"

    # Hotlink protection
    hotlink_protection = "on"
  }
}

# Cache rule: cache all media
resource "cloudflare_cache_rules" "media" {
  zone_id  = cloudflare_zone.lumina.id

  criteria {
    request_uri = wildcard("*/media/*")
  }

  actions {
    cache_level     = "cache_everything"
    edge_ttl {
      default = 31536000
    }
    bypass_cache_by_device_type = false
    respect_origin_headers      = false
  }
}
```

### 6.2 CDN Security

```yaml
Security considerations:

Cache invalidation:
  - Media is immutable (encrypted with random key per upload)
  - Same file hash → same file_id → same CDN key
  - On message deletion: revoke presigned URLs only
  - CDN cache NOT purged (can't decrypt anyway)
  - CDN cache TTL = 1 year → files eventually expire

Presigned URLs:
  - TTL: 1 hour (download), also 1 hour (upload)
  - Signed with HMAC-SHA256 using per-bucket secret
  - URL contains: expiry, user_id, file_id, bucket, signature
  - Server validates signature + expiry + permission before redirect

Serving:
  - CDN URL: https://media.lumina.chat/{bucket}/{file_id}.enc
  - Origin shield: CloudFlare → MinIO Gateway (behind Caddy)
  - All requests authenticated via presigned URL
  - No public bucket listing

Deduplication (already decided):
  - SHA-256 hash → same file_id for identical content
  - Presigned URL allows download if user has access to message
  - CDN: identical content has same URL → already cached
```

### 6.3 Multi-Region Strategy

```yaml
Phase 1 (Hetzner only):
  - Single region: Helsinki (or Nuremberg)
  - MinIO on same server
  - CloudFlare CDN for global caching

Phase 2 (Multi-region):
  - Two Hetzner regions + OVH US
  - MinIO replication via bucket mirroring:
      eu-central → us-east → ap-southeast
  - CloudFlare Argo smart routing: route to nearest origin
  - Geo-distributed presigned URLs: region.lumina.chat

Storage costs (est):
  - 10 TB media storage: €250/mo (Hetzner Volume)
  - CDN bandwidth: 30 TB/mo: €0 (CloudFlare Pro, included)
  - MinIO replication bandwidth: ~€50/mo

Phase 3 (CloudFlare R2):
  - S3-compatible, zero egress fees
  - Built-in geo-distribution
  - Migration: add R2 as replication target → switch primary
```

### 6.4 Bandwidth Saving

```yaml
Bandwidth optimization strategies:

Lazy loading:
  - Gallery: thumbnails loaded first (blurred preview)
  - Full image loaded only on tap
  - Video: poster frame shown; video loaded on tap
  - Voice: waveform shown; audio loaded on tap play

Thumbnail-first pipeline:
  1. Load conversation → fetch all thumbnail metadata
  2. Decrypt thumbs (fast: 10 KB each) → show in gallery
  3. User taps → fetch full media → decrypt → show
  4. Cache full media locally (SQLite blob / file system)

Preloading:
  - Preload next 3 media items in scroll direction
  - Stop preload when entering gallery (clear cache)
  - WiFi: preload full quality
  - Cellular: preload thumbnail only

Compression note:
  - E2EE prevents server-side compression
  - All compression is client-side before encryption
  - Images: compress to JPEG 80% quality / WebP lossy
  - Videos: re-encode to VP9 (phase 2) / AV1 (phase 3)
  - User controls: "Send as compressed" vs "Send as original"
```

---

## 7. Real-Time Features (Phase 3)

### 7.1 Reactions

```protobuf
message ReactionMessage {
  string target_message_id = 1;
  string emoji = 2;         // Unicode emoji, e.g. "👍"
  ReactionAction action = 3;
}

enum ReactionAction {
  REACTION_ADD = 0;
  REACTION_REMOVE = 1;
}

// Stored in conversation message table
// message_type = 4 (system message type for reactions)
// Encrypted as regular E2EE message
```

**UI behavior:**
```
Long-press on message → show emoji picker strip
  ├── Quick reacts: [👍 ❤️ 😂 😮 😢 🙏]
  ├── Full picker: [Search / categories / custom]
  └── Already-reacted: tap to remove

Reaction display below message:
  ┌──────────────────────────────┐
  │ Message text                 │
  │                              │
  │ [👍 3] [❤️ 1] [😂 5]        │
  │   Alice, Bob, Charlie +1     │
  └──────────────────────────────┘

Tap reaction bubble:
  ┌── Shows who reacted ──┐
  │ 👍 3 reactions        │
  │ ├── Alice              │
  │ ├── Bob                │
  │ └── You                │
  └────────────────────────┘
```

### 7.2 Mentions (@username)

```protobuf
message TextMessage {
  string text = 1;
  repeated Mention mentions = 2; // metadata
  // text is encrypted as usual
  // mentions are encrypted within the same payload
}

message Mention {
  string user_id = 1;
  uint32 offset = 2;    // byte offset in encrypted text
  uint32 length = 3;    // byte length
}

// On send:
// 1. Encrypt text body as usual
// 2. Encrypt mention metadata within same envelope
// 3. Message flag: has_mentions = true (plaintext flag, visible to server)
// 4. Server: if has_mentions, mark push as priority 1
// 5. Client: on decrypt, detect @username → highlight in UI
```

### 7.3 Reply

```protobuf
message ReplyMessage {
  string reply_to_message_id = 1;
  string reply_to_sender_id = 2;
  string reply_to_sender_username = 3; // E2EE-encrypted
  bytes quoted_preview = 4;           // Encrypted preview of quoted text
  EncryptedContent content = 5;       // Actual reply text
}

// UI:
// ┌─ Quoted message ─────────────┐
// │ Alice                         │
// │ Original message preview      │
// └───────────────────────────────┘
// Reply text here...
```

### 7.4 Forward

```protobuf
message ForwardMessage {
  string original_message_id = 1;
  string original_conversation_id = 2;
  string original_sender_id = 3;
  // Re-encrypted content for new recipient
  EncryptedContent forwarded_content = 4;
}

// UI:
// ┌─ Forwarded ──────────────────┐
// │ From: Alice                   │
// │ Original message content      │
// └───────────────────────────────┘
```

### 7.5 Edit Message

```protobuf
message EditMessage {
  string edit_message_id = 1;
  string new_encrypted_text = 2;      // Re-encrypted with current DR key
  string edit_signature = 3;          // Ed25519(old_msg_id + new_text_hash)
  EditHistoryPolicy history = 4;
}

enum EditHistoryPolicy {
  EDIT_HISTORY_KEEP = 0;    // Show "edited" indicator, old version accessible
  EDIT_HISTORY_HIDE = 1;    // Show "edited" only, no history
  // No option to hide "edited" entirely (accountability)
}

// Server:
// 1. Store edited version alongside original
// 2. Send new envelope to all participants
// 3. Participants decrypt and verify edit_signature
// 4. Update local SQLite: mark message as edited
```

### 7.6 Polls

```protobuf
message PollMessage {
  string poll_id = 1;
  string question_encrypted = 2;      // AES-GCM encrypted question
  repeated PollOption options_encrypted = 3; // Each encrypted
  PollConfig config = 4;
  bool is_anonymous = 5;              // Anonymize voter identities locally
}

message PollOption {
  string option_id = 1;
  string text_encrypted = 2;
}

message PollVote {
  string poll_id = 1;
  string option_id = 2;
  bytes vote_proof = 3; // Zero-knowledge proof (optional Phase 3.5)
}

message PollConfig {
  bool multi_choice = 1;      // Allow multiple selections
  bool add_options = 2;       // Allow participants to add options
  uint32 expiration_hours = 3; // Auto-close poll
  bool show_results_live = 4; // Or hide until poll closes
}

// Processing:
// 1. Poll creator encrypts question + options
// 2. Each vote is encrypted with per-user random nonce
//     (so tally mechanics are client-side only)
// 3. Server stores encrypted votes (blind to content)
// 4. Clients tally locally by decrypting all votes
// 5. Anonymous mode: votes shuffled before sending
```

---

## 8. Performance & Testing

### 8.1 Media Benchmarks

| Operation | Target Throughput | Notes |
|---|---|---|
| **XChaCha20-Poly1305 encrypt** | > 2 GB/s per core | Modern CPU (AES-NI) |
| **XChaCha20-Poly1305 decrypt** | > 2 GB/s per core | Same |
| **Opus encode (48 kHz → 32 Kbps)** | < 1ms per 20ms frame | Real-time |
| **Opus decode** | < 0.5ms per 20ms frame | Real-time |
| **VP8 encode (720p, 30 fps)** | < 15ms per frame | Software |
| **VP9 encode (720p, 30 fps)** | < 25ms per frame | Software |
| **H.264 encode (720p, 30 fps)** | < 5ms per frame | Hardware (VideoToolbox / MediaCodec) |
| **Insertable Streams encrypt (720p)** | < 2ms per frame | AES-GCM HW accel |

**Call latency budget (1:1 P2P):**

```
┌───────────────────────────────────────────────────────┐
│  Total budget: < 200ms (good), < 400ms (acceptable)   │
│                                                       │
│  Capture ──► Encode ──► Encrypt ──► Send             │
│   10ms        15ms         2ms        5ms             │
│                                                       │
│  ── Network RTT (~50ms) ──                            │
│                                                       │
│  Recv ──► Decrypt ──► Decode ──► Render              │
│   5ms        2ms         15ms        10ms             │
│                                                       │
│  Total: 114ms (good)                                  │
│  Budget for jitter buffer: 86ms                       │
│  Total jitter buffer: 100ms                           │
│  End-to-end: 214ms (acceptable)                       │
└───────────────────────────────────────────────────────┘
```

**Group call latency (SFU, 8 participants, 720p video of active speaker):**

```
┌──────────────────────────────────────────────────────┐
│  Total budget: < 500ms (good), < 800ms (acceptable)  │
│                                                      │
│  Sender: 10 + 15 + 2 + 5 = 32ms                     │
│  Network to SFU: 25ms                                │
│  SFU forwarding: 2ms                                 │
│  Network to receiver: 25ms                           │
│  Receiver: 5 + 2 + 15 + 10 = 32ms                   │
│                                                      │
│  Total base: 121ms                                   │
│  Jitter buffer: 150ms                                │
│  End-to-end: 271ms (good)                            │
└──────────────────────────────────────────────────────┘
```

### 8.2 Load Testing

```yaml
Load testing targets (Phase 2):

Single server:
  - 1000 concurrent SFU WebRTC transports
  - 100 concurrent active calls (mix of 1:1 and group)
  - 8 participants max per group call
  - Bandwidth: 1 Gbps aggregate

Metrics to monitor:
  - Max concurrent transports (before OOM)
  - CPU per 100 transports
  - Memory per transport (mediasoup)
  - Packet loss introduced by SFU
  - Jitter introduced by SFU

Test harness:
  - k6 (Grafana k6) with WebRTC extension
  - Custom Rust test client (lumina-load-test)
  - Each virtual user = 1 WebTransport + 1 WebRTC connection
  - Metrics exported to Prometheus

scenarios:
  call_setup:
    executor: ramping-vus
    start_vus: 0
    stages:
      - duration: 60s
        target: 1000  # ramp up to 1000 concurrent setups
    graceful-stop: 30s

  group_calls:
    executor: per-vu-iterations
    vus: 100
    iterations: 10
    max_duration: 10m
    # each VU creates 1 group call with 8 participants
    # total: 100 calls × 8 = 800 participants
```

### 8.3 Quality Metrics

```yaml
Automatic quality collection via WebRTC Stats API:

Audio quality:
  - MOS (Mean Opinion Score): > 4.0 (good), > 3.5 (acceptable)
  - Objective MOS from P.862 (PESQ) or POLQA
  - Implementation: libpesq or custom NN-based estimator
  - Track: audioLevel, totalAudioEnergy, totalSamplesDuration

Video quality:
  - PSNR: > 35 dB (good), > 30 dB (acceptable)
  - SSIM: > 0.9 (good), > 0.8 (acceptable)
  - VMAF: > 80 (good), > 60 (acceptable)
  - Implementation: ffmpeg quality metrics or native compute

WebRTC stats collection (all platforms):
  - RTCInboundRtpStreamStats:
      packetsReceived, packetsLost, jitter, roundTripTime
  - RTCOutboundRtpStreamStats:
      packetsSent, retransmittedPacketsSent, targetBitrate
  - RTCIceCandidatePairStats:
      availableOutgoingBitrate, currentRoundTripTime
  - RTCPeerConnectionStats:
      dataChannelsOpened, dataChannelsClosed

Reporting:
  - Stats collected every 60s during call
  - Aggregated per call, reported to server
  - Stored in PostgreSQL (call_quality_stats table)
  - Alerting: P95 packet loss > 5% → investigate
```

```rust
// lumina-core/src/media/quality.rs
pub struct CallQualityReport {
    pub call_id: String,
    pub participant_id: String,
    pub timestamp: i64, // unix ms

    // Network
    pub avg_rtt_ms: f64,
    pub max_rtt_ms: f64,
    pub packet_loss_pct: f64,
    pub jitter_ms: f64,

    // Audio
    pub audio_codec: String,     // "opus"
    pub audio_bitrate: u32,
    pub audio_packets_lost: u64,
    pub audio_mos_estimate: f32, // objective or heuristic

    // Video (if applicable)
    pub video_codec: String,     // "VP8" | "VP9"
    pub video_width: u32,
    pub video_height: u32,
    pub video_framerate: f64,
    pub video_bitrate: u32,
    pub video_packets_lost: u64,
    pub video_nack_count: u64,
    pub video_pli_count: u64,
    pub video_fir_count: u64,
    pub video_encode_ms: f64,   // avg encode time
    pub video_decode_ms: f64,   // avg decode time
    pub video_psnr: Option<f32>,
    pub video_ssim: Option<f32>,
}

pub struct CallQualityCollector {
    pc: RTCPeerConnection, // platform-specific
    report_interval: Duration,
}

impl CallQualityCollector {
    pub async fn start_collecting(
        &self,
        sender: mpsc::Sender<CallQualityReport>,
    ) {
        loop {
            tokio::time::sleep(self.report_interval).await;
            let stats = self.pc.get_stats().await;
            let report = self.build_report(stats);
            if sender.send(report).await.is_err() {
                break;
            }
        }
    }
}
```

### 8.4 Test Plan

```yaml
Functional tests (unit / integration):

Call Signaling:
  ✓ IncomingCall → CallRinging → CallAnswer(true/false) → CallHangup
  ✓ ICE candidate relay through server
  ✓ Call E2EE key exchange

E2EE for Media:
  ✓ Insertable Streams: encrypt → decrypt → original frame
  ✓ SFrame: per-sender key encrypt → decrypt
  ✓ P2P: key derivation from Double Ratchet

SFU:
  ✓ Create transport → produce → consume → forward
  ✓ 8 participants: each produces 1, receives 7
  ✓ Active speaker detection

Voice Messages:
  ✓ Record → encode Opus → encrypt → upload → decrypt → play
  ✓ Waveform generation from PCM

Chunked Upload:
  ✓ 5 MB chunks → assemble → verify SHA-256
  ✓ Resume from last chunk
  ✓ Encrypt → Upload → Decrypt → original file

Screen Sharing:
  ✓ getDisplayMedia → Insertable Streams → decrypt → render
  ✓ Frame rate: 15 fps target
  ✓ Bandwidth adaptation

Quality metrics:
  ✓ Collect WebRTC stats
  ✓ Compute MOS heuristic
  ✓ Report to server

Integration tests:

Call setup + E2EE:
  1. Alice sends message (creates DR session)
  2. Alice calls Bob (key derived from DR)
  3. Bob accepts → media encrypted with Insertable Streams
  4. Both hang up → call quality report sent

Group call + SFrame:
  1. Alice creates group call with Bob and Charlie
  2. SFU allocates 3 transports
  3. SFrame key distributed to all
  4. All speak → each receives (N-1) encrypted streams
  5. New participant joins → new key exchange

Network resilience:
  1. Call active → kill WiFi → expect QUIC connection migration
  2. Reconnect via 4G → call continues (< 2s interruption)
  3. High packet loss (5%) → bandwidth estimator reduces quality
  4. Reconnect to original network → quality restored

Performance tests:

  Test                              | Target              | Load
  ──────────────────────────────────┼────────────────────┼────────────────
  Call setup rate                   | 50/s                | 1000 concurrent
  SFU throughput                    | 1 Gbps              | 200 transports
  P2P call latency (no load)        | < 150ms             | 10 pairs
  P2P call latency (under load)     | < 300ms             | 500 concurrent
  Group call latency (8 pax)        | < 500ms             | 100 concurrent
  Media upload (chunked)            | 20 MB/s per client  | 100 concurrent
  Media download (CDN)              | 50 MB/s per client  | 500 concurrent
  Voice message transcribe time     | < 1s per 1min audio | N/A

Edge case tests:
  ✓ Call while phone locked (iOS background)
  ✓ Call during poor network (3G simulation)
  ✓ Call while battery low (test battery-aware adaptations)
  ✓ Screen share + video call simultaneously
  ✓ 2 devices on same account, both in same call
  ✓ All participants leave → call auto-ends
  ✓ Call rings for 60s → no answer → timeout → missed call
```

---

## Appendix A: Rust Crate Dependencies

```toml
# lumina-server/Cargo.toml (media additions)
[dependencies]
mediasoup = "0.19"
webrtc = "0.11"           # WebRTC stack (Pion-based)
webrtc-ice = "0.11"
str0m = "0.6"             # SFrame/WebRTC utility

# Audio processing
opus = "0.3"              # Opus codec (bindings to libopus)
ogg = "0.8"               # Ogg container
cpal = "0.15"             # Audio capture (desktop)

# Image/video processing
vips = "0.1"              # libvips bindings (thumbnails)
ravif = "0.11"            # AVIF encoding (Phase 3)

# Screen capture (desktop)
screenshots = "0.3"
xcap = "0.4"

# Misc
hkdf = "0.12"
rand = "0.8"
sha2 = "0.10"
```

## Appendix B: Phased Roadmap

```yaml
Phase 1 (MVP, 3-4 months):
  └── No calls (WebRTC infrastructure too complex for MVP)
  └── Voice messages: record → encrypt → upload → decrypt → play
  └── File attachments: chunked upload (5 MB), streaming download
  └── Thumbnails: image only (client-generated)
  └── CDN: CloudFlare cache (1 year TTL)
  └── Push: basic (no coalescing)
  └── Offline: queue messages, sync on reconnect

Phase 2 (7-9 months):
  ├── P2P audio/video calls (1:1)
  │   ├── WebRTC signaling via WebTransport
  │   ├── Insertable Streams E2EE
  │   ├── STUN + self-hosted coturn TURN
  │   └── Opus + VP9 codecs
  ├── Group calls (3-8 pax) via mediasoup SFU
  │   ├── SFrame E2EE
  │   ├── Active speaker detection
  │   └── Simulcast bandwidth adaptation
  ├── Screen sharing (desktop, web)
  │   ├── Insertable Streams encryption
  │   └── VP8 screencast mode
  ├── Voice messages: waveform visualization
  ├── Video thumbnails
  └── Push coalescing + silent push

Phase 2.5 (10-12 months):
  ├── Group calls up to 16 pax
  ├── AV1 codec support (where HW available)
  ├── SVC (VP9 temporal layers)
  └── Multi-region CDN + MinIO replication

Phase 3 (13-18 months):
  ├── Reactions, mentions, reply, forward
  ├── Edit message (with signed history)
  ├── Polls (E2EE votes)
  ├── Disappearing messages (24h/7d/30d)
  ├── CloudFlare R2 migration
  └── AV1 codec full rollout
```

---

*This completes the Lumina specification cycle. See the other specification documents for architecture, protocol, crypto, storage, clients, and infrastructure.*
