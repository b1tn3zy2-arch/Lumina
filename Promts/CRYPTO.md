# Lumina — Криптографическая подсистема и безопасность

---

## 1. ДЕТАЛЬНАЯ РЕАЛИЗАЦИЯ SIGNAL PROTOCOL

### 1a. X3DH Key Agreement (1:1 чаты)

#### Key types

| Ключ | Алгоритм | Назначение | Жизнь | Размер |
|------|----------|-----------|-------|--------|
| Identity Key (IK) | Ed25519 | Долговременная идентификация | Жизнь аккаунта | 32 байта pub |
| Signed Pre-Key (SPK) | X25519 | DH согласование | 7 дней | 32 байта pub |
| One-Time Pre-Key (OTPK) | X25519 | Forward secrecy | 1 использование | 32 байта pub |
| Ephemeral Key (EK) | X25519 | Разовый DH | 1 сообщение | 32 байта pub |

#### Rust crates

```rust
// === Cargo.toml dependencies ===
x25519-dalek = { version = "2", features = ["static_secrets", "reusable_secrets"] }
ed25519-dalek = { version = "2", features = ["pem", "digest"] }
hkdf = "0.12"
sha2 = "0.10"
rand_core = { version = "0.6", features = ["getrandom"] }
zeroize = { version = "1", features = ["serde"] }
curve25519-dalek = "4"  // curve operations
```

#### Ключевые структуры данных

```rust
use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Signer};
use x25519_dalek::{EphemeralSecret, StaticSecret, PublicKey};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};

// === Identity Key (Ed25519) ===
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct IdentityKeyPair {
    pub signing_key: SigningKey,      // 32 байта, приватный
    pub verifying_key: VerifyingKey,  // 32 байта, публичный
}

// === Pre-Key (X25519) ===
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct PreKeyPair {
    pub private_key: StaticSecret,    // 32 байта
    pub public_key: PublicKey,        // 32 байта
    pub key_id: u32,                  // монотонный ID
    pub created_at: i64,              // unix ts
}

pub struct SignedPreKeyBundle {
    pub identity_key: VerifyingKey,   // IK публичный
    pub signed_pre_key: PublicKey,    // SPK публичный
    pub signature: Signature,         // Ed25519 подпись SPK от IK
    pub pre_key_signature: Vec<u8>,   // для верификации на клиенте
}

// === Pre-Key Store (клиент) ===
pub struct PreKeyStore {
    pub identity_key: IdentityKeyPair,
    pub signed_pre_key: PreKeyPair,
    pub one_time_pre_keys: Vec<PreKeyPair>,  // пул 100 ключей
}
```

#### DH вычисления (X3DH)

```
Alice: IK_A, EK (эфемерный)
Bob:   IK_B, SPK_B, OTPK_B (если есть)

SK = KDF( DH(IK_A, SPK_B)   ||       // 1. Identity A + SignedPreKey B
           DH(EK,   IK_B)    ||       // 2. Ephemeral A + Identity B
           DH(EK,   SPK_B)   ||       // 3. Ephemeral A + SignedPreKey B
           DH(EK,   OTPK_B)  )        // 4. Ephemeral A + OTPK B (если есть)

Если OTPK нет: SK = KDF( DH(IK_A, SPK_B) || DH(EK, IK_B) || DH(EK, SPK_B) )

KDF: HKDF-SHA256
  SK = HKDF(salt = DH(IK_A, IK_B), ikm = concatenated_DH_outputs, info = "Lumina-X3DH")
```

#### Rust реализация X3DH

```rust
pub fn x3dh_shared_secret(
    identity_priv: &StaticSecret,     // X25519 из IK (derived)
    identity_pub: &PublicKey,         // IK публичный
    ephemeral_priv: &EphemeralSecret,
    bob_identity_pub: &PublicKey,     // IK_B
    bob_signed_prekey_pub: &PublicKey,// SPK_B
    bob_otpk_pub: Option<&PublicKey>, // OTPK_B
) -> [u8; 32] {
    // DH1: Identity_A x SPK_B
    let dh1 = identity_priv.diffie_hellman(bob_signed_prekey_pub);

    // DH2: Ephemeral_A x IK_B
    let dh2 = ephemeral_priv.diffie_hellman(bob_identity_pub);

    // DH3: Ephemeral_A x SPK_B
    let dh3 = ephemeral_priv.diffie_hellman(bob_signed_prekey_pub);

    // DH4 (if available): Ephemeral_A x OTPK_B
    let mut ikm = Vec::with_capacity(128);
    ikm.extend_from_slice(dh1.as_bytes());
    ikm.extend_from_slice(dh2.as_bytes());
    ikm.extend_from_slice(dh3.as_bytes());

    if let Some(otpk) = bob_otpk_pub {
        let dh4 = ephemeral_priv.diffie_hellman(otpk);
        ikm.extend_from_slice(dh4.as_bytes());
    }

    // Salt = DH(IK_A, IK_B)
    let salt = identity_priv.diffie_hellman(bob_identity_pub);

    // SK = HKDF-SHA256(salt, ikm, "Lumina-X3DH")
    let hkdf = Hkdf::<Sha256>::new(Some(salt.as_bytes()), &ikm);
    let mut shared_secret = [0u8; 32];
    hkdf.expand(b"Lumina-X3DH", &mut shared_secret)
        .expect("HKDF expand failed");
    shared_secret
}

pub fn x3dh_compute_alice(
    ik_pair: &IdentityKeyPair,
    bob_bundle: &KeyBundle,
) -> [u8; 32] {
    // Deriver X25519 keypair из Ed25519 IK
    let identity_x25519 = ed25519_to_x25519(&ik_pair.signing_key);
    let ephemeral = EphemeralSecret::random();

    x3dh_shared_secret(
        &identity_x25519,
        &PublicKey::from(identity_x25519),
        &ephemeral,
        &bob_bundle.identity_key_x25519,
        &bob_bundle.signed_pre_key,
        bob_bundle.one_time_pre_key.as_ref(),
    )
}
```

#### Key storage на клиенте

```rust
// Структура хранилища ключей (клиент, локально)
pub struct SessionState {
    // X3DH state
    pub shared_secret: [u8; 32],       // SK (root key)
    pub ephemeral_key: Option<Vec<u8>>, // наш EK (для Bob)
    pub their_identity: VerifyingKey,   // IK собеседника
    pub our_identity: VerifyingKey,     // наш IK (проверка)

    // Double Ratchet state
    pub root_key: [u8; 32],
    pub send_chain_key: Option<[u8; 32]>,
    pub recv_chain_key: Option<[u8; 32]>,
    pub send_message_number: u64,
    pub recv_message_number: u64,
    pub previous_send_message_number: u64,
    pub skipped_message_keys: BTreeMap<u64, MessageKey>,

    // DH ratchet state
    pub dh_ratchet_key_pair: Option<StaticSecret>,
    pub dh_ratchet_public: Option<PublicKey>,
}
```

#### iOS Keychain

```
Keychain Service: "com.lumina.keys"
Accessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  - Приватные ключи не покидают устройство даже при iCloud backup

Keys:
  "identity_key"       -> SigningKey (PEM)
  "signed_prekey"      -> StaticSecret (encrypted)
  "otpk_pool"          -> [StaticSecret; 100] (encrypted)
  "session_{user_id}"  -> SessionState (encrypted)

Encryption at rest: AES-GCM с ключом из Secure Enclave
  (если Secure Enclave недоступен: PBKDF2-derived from device PIN)
```

#### Android Keystore

```
Keystore type: AndroidKeyStore
Key purpose: PURPOSE_SIGN | PURPOSE_VERIFY
Key algorithm: EC (Ed25519 не поддерживается на Android < 12)
  -> Fallback: X25519 внутри TEE, Ed25519 в software с изоляцией

Android 12+: Ed25519 в StrongBox (если доступно)
Android 10-11: software Ed25519 + EncryptedSharedPreferences
  -> EncryptedFile с Master Key (AES-256, stored in Android Keystore)
```

#### Desktop

```
Windows: Credential Manager API (WinCred)
  -> CredWriteW + CredReadW, CRED_TYPE_GENERIC
  -> Backup is per-user, encrypted with DPAPI

macOS: Keychain (Security framework)
  -> SecItemAdd with kSecAttrAccessible = kSecAttrAccessibleWhenUnlocked

Linux: Secret Service (libsecret)
  -> D-Bus interface, gnome-keyring / kwallet
  -> Fallback: encrypted file at ~/.config/lumina/keys (AES-GCM, 
     key derived from empty passphrase via bcrypt + OS entropy)
```

### 1b. Double Ratchet

#### State machine

```
                ┌─────────────────────┐
                │     ROOT KEY        │
                │      (32 bytes)     │
                └──┬──────────────┬───┘
                   │              │
           receive▼ratchet       │
                   │              ▼
            ┌──────┴──────┐   ┌──┴────────────────┐
            │ RECV_CHAIN   │   │ SEND_CHAIN        │
            │  (KDF chain)  │   │   (KDF chain)    │
            └──────┬───────┘   └───────┬───────────┘
                   │                    │
            ┌──────▼──────┐    ┌───────▼───────┐
            │ Message Key  │    │  Message Key  │
            │   (AEAD)    │    │    (AEAD)     │
            └─────────────┘    └───────────────┘
```

#### Rust реализация Double Ratchet

```rust
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use sha2::Sha256;

pub struct DoubleRatchet {
    // Keys
    pub root_key: [u8; 32],
    pub send_chain_key: [u8; 32],
    pub recv_chain_key: [u8; 32],

    // Counters
    pub send_message_number: u64,
    pub recv_message_number: u64,
    pub previous_send_number: u64,

    // Skipped
    pub skipped_message_keys: BTreeMap<(u64, u64), [u8; 32]>,
    pub max_skip: u32,  // MAX_SKIP = 2000

    // DH ratchet
    pub dh_ratchet_key: StaticSecret,
    pub dh_ratchet_public: PublicKey,
    pub their_dh_public: Option<PublicKey>,
}

impl DoubleRatchet {
    pub fn new(
        shared_secret: [u8; 32],
        bob_dh_key: StaticSecret,
        alice_dh_pub: PublicKey,
    ) -> Self {
        let (root_key, chain_key) = Self::kdf_root(shared_secret, alice_dh_pub);
        Self {
            root_key,
            send_chain_key: chain_key,
            recv_chain_key: [0u8; 32],
            send_message_number: 0,
            recv_message_number: 0,
            previous_send_number: 0,
            skipped_message_keys: BTreeMap::new(),
            max_skip: 2000,
            dh_ratchet_key: bob_dh_key,
            dh_ratchet_public: bob_dh_public,
            their_dh_public: None,
        }
    }

    /// KDF_RK(rk, dh_out) = (root_key, chain_key)
    fn kdf_root(rk: [u8; 32], dh_out: PublicKey) -> ([u8; 32], [u8; 32]) {
        let hkdf = Hkdf::<Sha256>::new(Some(&rk), dh_out.as_bytes());
        let mut out = [0u8; 64];
        hkdf.expand(b"Lumina-DR-Root", &mut out).unwrap();
        let mut root_key = [0u8; 32];
        let mut chain_key = [0u8; 32];
        root_key.copy_from_slice(&out[..32]);
        chain_key.copy_from_slice(&out[32..]);
        (root_key, chain_key)
    }

    /// KDF_CK(ck) = (chain_key, message_key)
    fn kdf_chain(ck: [u8; 32]) -> ([u8; 32], [u8; 32]) {
        let hkdf = Hkdf::<Sha256>::new(None, &ck);
        let mut out = [0u8; 64];
        hkdf.expand(b"Lumina-DR-Chain", &mut out).unwrap();
        let mut chain_key = [0u8; 32];
        let mut message_key = [0u8; 32];
        chain_key.copy_from_slice(&out[..32]);
        message_key.copy_from_slice(&out[32..]);
        (chain_key, message_key)
    }

    pub fn encrypt(
        &mut self,
        plaintext: &[u8],
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let (chain_key, message_key) = Self::kdf_chain(self.send_chain_key);
        self.send_chain_key = chain_key;

        let nonce = self.send_message_number.to_be_bytes();
        let aead = ChaCha20Poly1305::new(Key::from_slice(&message_key));

        let mut nonce_arr = [0u8; 12];
        nonce_arr[4..].copy_from_slice(&nonce);  // 8 byte nonce, msg number

        let ciphertext = aead.encrypt(&Nonce::from(nonce_arr), plaintext)
            .map_err(|_| CryptoError::EncryptionFailed)?;

        self.send_message_number += 1;

        Ok(ciphertext)
    }

    pub fn decrypt(
        &mut self,
        ciphertext: &[u8],
        message_number: u64,
        their_dh_public: Option<PublicKey>,
        associated_data: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        // Check skipped keys
        let key = self.skipped_message_keys.remove(&(
            message_number,
            self.recv_message_number
        ));

        if let Some(mk) = key {
            let nonce = message_number.to_be_bytes();
            let aead = ChaCha20Poly1305::new(Key::from_slice(&mk));
            let mut nonce_arr = [0u8; 12];
            nonce_arr[4..].copy_from_slice(&nonce);
            return aead.decrypt(&Nonce::from(nonce_arr), ciphertext)
                .map_err(|_| CryptoError::DecryptionFailed);
        }

        // DH ratchet step (if sender changed DH key)
        if let Some(dh_pub) = their_dh_public {
            if self.their_dh_public != Some(dh_pub) {
                self.dh_ratchet(dh_pub);
            }
        }

        // Advance chain key to match message_number
        while self.recv_message_number < message_number {
            let (chain_key, message_key) = Self::kdf_chain(self.recv_chain_key);
            self.recv_chain_key = chain_key;

            if self.recv_message_number < message_number - self.max_skip {
                return Err(CryptoError::TooManySkippedMessages);
            }

            if self.recv_message_number < message_number {
                self.skipped_message_keys.insert(
                    (self.recv_message_number, self.recv_message_number),
                    message_key,
                );
            }
            self.recv_message_number += 1;
        }

        self.recv_message_number += 1;

        // Decrypt
        let (chain_key, message_key) = Self::kdf_chain(self.recv_chain_key);
        self.recv_chain_key = chain_key;

        let nonce = message_number.to_be_bytes();
        let aead = ChaCha20Poly1305::new(Key::from_slice(&message_key));
        let mut nonce_arr = [0u8; 12];
        nonce_arr[4..].copy_from_slice(&nonce);

        aead.decrypt(&Nonce::from(nonce_arr), ciphertext)
            .map_err(|_| CryptoError::DecryptionFailed)
    }

    fn dh_ratchet(&mut self, their_dh_pub: PublicKey) {
        // DH: our_current_priv x their_dh_pub
        let dh_out = self.dh_ratchet_key.diffie_hellman(&their_dh_pub);
        let (root_key, chain_key) = Self::kdf_root(self.root_key, dh_out.into());

        // Generate new DH keypair
        let new_priv = StaticSecret::random();
        let new_pub = PublicKey::from(&new_priv);

        // DH: new_priv x their_dh_pub
        let dh_out2 = new_priv.diffie_hellman(&their_dh_pub);
        let (new_root, recv_chain) = Self::kdf_root(root_key, dh_out2.into());

        self.root_key = new_root;
        self.recv_chain_key = recv_chain;
        self.dh_ratchet_key = new_priv;
        self.dh_ratchet_public = new_pub;
        self.their_dh_public = Some(their_dh_pub);
        self.previous_send_number = self.send_message_number;
        self.send_message_number = 0;
        self.recv_message_number = 0;
    }
}
```

#### Header encryption

Header (видимый в Envelope):
- message_id (UUIDv7)
- conversation_id (SHA-256 от IK_A || IK_B)
- priority, padded_length
- DH_public_key (новый публичный ключ отправителя, если ratchet)
- message_number (номер в цепочке отправителя)

Решение: НЕ шифруем header.
Причина: header нужен серверу для маршрутизации.
Если шифровать — сервер не сможет доставить сообщение.

#### MAX_SKIP = 2000

```
2000 пропущенных сообщений = ~2 минуты непрерывного общения
(при 10 msg/s = 10msg * 120s = 1200 сообщений)

Мотивация:
- Офлайн получатель на 2 минуты — нормально
- Более 2000 = reset ratchet (новая X3DH)
- Память: 2000 * 32 байта = 64KB (приемлемо)
- Приватные ключи в skipped_message_keys — zeroize при очистке
```

#### Multi-device sync

**Проблема:** Double Ratchet state — sequential. Нельзя иметь
два устройства с одинаковым state (они рассинхронизируются).

**Решение для Lumina:** Каждое устройство = свой X3DH сеанс.

```
Alice-Phone ──X3DH──► Bob-Phone
Alice-Phone ──X3DH──► Bob-Desktop
Alice-Desktop──X3DH──► Bob-Phone
Alice-Desktop──X3DH──► Bob-Desktop

Каждое устройство Bob'а имеет:
  - Свой IK, SPK, OTPK (публичные ключи на сервере)
  - Свой X3DH shared secret с Alice-Phone
  - Свой X3DH shared secret с Alice-Desktop

Alice-Phone отправляет сообщение:
  -> Шифрует для Bob-Phone (DR A-Phone → B-Phone)
  -> Шифрует для Bob-Desktop (DR A-Phone → B-Desktop)
  -> Отправляет 2 Envelope (разные device_id)

Bob получает на телефоне:
  -> DR A-Phone → B-Phone расшифровывает нормально

Bob получает на десктопе:
  -> DR A-Phone → B-Desktop расшифровывает нормально
```

**Недостаток:** В 2x больше сообщений при отправке.
**Преимущество:** Нет рассинхронизации DR state между устройствами.

### 1c. Групповые чаты (Sender Keys, Phase 2)

#### Архитектура

```
Group Secret (random 32 bytes)
    │
    ▼
HKDF-Expand("Lumina-Group-Master-Key")
    │
    ├── Group Master Key (GMK)  — владеет только создатель группы
    │
    ├── Chain Key (отправитель A)  ──→ HKDF ──→ Message Key A
    ├── Chain Key (отправитель B)  ──→ HKDF ──→ Message Key B
    ├── Chain Key (отправитель C)  ──→ HKDF ──→ Message Key C
    │
    └── Каждый участник:
        - Имеет свой Sender Key (chain key для себя)
        - Имеет Sender Keys всех других участников (для расшифровки)
        - Не может отправлять от чужого имени (нет их chain keys)
```

#### Rust структуры

```rust
pub struct GroupSession {
    pub group_id: Uuid,
    pub master_key: [u8; 32],           // GMK

    // Для отправки: наш sender key
    pub our_sender_key: SenderKey,

    // Для получения: sender keys других участников
    pub other_sender_keys: HashMap<UserId, SenderKey>,

    pub participants: Vec<UserId>,
    pub version: u32,
}

pub struct SenderKey {
    pub chain_key: [u8; 32],
    pub message_number: u64,
    pub sender_id: UserId,
}

// Отправка: sender key ratchet (как chain key в DR)
impl SenderKey {
    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<Vec<u8>> {
        let (new_chain, msg_key) = self.ratchet();
        self.chain_key = new_chain;
        // AES-GCM с msg_key
    }

    fn ratchet(&self) -> ([u8; 32], [u8; 32]) {
        let hkdf = Hkdf::<Sha256>::new(None, &self.chain_key);
        let mut out = [0u8; 64];
        hkdf.expand(b"Lumina-Group-SenderRatchet", &mut out).unwrap();
        // [0..32] = new chain key, [32..64] = message key
        ...
    }
}
```

#### Distribution при добавлении участника

```
1. Создатель группы генерирует GMK
2. Для каждого участника:
   - Создаёт 1:1 E2EE сообщение (через их Double Ratchet)
   - Содержимое: { group_id, your_sender_key, other_sender_keys }
   - Каждый участник инициализирует GroupSession

3. При добавлении нового участника (Carol):
   - Кто-то из существующих (Alice) генерирует новый GMK
   - Рассылает всем участникам через 1:1 DR:
     { group_id, new_gmk, reason: "add_carol" }
   - Carol получает: { group_id, her_sender_key, all_sender_keys }
```

#### Ротация

| Событие | Действие |
|---------|----------|
| Добавление участника | Новый GMK, рассылка всем |
| Удаление участника | Новый GMK, рассылка всем (кроме удалённого) |
| Компрометация | Новый GMK, рассылка всем, участник excluded |
| Подозрительная активность | Локальная ротация sender key (без смены GMK) |

---

## 2. KEY MANAGEMENT

### 2a. Identity Key lifecycle

#### Генерация

```rust
pub fn generate_identity() -> IdentityKeyPair {
    let mut csprng = rand::rngs::OsRng;
    let signing_key = SigningKey::generate(&mut csprng);
    let verifying_key = signing_key.verifying_key();
    IdentityKeyPair { signing_key, verifying_key }
}

// Entropy source (в порядке приоритета):
// 1. getrandom (syscall: getrandom() on Linux, BCryptGenRandom on Windows,
//               CCRandomGenerateBytes on macOS)
// 2. OsRng (rand crate) — fallback
// 3. User-provided entropy (seed phrase) — для восстановления
```

#### Backup через seed-фразу (BIP39)

```
Seed phrase (12 слов = 128 бит энтропии + 4 бита checksum)
    │
    ▼
BIP39 Seed (PBKDF2-HMAC-SHA512, 2048 rounds)
    │
    ▼
BIP32-Ed25519 derivation path: m/44'/529'/0'/0'
    │                                       ^
    ▼                                     Lumina coin type
Ed25519 keypair (Identity Key)           (не зарегистрирован в SLIP-44,
     │                                     используем 529' временно)
     ▼
X25519 conversion (Ed25519 -> X25519)
  - Ed25519 ключ конвертируется в X25519 для ECDH
  - Используется в X3DH как IK
```

```rust
// BIP39 seed phrase
pub struct SeedPhrase {
    pub words: [String; 12],
    pub seed: [u8; 64],  // PBKDF2 output
}

impl SeedPhrase {
    pub fn generate(mut rng: impl CryptoRng + RngCore) -> Self {
        let mut entropy = [0u8; 16];  // 128 bit
        rng.fill_bytes(&mut entropy);
        Self::from_entropy(&entropy)
    }

    pub fn to_identity_key(&self) -> IdentityKeyPair {
        let seed = self.seed;
        // BIP32-Ed25519 derivation
        let key = derive_ed25519_from_seed(&seed, &[44, 529, 0, 0]);
        IdentityKeyPair::from_signing_key(key)
    }
}
```

#### Recovery flow

```
1. User enters 12-word seed phrase
2. Client generates BIP39 seed + BIP32 key
3. Client computes: new_public_key, seed_hash = SHA-256(seed_phrase_words)
4. Client -> Server: POST /auth/recover
   { username, signature(old_user_id || new_pk) with old_pk,
     new_public_key, seed_phrase_hash (match stored), ... }
5. Server:
   - Verify old public_key matches stored
   - Verify seed_phrase_hash matches stored
   - Update public_key to new_public_key
   - Revoke all old devices
6. Client receives new PASETO
7. All old Double Ratchet sessions invalidated
   (Bob will see "Alice changed her keys. Verify new key.")
```

#### Rotation смена IK

**Можно ли сменить IK без потери истории?**
Нет. IK — корень идентификации. Смена IK = новый пользователь.
Все старые сессии недействительны (нельзя расшифровать старые сообщения).

**Исключение:** Если IK скомпрометирован:
- Немедленная смена
- Уведомление всех контактов
- Старые сообщения остаются зашифрованными старым IK
  (недоступны — E2EE это гарантирует)

#### Revocation

```
Revocation certificate (создаётся при генерации IK):
  - "{ "user_id": "uuid", "old_ik": "pk_hash", 
     "new_ik": "new_pk_hash", "timestamp": 1718000000 }"
  - Подписан старым IK

Хранится: локально (экспортируется пользователем)
Используется: если ключ потерян (seed недоступен)
Сервер: хранит certificate как proof ключа

Rotate: после revocation, сервер аннулирует старый IK
  - Все сессии с этим IK помечаются "untrusted"
  - Контакты получают уведомление: "Alice changed keys"
  - Требуется повторное подтверждение отпечатка
```

### 2b. Pre-Key management

#### OTPK pool

```
Pool size: 100 ключей
Threshold: 10 (когда пополнять)

Цикл:
1. Регистрация: генерирует 100 OTPK, отправляет на сервер
2. Каждое использование: сервер удаляет OTPK из пула
3. Клиент раз в час проверяет: GET /keys/one-time/status
   - Если total_on_server < 10: generate(100 - total), POST /keys/one-time
4. Сервер: при остатке < 10, может отправить push "top_up_keys"
```

#### SPK ротация

```
Rust:
  pub fn rotate_signed_prekey(
      store: &mut PreKeyStore,
      timestamp: i64,
  ) -> SignedPreKeyBundle {
      // 1. Generate new X25519 keypair
      let new_priv = StaticSecret::random();
      let new_pub = PublicKey::from(&new_priv);

      // 2. Sign SPK with IK
      let message = b"Lumina-SPK" 
          + &new_pub.as_bytes() 
          + &timestamp.to_be_bytes();
      let signature = store.identity_key.signing_key.sign(&message);

      // 3. Replace old SPK
      store.signed_pre_key = PreKeyPair {
          private_key: new_priv,
          public_key: new_pub,
          key_id: store.signed_pre_key.key_id + 1,
          created_at: timestamp,
      };

      // 4. Upload to server
      SignedPreKeyBundle {
          identity_key: store.identity_key.verifying_key,
          signed_pre_key: new_pub,
          signature,
          public_key: new_pub,
      }
  }

Schedule: ротация SPK каждые 7 дней
Event-driven: если клиент подозревает компрометацию -> немедленная ротация

Сервер: хранит текущий SPK + 1 предыдущий (для сообщений в полёте)
```

### 2c. Device keys (multi-device)

#### Device identity

```
Каждое устройство имеет:
  - Свой IK (Ed25519)
  - Свой SPK (X25519)
  - Свой OTPK pool (X25519)

Привязка к аккаунту:
  - device_ik подписан account_ik
  - Сервер хранит chain: account_ik -> device_ik -> SPK

Device pairing (QR-code):
  1. New device shows QR: { device_pk, device_domain, nonce }
  2. Trusted device scans: signs { device_pk, trusted_ik, timestamp }
  3. New device uploads signed certificate to server
  4. Server links device to account
```

#### Double Ratchet sync между устройствами

**Lumina не синхронизирует DR state между устройствами.**
Каждое устройство = независимая сессия.

**Преимущества:**
- Нет рассинхронизации DR
- Отзыв устройства не влияет на другие
- Каждое устройство имеет свою очередь (device-specific)

#### Device revocation

```
1. User goes to Settings -> Devices
2. Selects device to revoke
3. Client: POST /auth/device/{device_id}/revoke
   { signed: "revoke_device_{device_id}" with account_ik }
4. Server: marks device as revoked
5. Revoked device receives push "device_revoked" (при следующем подключении)
6. Revoked device: локально очищает ключи, показывает "This device was revoked"

Automatic revocation: 
  - No activity for 90 days -> soft revocation
  - Password/seed change -> hard revocation (all devices except current)
```

#### Новое устройство и история

```
Новое устройство НЕ получает старые сообщения (E2EE — протокол без истории).
Server не может расшифровать старые сообщения -> не может передать.

Решение: 
  - Опциональный encrypted backup (Phase 3):
    Клиент периодически шифрует свою переписку ключом из seed-phrase
    Хранит на сервере (encrypted blob, сервер не читает)
    При новом устройстве: скачивает, расшифровывает seed'ом
  - Без backup: только новые сообщения после регистрации устройства
```

### 2d. Key storage security

#### Memory protection

```rust
// zeroize гарантирует, что приватные ключи зануляются при drop
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Zeroize, ZeroizeOnDrop)]
struct PrivateKey([u8; 32]);

// mlock: предотвращение записи приватных ключей в swap
// Rust: libc::mlock + mem::forget (не вызывать drop)
// Или: secrecy crate (mlock + zeroize)
use secrecy::{SecretBox, ExposeSecret};

// Пример:
let key = StaticSecret::random();
let boxed = SecretBox::new(key.to_bytes());
// boxed.mlock() — в Linux/macOS
// При drop: zeroize + munlock
```

| Платформа | Storage | Memory protection |
|-----------|---------|------------------|
| iOS | Keychain + Secure Enclave | mlock + zeroize |
| Android | Keystore + TEE/StrongBox | mlock + zeroize |
| Windows | Credential Manager (DPAPI) | VirtualLock + zeroize |
| macOS | Keychain (Security framework) | mlock + zeroize |
| Linux | Secret Service + encrypted file | mlock + zeroize |
| Web | IndexedDB (encrypted with Web Crypto) | session-only |

---

## 3. POST-QUANTUM CRYPTOGRAPHY (Phase 2)

### 3a. CRYSTALS-Kyber integration

#### Выбор: Hybrid Kyber-768 + X25519

| Стратегия | Совместимость | Безопасность | Размер ключа |
|-----------|--------------|-------------|-------------|
| Kyber-768 only | Нет (только PQ) | PQ-only | 1184B pub |
| X25519 only | Да (классика) | Классическая | 32B pub |
| **Hybrid (Kyber+X25519)** | Частичная | PQ + классическая | 1216B pub |
| Kyber-1024 only | Нет | PQ (более сильная) | 1568B pub |

**Решение:** Hybrid Kyber-768 + X25519
- Если Kyber сломан = классическая безопасность (X25519)
- Если DLP сломан = PQ безопасность (Kyber)
- Совместимость: новые/обновлённые клиенты

#### Модификация X3DH

```
Current: SK = KDF(DH(IK_A, SPK_B) || DH(EK, IK_B) || DH(EK, SPK_B) || DH(EK, OTPK_B))

Post-quantum: SK = KDF(
    DH(IK_A, SPK_B) || ... || DH(EK, OTPK_B) ||     // классика
    Kyber.Encaps(SPK_B_pq) ||                        // PQ
    Kyber.Encaps(OTPK_B_pq)                          // PQ
)
```

```rust
// Rust crate: pqc_kyber или liboqs (FFI)
use pqc_kyber::*;

pub struct PQKeyBundle {
    pub kyber_public_key: [u8; KYBER_PUBLIC_KEY_BYTES],  // 1184 bytes
    pub kyber_secret_key: [u8; KYBER_SECRET_KEY_BYTES],  // 2400 bytes
}

pub fn pq_x3dh(
    // ... classical parameters ...
    bob_pq_public: &[u8; KYBER_PUBLIC_KEY_BYTES],
) -> [u8; 64] {  // 32 bytes classical + 32 bytes PQ
    // Classical SK (32 bytes)
    let classical_sk = x3dh_shared_secret(/* ... */);

    // PQ shared secret (32 bytes)
    let (pq_shared_secret, ciphertext) = kyber_encaps(bob_pq_public)?;

    // Combined: HKDF(classical_sk || pq_shared_secret)
    let hkdf = Hkdf::<Sha256>::new(None, &[classical_sk, pq_shared_secret].concat());
    let mut final_sk = [0u8; 32];
    hkdf.expand(b"Lumina-X3DH-PQ", &mut final_sk).unwrap();

    Ok(final_sk)
}
```

#### Влияние на размеры

| Параметр | Классический | PQ (Kyber) | Hybrid |
|----------|-------------|-------------|--------|
| SPK public key | 32 bytes | 1184 bytes + 32 = 1216 B | 1248 B |
| OTPK public key | 32 bytes | 1184 bytes | 1216 B |
| Envelope extra | 0 | ciphertext 1088 B | 1088 B |
| Padding | 256 B | 2048 B (Kyber > 256) | 2048 B |

**Padding adjustment:** При Kyber, padding увеличивается до 2048 байт.
Фрагментация: минимальный фрагмент 2048 байт для PQ-сообщений.

### 3b. PQ-resistant signatures

```
Identity Key:
  Phase 1: Ed25519 (32B pub, 64B sig)
  Phase 2: Ed25519 + Dilithium3 (1760B pub, 3279B sig)
  Phase 2 option: только Dilithium3 (если Ed25519 скомпрометирован)

Гибридная подпись:
  message = "Lumina-Auth" || nonce || timestamp
  signature = Ed25519.sign(message) || Dilithium.sign(message)
  size = 64 + 3279 = 3343 байта (~3.3KB)

Certificate size:
  Ed25519: ~120B (key + signature)
  Dilithium3: ~5KB (key 1760B + sig 3279B)
  Гибрид: ~5.1KB

Rust crate:
  - pqc_dilithium (pure Rust, медленнее)
  - liboqs (FFI к C, быстрее)
  - Выбор: liboqs для desktop/server, pqc_dilithium для mobile
```

#### Timeline

| Phase | Когда | PQ feature | Status |
|-------|-------|-----------|--------|
| 1 | MVP | Ed25519 + X25519 only | shipped |
| 2 | Month 7-9 | Hybrid Kyber-768 + X25519 (optional) | feature flag |
| 2 | Month 10-12 | Hybrid Ed25519 + Dilithium3 signatures | feature flag |
| 3 | Month 13+ | Kyber-1024 + Dilithium5 as default | migration |
| 3 | Month 16+ | Remove classical fallback (optional) | breaking |

---

## 4. SOCIAL RECOVERY (Shamir's Secret Sharing)

### 4a. Mathematical foundation

```
Shamir's Secret Sharing (t, n) threshold scheme:

Given secret S (256 bit = 32 bytes = seed phrase entropy)
  - Choose prime p = 2^256 - 189 (ближайшее простое к 2^256)
  - Generate random polynomial P(x) of degree t-1:
    P(x) = a₀ + a₁·x + a₂·x² + ... + aₜ₋₁·xᵗ⁻¹ mod p
    where a₀ = S (the secret)
          a₁..aₜ₋₁ = random field elements
  - Compute shares: sᵢ = P(i) for i = 1..n
  - Any t shares: reconstruct S via Lagrange interpolation:
    S = Σ(sᵢ · Lᵢ(0)) mod p
    where Lᵢ(0) = Π(j ≠ i) (0 - j) / (i - j) mod p

Default: t=3, n=5 (any 3 of 5 contacts recover)
```

```rust
use ff::{Field, PrimeField};
use rand::rngs::OsRng;

// Используем поле BLS12-381 scalar field (255 bit)
// или custom prime ~2^256
use bls12_381::Scalar;

#[derive(Zeroize, ZeroizeOnDrop)]
pub struct Share {
    pub index: u8,          // i (1..n)
    pub value: Vec<u8>,     // P(i) as bytes
    pub recipient: UserId,  // кому предназначен
}

pub fn generate_shares(
    secret: &[u8; 32],
    threshold: u8,   // t (3)
    total: u8,       // n (5)
) -> Vec<Share> {
    // Конвертируем secret в Scalar
    let secret_scalar = Scalar::from_bytes(secret).unwrap();

    // Генерируем случайные коэффициенты a₁..aₜ₋₁
    let mut coefficients: Vec<Scalar> = Vec::with_capacity(threshold as usize);
    coefficients.push(secret_scalar);
    for _ in 1..threshold {
        coefficients.push(Scalar::random(OsRng));
    }

    // Вычисляем shares
    (1..=total).map(|i| {
        let point = Scalar::from(i as u64);
        let mut value = Scalar::zero();
        for (idx, coeff) in coefficients.iter().enumerate() {
            let term = coeff * point.pow(&[idx as u64, 0, 0, 0]);
            value = value + term;
        }
        Share {
            index: i,
            value: value.to_bytes().to_vec(),
            recipient: UserId::default(),
        }
    }).collect()
}

pub fn reconstruct_secret(shares: &[Share]) -> [u8; 32] {
    let indices: Vec<Scalar> = shares.iter()
        .map(|s| Scalar::from(s.index as u64)).collect();
    let values: Vec<Scalar> = shares.iter()
        .map(|s| Scalar::from_bytes(&s.value).unwrap()).collect();

    // Lagrange interpolation at x=0
    let mut secret = Scalar::zero();
    for i in 0..shares.len() {
        let mut numerator = Scalar::one();
        let mut denominator = Scalar::one();
        for j in 0..shares.len() {
            if i != j {
                numerator = numerator * (Scalar::zero() - indices[j]);
                denominator = denominator * (indices[i] - indices[j]);
            }
        }
        let lambda = numerator * denominator.invert().unwrap();
        secret = secret + values[i] * lambda;
    }
    secret.to_bytes()
}
```

### 4b. Recovery share encryption

```
1. Создание recovery:
   - User выбирает 5 контактов-хранителей
   - Клиент генерирует 5 shares (3 из 5 для восстановления)
   - Каждый share шифруется публичным ключом контакта (их IK)
     + sender_signature для верификации
   - Зашифрованные shares отправляются на сервер
     (POST /account/recovery/shares)

2. Хранение на сервере:
   - Сервер хранит shares как E2EE-сообщения
   - Не может расшифровать (нет приватных ключей контактов)
   - При recovery: сервер отправляет shares контактам
     (каждому контакту — его share)

3. Contact получает share:
   - Это encrypted-blob в специальном message_type
   - Contact расшифровывает своим приватным ключом
   - Contact отправляет share обратно пользователю
   - Пользователь собирает 3 shares = восстанавливает seed

4. Тип сообщения (Protobuf):
   message RecoveryShare {
     bytes encrypted_share = 1;    // зашифрованный share
     bytes sender_signature = 2;   // подпись отправителя
     uint32 threshold = 3;         // M (3)
     uint32 total = 4;             // N (5)
   }
```

### 4c. Security properties

```
Any M shares: reconstruct seed (INDISTINGUISHABLE from knowledge of seed)
Any M-1 shares: reveal NOTHING about seed
  (Shamir's perfect secrecy: information-theoretic security)

Verifiable Secret Sharing (VSS):
  - В Phase 1: без VSS (принимаем, что контакты честны)
  - В Phase 2: Feldman-VSS (pedersen_commitment для каждого share)
    - Создатель публикует commitment: Cᵢ = g^aᵢ · h^bᵢ mod p
    - Контакт проверяет: g^share = Π(Cⱼ^{iʲ}) mod p
    - Share гарантированно valid, даже если создатель malicious

Proactive secret sharing:
  - Периодическая ротация shares (например, раз в 6 месяцев)
  - Без смены seed: все участники получают новые shares
  - Если seed не меняется, старые shares не помогают
  - Phase 3 feature

Recovery audit:
  - Сервер логирует: "User X initiated recovery at timestamp T"
  - Хранит: какие M контактов были запрошены
  - НЕ хранит: содержимое shares (не может расшифровать)
  - User получает уведомление: "Recovery was attempted for your account"
```

---

## 5. DELETED MESSAGE PROOF

### Решение: Signed Deletion Certificate

```
Sender:
  1. Подписывает { "delete": message_id, "conversation": conv_id, "timestamp": t }
     своим IK: delete_cert = Ed25519.sign(message)
  2. Отправляет DeleteMessage (message_type = 5) получателю
     через E2EE канал (Double Ratchet)

Recipient:
  1. Расшифровывает DeleteMessage
  2. Проверяет подпись: Ed25519.verify(sender_IK, delete_cert)
  3. Удаляет сообщение из локальной БД
  4. Подписывает: receipt = "ack_delete(message_id)" своим IK
  5. Отправляет receipt обратно (через DR)

Server:
  1. Получает Envelope с message_type = 5
  2. Проверяет подпись отправителя (Ed25519)
  3. Хранит: { message_id: "deleted_by_sender", delete_cert }
  4. При запросе истории от нового устройства:
     - Возвращает: "message_id was deleted"
     - Прилагает delete_cert для верификации
  5. Не может прочитать содержимое (E2EE)
```

#### "Delete for everyone" vs "Delete for me"

```
Delete for everyone:
  - Sender создаёт delete_cert (подписан IK)
  - DeleteMessage шифруется в канал DR получателя
  - Получатель верифицирует и удаляет
  - Сервер помечает сообщение как deleted_for_all

Delete for me:
  - Только локальное удаление на устройстве отправителя
  - Сервер не уведомляется
  - Получатель ВСЁ ЕЩЁ имеет сообщение
  - Никакого криптографического контракта

Протокол: delete_cert содержит
  - "for_everyone": true | false
  - Если true: подпись IK, recipient должен верифицировать
  - Если false: локальное удаление, сервер не участвует
```

#### Proof of deletion

```
Сервер не может доказать, что сообщение удалено у всех получателей
(не знает, расшифровали ли они delete command).

Что сервер может:
  - Хранить delete_cert как evidence
  - При запросе: "message_id was deleted by sender at timestamp"
  - Верифицировать: подпись IK отправителя

Proof for new device (join_mid_conversation):
  - Сервер: "message_id exists but was deleted. Here's the deletion cert."
  - New device: верифицировать cert, показать: "[Message deleted]"
```

---

## 6. METADATA PROTECTION

### 6a. Cover traffic (dummy messages)

**Решение: Phase 3 (отложено). НЕ в MVP, НЕ в Phase 2.**

| Phase | Cover traffic | Reason |
|-------|--------------|--------|
| 1 (MVP) | Нет | Сложность реализации, bandwidth cost |
| 2 | Нет | Приоритет: функциональность |
| 3 | Опционально | Для пользователей, нуждающихся в максимальной приватности |

**Design (Phase 3):**
```
Dummy messages:
  - indistinguishable от реальных: зашифрованный random blob
  - Размер: padded 256 байт (как и реальные)
  - Частота: Poisson process, mean interval 5-30 минут
  - Poisson(λ): wait = -ln(rand())/λ секунд между dummies
  - λ = 0.0033 (1 dummy каждые 5 минут) → 288 dummies/day

Отправка:
  - Client генерирует dummy, шифрует в свой собственный DR?
    (нет: сервер не может отличить dummy от real)
  - Client отправляет dummy случайному получателю?
    (плохо: спам для других пользователей)
  - Лучше: Client отправляет самому себе (другое устройство)
    Сервер видит: "Alice-Phone -> Alice-Desktop"
    Наблюдатель не может отличить от реального сообщения

Bandwidth overhead:
  - Без cover: 100 msg/day (типичный пользователь) = 25.6 KB/day
  - С cover: 388 msg/day (100 real + 288 dummy) = 99.3 KB/day
  - +288% overhead (в 4 раза)
  - Опция: включается пользователем (Settings -> Privacy -> Cover traffic)
```

### 6b. Timing obfuscation

```
Server-side:
  - НЕ отправляет delivery receipts отправителю
  - НЕ хранит точные timestamps (rounded до часа)
  - НЕ раскрывает connection status

Client-side (Phase 2):
  - Batch send: накопить сообщения за 1-5 секунд, отправить одним burst
  - Random jitter: каждый запрос задерживается на random(0, 500ms)
  - No typing indicators (принципиально: не реализованы в API)

Округление timestamps:
  - Время создания сообщения: округлено до часа (в Envelope)
  - Время доставки: не раскрывается (нет delivery receipts)
  - Время последнего входа (device list): округлено до часа
  - Результат: корреляция по времени невозможна
```

### 6c. Traffic analysis resistance

```
Fixed-size: 256 байт (текст), 1MB шаг (файлы)
  - Сервер не может отличить "Hello" от "Привет, как дела?"
  - Сервер не может отличить текст от медиа (всё encrypted)
  - Сервер не может отличить real от dummy (если включено)

Differential traffic:
  - Можно: отличить активного пользователя от неактивного
  - Нельзя: отличить отправку текста от изображения
  - Можно: подсчитать количество получателей (количество Envelope)
  - Нельзя: определить получателя (Sealed Sender, Phase 2)

Деградация: 
  - MVP: без cover traffic, без dummy
  - Phase 2: random jitter, batch send
  - Phase 3: dummy traffic, constant bitrate option
```

---

## 7. FEDERATION TRUST MODEL

### Trust model comparison

| Модель | Сложность | Безопасность | Децентрализация | Scalability |
|--------|-----------|-------------|-----------------|-------------|
| TOFU (MVP) | Низкая | ⭐⭐ (vulnerable to MITM at first connect) | Полная | ∞ |
| PKI + Community CA | Средняя | ⭐⭐⭐ | Частичная | ∞ |
| Web of Trust (PGP-style) | Высокая | ⭐⭐ (key distribution hard) | Полная | Ограничена |
| DHT + Blockchain | Очень высокая | ⭐⭐⭐⭐ | Полная | ∞ |

**Решение:** TOFU (Phase 1) => PKI + Community CA (Phase 2) => WoT optional (Phase 3)

### TOFU (Phase 1)

```
1. First connection to lumina.io:
   Server sends: { public_key, fingerprint }
   Client saves: { domain: "lumina.io", fingerprint: "sha256..." }

2. All subsequent connections:
   Server sends: { public_key, fingerprint }
   Client verifies: fingerprint matches saved
   If mismatch: show warning, refuse to connect

3. Fingerprint verification:
   User can verify out-of-band (check website, social media)
   QR-code comparison for manual verification

4. Pinning:
   Client pins fingerprint per domain
   No expiry (until user manually unpins)
```

### PKI + Community CA (Phase 2)

```
Community CA (Lumina Foundation):
  - Non-profit organisation
  - Проверяет: владение доменом, контакт admin
  - Выпускает: сертификат для lumina://{domain}:9443
  - CRL: список отозванных сертификатов
  - OCSP: проверка статуса в реальном времени

Trust criteria:
  - Domain ownership (DNS TXT or WHOIS verification)
  - Admin contact validation (email or PGP)
  - No logging of messages (community enforcement)
  - Revocation: at any time, with reason

Certificate chain:
  Lumina Root CA (offline) -> Domain Intermediate (online) -> Server cert
```

### Split-brain resolution

```
Problem: Two servers claim @alice:lumina.io with different IK.

Resolution (Phase 2):
  - Domain owner controls DNS -> can prove ownership
  - lumina.io admin signs: "lumina.io server IK = <fingerprint>"
  - Published at: https://lumina.io/.well-known/lumina-server
  - Federation: compare server IK with well-known
  - If mismatch: federation refused

Phase 3: Blockchain anchor
  - SHA-256 of .well-known -> published on-chain (ENS or similar)
  - Any client can verify: server == blockchain == well-known
  - Immutable, no DNS hijack possible
```

### Federation audit

```
Message integrity:
  - Server A -> Server B: { encrypted_blob, sender_signature }
  - Server B НЕ МОЖЕТ модифицировать (E2EE с IK отправителя)
  - Server B delivery: { receipt, server_B_sig }
  - Server A может проверить: "Server B confirms delivery (not modification)"

Transparency log (Phase 3):
  - Federation handshakes: { domain_A, domain_B, timestamp, IK_A, IK_B }
  - Публикуется в append-only log
  - Любой может проверить: "servers A and B agreed to federate at time T"
  - Мониторинг: аудит неавторизованных федераций
```

---

## 8. SIDE-CHANNEL PROTECTION

### 8a. Timing attacks

```rust
// Constant-time сравнение подписей
use subtle::ConstantTimeEq;

pub fn verify_constant_time(signature: &[u8], expected: &[u8]) -> bool {
    signature.ct_eq(expected).into()
}

// Rust ecosystem:
// - subtle: constant-time operations (ct_eq, ct_gt, ct_lt, ct_select, ct_swap)
// - dalek-*: все операции constant-time (Curve25519 scalar multiplication)
// - aead-*: ChaCha20-Poly1305 и AES-GCM — constant-time

// ВАЖНО: не использовать обычное сравнение для HMAC/подписей
// ⚠️ BAD:
if mac == expected_mac { ... }  // timing leak
// ✅ GOOD:
use subtle::ConstantTimeEq;
if mac.ct_eq(&expected_mac).into() { ... }

// Rust compiler: не оптимизирует constant-time код
// (даже в release mode, core::ptr::write_volatile предотвращает оптимизацию)
```

### 8b. Memory attacks

```rust
// zeroize: зануление памяти при drop
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(ZeroizeOnDrop)]
pub struct CryptoState {
    root_key: [u8; 32],
    chain_key: [u8; 32],
    // Drop -> zeroize все поля
}

// mlock: запрет swap для приватных данных
#[cfg(unix)]
pub fn mlock_memory<T: AsRef<[u8]>>(data: &T) -> Result<()> {
    let ptr = data.as_ref().as_ptr();
    let len = data.as_ref().len();
    let ret = unsafe { libc::mlock(ptr as *const std::ffi::c_void, len) };
    if ret == 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}

// Windows: VirtualLock (через winapi)
#[cfg(windows)]
pub fn mlock_memory<T: AsRef<[u8]>>(data: &T) -> Result<()> {
    let ptr = data.as_ref().as_ptr();
    let len = data.as_ref().len();
    let ret = unsafe { winapi::um::memoryapi::VirtualLock(
        ptr as *mut std::ffi::c_void, len
    ) };
    if ret != 0 { Ok(()) } else { Err(std::io::Error::last_os_error()) }
}
```

### 8c. Platform-specific

```
iOS:
  - Secure Enclave: ключи живут в SE, CPU не имеет доступа
  - IK хранится в Secure Enclave (если A7+)
  - X3DH выполняется в SE? Нет, SE не поддерживает X25519
  - Fallback: Keychain + zeroize

Android:
  - TEE (Trusted Execution Environment): через Keystore + KeyMint
  - StrongBox (dedicated secure chip): Pixel 3+, Samsung S9+
  - IK в StrongBox (если доступно)
  - X25519 в TEE через KeyStore.beginOperation()

Desktop:
  - Software-only: Intel SGX не рекомендуется (LVI)
  - AMD SEV: для server-side (неapplicable)
  - Apple Silicon: Secure Enclave (как iOS)
  - Windows: TPM 2.0 для HKDF, не для ECDH
```

---

## 9. FULL SEALED SENDER (Phase 2)

### Архитектура

```
Current (Phase 1, Partial Sealed Sender):
  Alice -> Server: { from: "@alice:lumina.io", to: "@bob:lumina.io", encrypted_blob }
  Server знает: отправителя и получателя

Future (Phase 2, Full Sealed Sender):
  Alice -> Server: { delivery_token, to: "@bob:lumina.io", encrypted_blob }
  Server знает: получателя, не знает отправителя
  Server может: rate limit anonymous users (token bucket per token)
```

### Anonymous credential flow

```rust
// Server-side anonymous credential issuance
// 1. Authentication (knows identity initially)
// 2. Issue blind signature credential
// 3. Client unblinds -> anonymous credential
// 4. Use credential for each message (zero-knowledge proof: "I am a valid user")

// Simplified: RSA blind signatures (не quantum-safe, но простой)
// Phase 2: BBS+ signatures (поддерживают selective disclosure)
// Phase 3: post-quantum anonymous credentials (lattice-based)

pub struct AnonymousCredential {
    pub blinded_token: Vec<u8>,
    pub server_signature: Vec<u8>,
    pub expiry: i64,
}
```

### Rate limiting без identity

| Method | How it works | Pros | Cons |
|--------|-------------|------|------|
| **Proof of Work** (Signal) | Hashcash: find partial SHA-256 preimage | Decentralized | Battery drain on mobile |
| **Cumulative limits** (Session) | Rate limit per IP + token bucket | Simple | IP can be shared (NAT) |
| **Anonymous tokens** (Privacy Pass) | Blind-issuance tokens, 1 msg = 1 token | Low overhead | Requires token issuance |

**Решение Phase 2:** Anonymous tokens (Privacy Pass-style).
Server issues 100 tokens/hour per authenticated session.
Client spends 1 token per message (without revealing identity).
Spent tokens cannot be linked to issuance.

### Spam resistance

```
1. New account: 10 tokens/hour (strict)
2. Account age > 30 days: 100 tokens/hour (normal)
3. Verified account (email/phone, optional): 500 tokens/hour
4. Report spam: token budget reduced
5. CAPTCHA: required for new accounts before first token issuance
```

---

## 10. AUDIT AND VERIFICATION

### Protocol audit

```
Internal audit (before each release):
  - Code review: каждый crypto change reviewed 2+ dev
  - Property-based testing: proptest for X3DH, DR, SSS
  - Fuzzing: cargo-fuzz for envelope parsing, crypto operations
  - KAT (Known Answer Tests): verify against official test vectors

External audit:
  - Phase 1: Trail of Bits (~$150K, 4 weeks)
    Scope: X3DH, Double Ratchet, Key management, Auth
  - Phase 2: NCC Group (~$200K, 6 weeks)
    Scope: Kyber integration, Federation, Sender Keys
  - Phase 3: Cure53 (~$250K, 8 weeks)
    Scope: Full Sealed Sender, Cover traffic, WoT

Bug bounty:
  - HackerOne private program (Phase 1)
  - Public program (Phase 2)
  - Rewards: $500-$50,000
  - Scope: crypto implementation, protocol design, infrastructure
```

### Implementation audit

```rust
// Rust-specific:
// cargo audit -> dependency vulnerabilities
// cargo clippy -- -W clippy::pedantic -> code quality
// cargo miri test -> undefined behavior detection
// cargo test -- --test-threads=1 --nocapture KAT -> Known Answer Tests
// cargo fuzz run fuzz_envelope -> fuzzing

// Unsafe blocks: ЗАПРЕЩЕНЫ в crypto модулях
// #![deny(unsafe_code)] — enforced by CI
// Единственное исключение: mlock (libc FFI)
```

### Transparency

```
Open Source:
  - Протокол: CC BY 4.0
  - Клиент: AGPLv3 (защита от proprietary форков)
  - Сервер: AGPLv3 (любые модификации должны быть открыты)
  - Federation spec: CC BY 4.0 (протокол — не код)

Reproducible builds (Phase 2):
  - Deterministic compilation: rustc + same compiler version
  - Source hash in binary metadata
  - CI publishes SHA-256 of each release

Binary transparency (Phase 3):
  - All released binaries hashed and signed
  - Published to sigstore (Rekor transparency log)
  - Client verifies binary against transparency log
```

---

## OPEN QUESTIONS (для Prompt #4: Базы данных и хранение)

1. **Session state persistence:** Double Ratchet state хранить в
   SQLite на клиенте или in-memory (с восстановлением при каждом открытии)?

2. **Encrypted backup:** Как шифровать backup переписки для
   восстановления на новом устройстве? Seed-based или separate backup key?

3. **Server-side key DB:** PostgreSQL схема для ключей?
   - `identity_keys`, `signed_pre_keys`, `one_time_pre_keys`
   - Partition by user_id? TTL for keys?

4. **Redis для Rate limiting:** Как хранить token buckets?
   - Per-user: `rate_limit:{user_id}` -> { tokens, last_refill }
   - TTL: 1 hour для неактивных пользователей

5. **MinIO encryption:** Server-side encryption (SSE-S3) для media?
   - Уже E2EE — нужно ли дополнительное шифрование на сервере?
   - SSE-S3 для compliance (GDPR, data at rest)

6. **Client SQLite:** Схема для хранения сообщений, ключей, sessions?
   - WAL mode для concurrent access?
   - Encrypted SQLite (SQLCipher) или filesystem-level encryption?

7. **Message retention:** Как долго сервер хранит очереди сообщений?
   - 30 дней? 90 дней? Бесконечно (пока не доставлено)?
   - Auto-delete после ack?

8. **Database migrations:** sqlx migrate vs diesel migrations?
   - Compile-time SQL verification (sqlx)
   - Rollback strategy

9. **Key backup frequency:** Как часто клиент должен пополнять OTPK?
   - Background sync: раз в час при открытом приложении
   - Push notification: при остатке < threshold

10. **Crypto audit logging:** Какие события логировать?
    - Key rotation, Device revocation, Recovery attempt
    - НЕ логировать: сообщения, ключи, сессии
    - Retention: 90 дней
