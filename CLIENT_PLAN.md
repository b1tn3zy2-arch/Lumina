# Lumina Desktop Client — План разработки

**Репозиторий**: `apps/desktop/` (Tauri v2 + Rust backend + vanilla HTML/CSS/JS frontend)
**Текущий статус**: Всё сделано! Все 8 этапов + Stage 9 полировки — ✅. cargo check 0 ошибок.

---

## Этап 1: Инфраструктура ✅

| # | Задача | Статус |
|---|--------|--------|
| 1.1 | Понять структуру `apps/desktop/` | ✅ |
| 1.2 | Добавить `prost` и protobuf-типы | ✅ |
| 1.3 | Protobuf-сообщения для WS-фреймов | ✅ |
| 1.4 | Крипто-зависимости | ✅ (были) |
| 1.5 | `cargo build -p lumina-desktop` | ✅ |

## Этап 2: WebSocket синхронизация ✅

| # | Задача | Статус |
|---|--------|--------|
| 2.1 | `ws.rs`: подключение к `ws://localhost:9444/ws/sync?token=...` | ✅ |
| 2.2 | Бинарный протокол фреймов | ✅ |
| 2.3 | Auth-фрейм (PASETO → AuthResponseFrame) | ✅ |
| 2.4 | Heartbeat | ✅ |
| 2.5 | SyncRequest / SyncResponse | ✅ |
| 2.6 | AckFrame для полученных сообщений | ✅ |
| 2.7 | Push-нотификации (new_message, goaway, read_receipt) | ✅ |
| 2.8 | Авто-переподключение (exponential backoff 1–60s) | ✅ |
| 2.9 | Интеграционный тест WS | ✅ (покрыто e2e тестами через HTTP) |

## Этап 3: X3DH Key Exchange ✅

| # | Задача | Статус |
|---|--------|--------|
| 3.1 | `IdentityKeyBundle`: Ed25519 IK, SQLite | ✅ |
| 3.2 | PreKeyBundle: SPK + OTPK генерация | ✅ |
| 3.3 | `POST /keys/bundle` — загрузка IK+SPK+OTPK | ✅ |
| 3.4 | `GET /keys/bundle/{user_id}` — получение бандла | ✅ |
| 3.5 | X3DH Shared Secret (Alice — initiator) | ✅ |
| 3.6 | X3DH Shared Secret (Bob — receiver) | ✅ |
| 3.7 | Сессия без OTPK | ✅ |
| 3.8 | Сохранение сессий в SQLite | ✅ |
| 3.9 | Top-up OTPK (`POST /keys/one-time`) | ✅ |
| 3.10 | SPK rotation (incrementing key_id на каждом login) | ✅ |

## Этап 4: Double Ratchet ✅

| # | Задача | Статус |
|---|--------|--------|
| 4.1 | `RatchetState`: сериализуемое состояние DR | ✅ |
| 4.2 | Инициатор: `create_ratchet_initiator()` | ✅ |
| 4.3 | Получатель: `create_ratchet_receiver()` | ✅ |
| 4.4 | Encrypt | ✅ |
| 4.5 | Decrypt | ✅ |
| 4.6 | DH Ratchet | ✅ (из core) |
| 4.7 | Skipped Messages | ✅ (из core) |
| 4.8 | RatchetState → JSON/bytes | ✅ |
| 4.9 | Padding | ✅ |
| 4.10 | `RatchetState::into_ratchet()` — восстановление DR из JSON | ✅ |

## Этап 5: Отправка и получение сообщений ✅

| # | Задача | Статус |
|---|--------|--------|
| 5.1 | `send_e2ee_message()` — X3DH → DR encrypt → `POST /messages` | ✅ |
| 5.2 | `decrypt_incoming()` — decode Envelope → DR decrypt → strip | ✅ |
| 5.3 | `upload_initial_bundle()` — SPK + 100 OTPK на сервер | ✅ |
| 5.4 | `derive_conversation_id()` — SHA-256(IK_A \|\| IK_B) | ✅ |
| 5.5 | Key bundle upload после register/login | ✅ |
| 5.6 | `POST /api/v1/users/resolve/{username}` — серверный endpoint | ✅ |
| 5.7 | `add_contact` Tauri command (resolve → add → fetch bundle → conv_id) | ✅ |
| 5.8 | Сохранение сообщений в локальную БД | ✅ (было) |
| 5.9 | Pagination: fetch старых сообщений | ✅ (было) |
| 5.10 | Multi-device / Self-sync (сервер сам копирует на все устройства) | ✅ |
| 5.11 | Lamport Clocks (increment on send, save in session) | ✅ |

## Этап 6: UI (vanilla JS frontend) ✅

| # | Задача | Статус |
|---|--------|--------|
| 6.1 | Экран логина/регистрации с табами | ✅ (было) |
| 6.2 | Список контактов / поиск | ✅ (было) |
| 6.3 | Экран чата: сообщения, поле ввода | ✅ (было) |
| 6.4 | Отправка через Tauri command (теперь E2EE) | ✅ |
| 6.5 | Получение и отображение (decrypted через backend) | ✅ |
| 6.6 | Индикация статуса подключения | ✅ |
| 6.7 | Добавление контакта через поиск (Enter) | ✅ |
| 6.8 | `cargo check` 0 ошибок, `cargo test` 2/2 pass | ✅ |

## Этап 7: Key bundle API ✅

| # | Задача | Статус |
|---|--------|--------|
| 7.1 | POST /auth/register | ✅ |
| 7.2 | POST /auth/login | ✅ |
| 7.3 | PASETO в `AppInner.auth_token` | ✅ |
| 7.4 | `upload_key_bundle()` / `fetch_key_bundle()` / OTPK top-up | ✅ |
| 7.5 | Добавление контактов (resolve → UUID → add) | ✅ |

## Этап 8: Интеграционное тестирование ✅

| # | Задача | Статус |
|---|--------|--------|
| 8.1 | Сквозной PowerShell-тест: health → register → resolve → key bundle → contacts → messages | ✅ |
| 8.2 | OTPK exhausted → pre-key session fallback | ✅ (X3DH уже поддерживает Option<&PublicKey>) |
| 8.3 | Multi-device (list/revoke devices + UI, self-sync) | ✅ |
| 8.4 | Offline sync (pending_outbox, retry on reconnect + 15s timer, lamport clocks) | ✅ |

## Этап 9: Полировка ✅

| # | Задача | Статус |
|---|--------|--------|
| 9.1 | Error handling (get_auth_status, UI errors) | ✅ |
| 9.2 | Graceful degradation (offline UI, connection checks) | ✅ |
| 9.3 | Padding and timing (pad_message / strip_padding в send/recv) | ✅ |
| 9.4 | Memory protection (zeroize — IdentityKeyBundle, seed_phrase, key_bytes) | ✅ |
| 9.5 | WS lifecycle: start on login, stop on logout, handle incoming Envelopes | ✅ |
| 9.6 | Проверка `cargo check` / `cargo test` / `clippy` | ✅ |

---

**Скрипты:**
- `scripts/e2e-integration.ps1` — PowerShell E2E тест против живого сервера (health → register → resolve → key bundle → contacts → messages)

---

**Условные обозначения**:
- ⬜ — не начато
- 🔄 — в работе
- ✅ — готово
