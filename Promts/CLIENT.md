# Lumina — Спецификация клиентских приложений

---

## 1. АРХИТЕКТУРА КЛИЕНТА (общая для всех платформ)

### 1a. Многоуровневая архитектура

```
┌──────────────────────────────────────────────────────────────────┐
│                     PRESENTATION LAYER (UI)                       │
│  iOS: SwiftUI Views        Android: Compose Screens              │
│  Desktop: Leptos Components   Web: Leptos Components             │
├──────────────────────────────────────────────────────────────────┤
│                     BUSINESS LOGIC LAYER                          │
│  iOS: ObservableObject     Android: ViewModel + StateFlow        │
│  Desktop: Leptos Signals   Web: Leptos Signals                   │
├──────────────────────────────────────────────────────────────────┤
│                      DATA LAYER                                    │
│  Repository Pattern: Local DB + Remote API                         │
│  iOS: SQLite.swift / GRDB   Android: Room / raw SQLite             │
│  Desktop: rusqlite          Web: IndexedDB                         │
├──────────────────────────────────────────────────────────────────┤
│                      CRYPTO LAYER                                   │
│  X3DH | Double Ratchet | Key Management | HKDF-SHA256              │
│  Шифрование: ChaCha20-Poly1305 | Ed25519 | X25519                  │
├──────────────────────────────────────────────────────────────────┤
│                      NETWORK LAYER                                  │
│  WebTransport (QUIC) | WebSocket fallback | HTTP/2 | Push           │
└──────────────────────────────────────────────────────────────────┘
```

#### Shared vs Platform-специфичный код

```
┌─────────────────────────────────────┐
│         SHARED RUST CORE             │
│  (lumina-core crate)                │
│                                     │
│  • Protobuf types (prost)           │
│  • X3DH + Double Ratchet            │
│  • Key management                    │
│  • Sync protocol                     │
│  • SQLite schema                     │
│  • Crypto primitives                 │
└──────────────────┬──────────────────┘
                   │ FFI
    ┌──────────────┼──────────────┐
    │              │              │
    ▼              ▼              ▼
┌──────────┐ ┌──────────┐ ┌──────────────┐
│   iOS    │ │ Android  │ │  Desktop     │
│  SwiftUI │ │ Compose  │ │  Tauri+Leptos│
│ cbindgen │ │ UniFFI   │ │ direct Rust  │
└──────────┘ └──────────┘ └──────┬───────┘
                                 │
                           ┌─────▼──────┐
                           │  Web (WASM)│
                           │  Leptos    │
                           │ wasm-pack  │
                           └────────────┘
```

### 1b. State management

```
Единый подход: платформенно-idiomatic с общей бизнес-логикой.

iOS:
  @Observable class ChatViewModel {
      @Published var conversations: [Conversation] = []
      @Published var messages: [Message] = []
      @Published var focusMode: FocusMode = .off
      @Published var onlineContacts: Set<String> = []
      
      private let dataRepo: DataRepository
      private let syncService: SyncService
      private let presenceService: PresenceService
  }

Android:
  class ChatViewModel @Inject constructor(
      private val dataRepo: DataRepository,
      private val syncService: SyncService,
      private val presenceService: PresenceService
  ) : ViewModel() {
      val conversations: StateFlow<List<Conversation>>
      val messages: StateFlow<List<Message>>
      val focusMode: StateFlow<FocusMode>
      val onlineContacts: StateFlow<Set<String>>
  }

Desktop/Web (Leptos):
  #[component]
  fn ChatList() -> impl IntoView {
      let conversations = create_resource(|| (), |_| data_repo::get_conversations());
      let online = create_signal(HashSet::new());
      let focus_mode = create_signal(FocusMode::Off);
      // ...
  }
```

### 1c. Dependency injection

```
iOS:
  - Manual DI через конструкторы (нет Swinject для простоты)
  - ServiceLocator для ключевых сервисов (Crypto, Network, DB)

Android:
  - Hilt для DI
  - @Singleton CryptoEngine, SyncService, DataRepository

Desktop/Web (Leptos):
  - Leptos context (provide_context / use_context)
  - Global state через сигналы

Пример Android Hilt:
  @Module
  @InstallIn(SingletonComponent::class)
  object AppModule {
      @Provides @Singleton
      fun provideCryptoEngine(): CryptoEngine = CryptoEngineImpl()
      
      @Provides @Singleton
      fun provideSyncService(engine: CryptoEngine): SyncService = 
          SyncServiceImpl(engine)
  }
```

---

## 2. iOS ПРИЛОЖЕНИЕ (SwiftUI)

### 2a. Структура проекта

```
Lumina/
├── LuminaApp.swift              // @main entry point
├── AppDelegate.swift            // Push notifications, background tasks
├── ContentView.swift            // Root TabView
│
├── Views/
│   ├── ChatList/
│   │   ├── ChatListView.swift
│   │   ├── ChatListRow.swift
│   │   └── ChatListToolbar.swift
│   ├── Conversation/
│   │   ├── ConversationView.swift
│   │   ├── MessageBubble.swift
│   │   ├── MessageInput.swift
│   │   ├── TypingIndicator.swift
│   │   └── OnlineStatusView.swift
│   ├── Contacts/
│   │   ├── ContactListView.swift
│   │   ├── ContactDetailView.swift
│   │   └── AddContactView.swift
│   ├── Settings/
│   │   ├── SettingsView.swift
│   │   ├── FocusModeView.swift
│   │   ├── QuietChatsView.swift
│   │   ├── DevicesView.swift
│   │   ├── SecurityView.swift
│   │   └── KeyVerificationView.swift
│   └── Components/
│       ├── AvatarView.swift
│       ├── BadgeView.swift
│       ├── TimerPicker.swift
│       └── QRCodeScanner.swift
│
├── ViewModels/
│   ├── ChatListViewModel.swift
│   ├── ConversationViewModel.swift
│   ├── ContactsViewModel.swift
│   ├── SettingsViewModel.swift
│   └── FocusModeViewModel.swift
│
├── Services/
│   ├── SyncService.swift
│   ├── CryptoService.swift        // FFI bridge to lumina-core
│   ├── NetworkService.swift        // WebTransport + WebSocket
│   ├── PushService.swift           // APNs + Notification Extension
│   ├── PresenceService.swift       // online/typing status
│   └── DataRepository.swift        // local DB + remote sync
│
├── Models/
│   ├── Conversation.swift
│   ├── Message.swift
│   ├── Contact.swift
│   ├── Device.swift
│   ├── KeyBundle.swift
│   └── FocusMode.swift
│
├── Store/
│   ├── KeychainStore.swift
│   └── DatabaseStore.swift         // SQLite.swift
│
├── Extensions/
│   ├── Date+Format.swift
│   └── Crypto+Helpers.swift
│
└── Resources/
    ├── Assets.xcassets
    └── lumina-core.xcframework     // prebuilt Rust framework
```

### 2b. Crypto integration

```
Решение: Rust core через cbindgen + Swift bridging header.

cbindgen generates C header from Rust:
  pub extern "C" fn x3dh_compute(...) -> *mut u8;
  pub extern "C" fn dr_encrypt(...) -> *mut u8;
  pub extern "C" fn dr_decrypt(...) -> *mut u8;

Swift wrapper:
  class CryptoService {
      private let queue = DispatchQueue(label: "crypto", qos: .userInitiated)
      
      func encrypt(plaintext: Data, sessionId: UUID) async throws -> Data {
          try await withCheckedThrowingContinuation { continuation in
              queue.async {
                  let result = dr_encrypt(...)
                  continuation.resume(returning: Data(bytes: result, count: ...))
              }
          }
      }
  }

Keychain access:
  private func storeIdentityKey(_ key: Data) {
      let query: [String: Any] = [
          kSecClass: kSecClassKey,
          kSecAttrApplicationTag: "com.lumina.identityKey",
          kSecAttrAccessible: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
          kSecValueData: key,
          kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom,
          kSecUseDataProtectionKeychain: true
      ]
      SecItemAdd(query as CFDictionary, nil)
  }

Secure Enclave:
  - IK: может храниться в Secure Enclave (kSecAttrTokenIDSecureEnclave)
  - X3DH: НЕ выполняется в SE (SE не поддерживает X25519)
  - ChaCha20: выполняется в CPU (Apple Silicon имеет ускорение)
```

### 2c. WebTransport

```
iOS 15+: NWConnection для WebTransport
  let params = NWParameters.quic(alpn: ["h3"])
  let connection = NWConnection(to: .hostPort(host: "lumina.io", port: 9443), 
                                using: params)
  connection.start(queue: .global())

iOS 16+: NWConnection with WebTransport sub-protocol
  let wtOptions = NWProtocolWebTransport.Options()
  wtOptions.subprotocol = "lumina-sync"

Fallback: WebSocket (URLSessionWebSocketTask)
  let ws = URLSession.shared.webSocketTask(with: URL(string: "wss://...")!)

Background behaviour:
  - App в фоне: push уведомления (APNs) через Notification Service Extension
  - App в foreground: WebTransport persistent connection
  - App background fetch: ограничено (iOS может не дать CPU time)

Notification Service Extension:
  - Расшифровывает push payload (preview)
  - Показывает уведомление с расшифрованным preview
```

### 2d. Offline mode

```
SQLite через GRDB (рекомендуется):
  - Swift-native API
  - WAL mode + concurrent reads
  - Database observation (ValueObservation) для UI updates
  - Migration: GRDB migrator

Database setup:
  var config = Configuration()
  config.prepareDatabase { db in
      try db.useWALMode()
      try db.execute(sql: "PRAGMA synchronous = NORMAL")
      try db.execute(sql: "PRAGMA cache_size = -64000")
  }
  let dbQueue = try DatabaseQueue(path: dbPath, configuration: config)

  try dbQueue.migrate { migrator in
      migrator.registerMigration("v1") { db in
          try db.create(table: "conversations") { t in ... }
          try db.create(table: "messages") { t in ... }
      }
  }

View observation:
  class ConversationViewModel: ObservableObject {
      @Published var messages: [Message] = []
      private var cancellable: AnyDatabaseCancellable?
      
      func observeMessages(conversationId: UUID) {
          cancellable = dbQueue.write { db in
              Message.filter(Column("conversationId") == conversationId)
                     .order(Column("createdAt").asc)
                     .asPublisher(of: [Message].self)
          }.sink { [weak self] messages in
              self?.messages = messages
          }
      }
  }
```

### 2e. UI/UX

```
Навигация:
  TabView {
      ChatListScreen()   .tabItem { Label("Chats", systemImage: "message") }
      ContactsScreen()   .tabItem { Label("Contacts", systemImage: "person.2") }
      SettingsScreen()   .tabItem { Label("Settings", systemImage: "gear") }
  }

Список чатов (ChatListView):
  List(conversations) { conversation in
      NavigationLink(destination: ConversationView(conv: conversation)) {
          ChatListRow(
              avatar: conversation.avatar,
              name: conversation.displayName,
              lastMessage: conversation.lastMessage,
              time: conversation.lastTimestamp.roundedToHour(),
              unreadCount: conversation.unreadCount,
              isOnline: onlineContacts.contains(conversation.peerId),
              isTyping: typingContacts.contains(conversation.peerId),
              isQuiet: conversation.isQuiet
          )
      }
      .swipeActions { Button("Mark Quiet") { markQuiet(conversation) } }
  }

Conversation (ConversationView):
  ScrollView {
      LazyVStack {
          ForEach(messages) { message in
              MessageBubble(message: message, isFromMe: message.isFromMe)
          }
          // Typing indicator
          if typingContacts.contains(conversation.peerId) {
              TypingIndicator()
          }
      }
  }
  .safeAreaInset(edge: .bottom) {
      MessageInput(onSend: sendMessage, onTyping: sendTypingIndicator)
  }
  .toolbar {
      // Online status + contact name
      ToolbarItem(placement: .principal) {
          VStack {
              Text(conversation.displayName).bold()
              if onlineContacts.contains(conversation.peerId) {
                  Text("online").font(.caption).foregroundColor(.green)
              } else {
                  Text("was online \(conversation.lastSeen.roundedToHour())")
                      .font(.caption).foregroundColor(.gray)
              }
          }
      }
  }

Режим "Фокус":
  Settings > Focus Mode
  Toggle: "Focus Mode"
  Timer: 30 min | 1 hour | 4 hours | Until turned off
  During focus: only priority 2 (urgent) notifications
  Status bar: focus icon + remaining time
  
  FocusModeView:
      List {
          Section("Timer") {
              Picker("Duration", selection: $focusDuration) {
                  Text("30 min").tag(30)
                  Text("1 hour").tag(60)
                  Text("4 hours").tag(240)
                  Text("Until off").tag(0)
              }
          }
          Section("Exceptions") {
              Toggle("Allow urgent (priority 2)", isOn: $allowUrgent)
              Toggle("Allow calls", isOn: $allowCalls)  // Phase 2
          }
          Section("Active") {
              Button("Start Focus Mode") { viewModel.startFocus() }
          }
      }

Тихие чаты:
  - Long-press context menu: "Mark as Quiet" / "Unmark Quiet"
  - Quiet icon: bell.slash.fill
  - No badge count for quiet chats
  - No notification sound
  - Silent push (no preview)
  - В списке: отдельная секция "Quiet" или muted style

Проверка отпечатка:
  Settings > Security > Verify Contact
  QR code scan: сканировать QR контакта
  Сравнение: "Safety numbers match!" или "Keys have changed!"

Device management:
  Settings > Devices
  Список: текущее устройство + другие
  Revoke: swipe to delete, confirm dialog
```

---

## 3. ANDROID ПРИЛОЖЕНИЕ (Kotlin + Jetpack Compose)

### 3a. Структура проекта

```
com.lumina.app/
├── LuminaApplication.kt           // Application class (Hilt)
├── MainActivity.kt                 // Single Activity
│
├── navigation/
│   ├── NavGraph.kt                 // Compose Navigation
│   └── Screen.kt                   // Sealed class of screens
│
├── ui/
│   ├── theme/
│   │   ├── Theme.kt                // Material 3 theme
│   │   ├── Color.kt
│   │   └── Type.kt
│   ├── chatlist/
│   │   ├── ChatListScreen.kt
│   │   ├── ChatListViewModel.kt
│   │   └── ChatListItem.kt
│   ├── conversation/
│   │   ├── ConversationScreen.kt
│   │   ├── ConversationViewModel.kt
│   │   ├── MessageBubble.kt
│   │   ├── MessageInput.kt
│   │   ├── TypingIndicator.kt
│   │   └── OnlineStatusBar.kt
│   ├── contacts/
│   │   ├── ContactsScreen.kt
│   │   └── ContactDetailScreen.kt
│   ├── settings/
│   │   ├── SettingsScreen.kt
│   │   ├── FocusModeScreen.kt
│   │   ├── QuietChatsScreen.kt
│   │   ├── DevicesScreen.kt
│   │   └── KeyVerificationScreen.kt
│   └── components/
│       ├── AvatarImage.kt
│       ├── BadgeCount.kt
│       └── QRCodeScanner.kt
│
├── data/
│   ├── repository/
│   │   ├── ChatRepository.kt
│   │   ├── ContactRepository.kt
│   │   └── KeyRepository.kt
│   ├── local/
│   │   ├── LuminaDatabase.kt       // Room Database
│   │   ├── dao/
│   │   │   ├── ConversationDao.kt
│   │   │   ├── MessageDao.kt
│   │   │   └── KeyDao.kt
│   │   └── entity/
│   │       ├── ConversationEntity.kt
│   │       ├── MessageEntity.kt
│   │       └── KeyEntity.kt
│   └── remote/
│       ├── SyncService.kt           // WebTransport client
│       ├── AuthApi.kt               // REST client
│       ├── KeyApi.kt                // Key exchange API
│       ├── MediaApi.kt              // Media upload/download
│       └── PresenceService.kt       // online/typing status
│
├── service/
│   ├── CryptoEngine.kt              // FFI bridge to lumina-core
│   ├── PushService.kt               // FCM + Notification Channels
│   └── BackgroundSyncWorker.kt      // WorkManager worker
│
├── model/
│   ├── Conversation.kt
│   ├── Message.kt
│   ├── Contact.kt
│   ├── FocusMode.kt
│   └── PresenceStatus.kt
│
└── di/
    ├── AppModule.kt                 // Hilt DI
    └── DatabaseModule.kt
```

### 3b. Crypto integration

```
Решение: Rust core через UniFFI (Mozilla).

UniFFI генерирует Kotlin binding из .udl файла:
  // lumina.udl
  namespace lumina_core {};
  
  [Error]
  enum CryptoError { EncryptionFailed, DecryptionFailed, InvalidKey };
  
  interface CryptoEngine {
      [Throws=CryptoError]
      sequence<u8> x3dh_compute(sequence<u8> identity_priv, ...);
      
      [Throws=CryptoError]
      sequence<u8> dr_encrypt(sequence<u8> plaintext, ...);
      
      [Throws=CryptoError]
      sequence<u8> dr_decrypt(sequence<u8> ciphertext, ...);
  };

Android Keystore:
  val keyGen = KeyPairGenerator.getInstance("EC", "AndroidKeyStore")
  keyGen.initialize(
      KeyGenParameterSpec.Builder("lumina_ik", PURPOSE_SIGN or PURPOSE_VERIFY)
          .setAlgorithmParameterSpec(ECGenParameterSpec("Ed25519"))
          .setIsStrongBoxBacked(true)       // если StrongBox доступен
          .setUserAuthenticationRequired(true)  // биометрия
          .build()
  )
  val keyPair = keyGen.generateKeyPair()

X25519 в TEE:
  val spec = KeyGenParameterSpec.Builder("lumina_spk", PURPOSE_AGREE_KEY)
      .setAlgorithmParameterSpec(ECGenParameterSpec("X25519"))
      .setIsStrongBoxBacked(true)
      .build()
  // Android 12+ поддерживает X25519 в Keystore
  // Android < 12: software fallback через lumina-core

WorkManager для OTPK top-up:
  class OTPKTopUpWorker(context: Context, params: WorkerParameters) : 
      CoroutineWorker(context, params) {
      
      override suspend fun doWork(): Result {
          val status = keyApi.getStatus()
          if (status.needsTopUp) {
              val newKeys = cryptoEngine.generateOTPK(100 - status.total)
              keyApi.uploadOTPK(newKeys)
          }
          return Result.success()
      }
  }
  
  // Schedule: every hour
  val request = PeriodicWorkRequestBuilder<OTPKTopUpWorker>(1, TimeUnit.HOURS)
      .setConstraints(Constraints(requiredNetworkType = NetworkType.CONNECTED))
      .build()
```

### 3c. WebTransport

```
Cronet (Google's QUIC/HTTP3 stack):
  val cronetEngine = CronetEngine.Builder(context)
      .setStoragePath(cacheDir.absolutePath)
      .enableHttp2(true)
      .enableQuic(true)
      .build()

WebTransport via Cronet experimental API:
  // Требуется Cronet 110+, experimental API
  val wt = cronetEngine.webTransport()
      .url("wt://lumina.io:9443/wt/sync")
      .addHeader("Authorization", "Bearer $token")
      .build()

Fallback: OkHttp WebSocket
  val client = OkHttpClient.Builder()
      .build()
  val ws = client.newWebSocket(
      Request.Builder().url("wss://lumina.io:9444/ws/sync").build(),
      object : WebSocketListener() { ... }
  )

Foreground Service:
  // Persistent WebTransport connection
  // Android 12+: Foreground service with notification
  // Android 8.0+: Background service limits
  // Решение: foreground service + FCM high-priority push
  class SyncService : Service() {
      override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
          startForeground(NOTIFICATION_ID, createNotification())
          connectWebTransport()
          return START_STICKY
      }
  }

Push:
  // FCM data messages (onMessageReceived in Service Worker)
  // Notification channels:
  //   "messages"  - default sound, preview
  //   "important" - high priority, alert sound
  //   "urgent"    - urgent, alert + vibration
  //   "quiet"     - no sound, no preview, no badge
```

### 3d. Offline mode

```
Room (Рекомендуется):
  @Database(entities = [ConversationEntity::class, MessageEntity::class, ...], 
            version = 1)
  abstract class LuminaDatabase : RoomDatabase() {
      abstract fun conversationDao(): ConversationDao
      abstract fun messageDao(): MessageDao
      abstract fun keyDao(): KeyDao
  }

  Room.databaseBuilder(context, LuminaDatabase::class.java, "lumina.db")
      .setJournalMode(JournalMode.WRITE_AHEAD_LOGGING)
      .build()

Room vs raw SQLite:
  ┌────────────┬─────────────────┬──────────────────┐
  │            │  Room             │ raw SQLite       │
  ├────────────┼─────────────────┼──────────────────┤
  │ Type-safe  │ ✅ (compile-time) │ ❌ (raw cursors) │
  │ Flow       │ ✅ + Flow        │ ⚠️ manual        │
  │ Migration  │ ✅ built-in       │ ❌ manual        │
  │ Performance│ ⭐⭐             │ ⭐⭐⭐            │
  │ Complexity │ Низкая           │ Средняя           │
  └────────────┴─────────────────┴──────────────────┘
  
  Решение: Room для основных моделей, raw SQLite для crypto session state.

Sync on reconnect:
  class ChatRepository @Inject constructor(
      private val messageDao: MessageDao,
      private val syncService: SyncService,
      private val cryptoEngine: CryptoEngine
  ) {
      fun observeMessages(convId: String): Flow<List<Message>> =
          messageDao.observeByConversation(convId)
      
      suspend fun sync() {
          val lastId = messageDao.getLastMessageId()
          val delta = syncService.sync(lastId)
          for (env in delta) {
              val msg = cryptoEngine.decrypt(env)
              messageDao.insert(msg)
          }
      }
  }
```

### 3e. UI/UX

```
Навигация:
  NavHost(navController) {
      composable(Screen.ChatList.route) { ChatListScreen() }
      composable(Screen.Conversation.route + "/{convId}") { backStackEntry ->
          ConversationScreen(convId = backStackEntry.arguments?.getString("convId"))
      }
      composable(Screen.Contacts.route) { ContactsScreen() }
      composable(Screen.Settings.route) { SettingsScreen() }
      composable(Screen.FocusMode.route) { FocusModeScreen() }
      composable(Screen.Devices.route) { DevicesScreen() }
      composable(Screen.KeyVerification.route) { KeyVerificationScreen() }
  }

ChatListScreen:
  @Composable
  fun ChatListScreen(viewModel: ChatListViewModel = hiltViewModel()) {
      val conversations by viewModel.conversations.collectAsStateWithLifecycle()
      
      LazyColumn {
          items(conversations, key = { it.id }) { conv ->
              ChatListItem(
                  conversation = conv,
                  isOnline = viewModel.onlineContacts.contains(conv.peerId),
                  isTyping = viewModel.typingContacts.contains(conv.peerId),
                  onClick = { navController.navigate("conversation/${conv.id}") },
                  onLongClick = { showMenu(conv) }
              )
          }
      }
  }

ConversationScreen:
  @Composable
  fun ConversationScreen(convId: String, viewModel: ConversationViewModel = hiltViewModel()) {
      val messages by viewModel.messages.collectAsStateWithLifecycle()
      val isOnline by viewModel.isOnline.collectAsStateWithLifecycle()
      val isTyping by viewModel.isTyping.collectAsStateWithLifecycle()
      
      Scaffold(
          topBar = {
              TopAppBar(
                  title = {
                      Column {
                          Text(conversation.name)
                          OnlineStatusBar(isOnline = isOnline, isTyping = isTyping)
                      }
                  }
              )
          },
          bottomBar = {
              MessageInput(onSend = viewModel::sendMessage, 
                          onTyping = viewModel::sendTypingIndicator)
          }
      ) { padding ->
          LazyColumn(modifier = Modifier.padding(padding)) {
              items(messages, key = { it.id }) { msg ->
                  MessageBubble(message = msg)
              }
              if (isTyping) {
                  item { TypingIndicator() }
              }
          }
      }
  }

OnlineStatusBar:
  @Composable
  fun OnlineStatusBar(isOnline: Boolean, isTyping: Boolean) {
      when {
          isTyping -> Text("typing...", 
              fontSize = 12.sp, color = MaterialTheme.colorScheme.primary)
          isOnline -> Text("online", 
              fontSize = 12.sp, color = Color.Green)
          else -> Text("was online recently", 
              fontSize = 12.sp, color = Color.Gray)
      }
  }

Режим "Фокус":
  BottomSheet:
      Title: "Focus Mode"
      Duration: chips (30m / 1h / 4h / Custom)
      Custom: TimePicker
      Button: "Start Focus"
      Active: persistent notification "Focus Mode: 45m remaining"

Тихие чаты:
  ChatListItem: muted icon (notifications_off)
  Context menu: "Mute" / "Unmute"
  Duration: 8h / 1d / Always
  Quiet chats: dimmed style, no badge
  Settings > Quiet Chats: список заглушенных чатов

Проверка отпечатка:
  QR scanner: CameraX + ML Kit barcode scanning
  Result: checkmark (keys match) or warning (keys changed)
  Action: verify manually (compare numbers)
```

---

## 4. DESKTOP ПРИЛОЖЕНИЕ (Tauri + Leptos)

### 4a. Архитектура Tauri

```
lumina-desktop/
├── src-tauri/                     // Rust backend
│   ├── Cargo.toml
│   ├── src/
│   │   ├── main.rs                // Tauri entry, plugins
│   │   ├── commands/
│   │   │   ├── auth.rs            // login, register, logout
│   │   │   ├── messages.rs        // send, sync, ack
│   │   │   ├── crypto.rs          // encrypt, decrypt, keygen
│   │   │   ├── media.rs           // upload, download, cache
│   │   │   ├── presence.rs        // online status, typing
│   │   │   └── settings.rs        // focus mode, quiet chats
│   │   ├── core/
│   │   │   ├── sync.rs
│   │   │   ├── network.rs         // quinn WebTransport
│   │   │   └── db.rs              // rusqlite
│   │   └── tray.rs                // system tray
│   └── icons/
│
├── src/                           // Leptos frontend (WASM)
│   ├── main.rs
│   ├── app.rs                     // Root component + router
│   ├── pages/
│   │   ├── chat_list.rs
│   │   ├── conversation.rs
│   │   ├── contacts.rs
│   │   └── settings.rs
│   ├── components/
│   │   ├── message_bubble.rs
│   │   ├── message_input.rs
│   │   ├── typing_indicator.rs
│   │   ├── online_status.rs
│   │   ├── focus_mode.rs
│   │   └── qr_scanner.rs
│   ├── state/
│   │   ├── chat_state.rs
│   │   ├── presence_state.rs
│   │   └── settings_state.rs
│   └── styles/
│       └── app.css                 // Tailwind CSS
│
├── Cargo.toml                     // workspace with lumina-core
├── tailwind.config.js
└── package.json                    // Tauri CLI + dev scripts
```

### 4b. Tauri Commands (IPC)

```rust
// Tauri command: send message
#[tauri::command]
async fn send_message(
    app: AppHandle,
    state: State<'_, AppState>,
    conversation_id: String,
    plaintext: String,
) -> Result<MessageReceipt, String> {
    let crypto = state.crypto.lock().await;
    let session = state.db.get_session(&conversation_id)?;
    let ciphertext = crypto.encrypt(plaintext.as_bytes(), &session)?;
    let receipt = state.network.send(ciphertext, &conversation_id).await?;
    state.db.insert_outgoing(&receipt)?;
    Ok(receipt)
}

// Tauri command: send typing indicator
#[tauri::command]
async fn send_typing(conversation_id: String) -> Result<(), String> {
    // Отправляем TypingFrame через WebTransport Stream 0
    // Сообщаем контакту: пользователь печатает
    state.network.send_typing(&conversation_id).await?;
    Ok(())
}

// Tauri event: incoming message
#[derive(Clone, Serialize)]
struct IncomingMessage {
    conversation_id: String,
    sender_id: String,
    preview: String,
}

// App -> Frontend event
app.emit("message:incoming", IncomingMessage { ... });

// Frontend listens:
// window.listen("message:incoming", (event) => { ... })
```

### 4c. Crypto integration

```rust
// Прямой вызов lumina-core (без FFI)
use lumina_core::crypto::{X3DH, DoubleRatchet};
use lumina_core::keychain::{Keychain, PlatformKeychain};

#[tauri::command]
async fn encrypt_message(
    plaintext: Vec<u8>,
    session_id: String,
) -> Result<Vec<u8>, String> {
    let keychain = PlatformKeychain::new()?;
    let session = db::get_session(&session_id)?;
    let mut dr = DoubleRatchet::from_session(session);
    let ciphertext = dr.encrypt(&plaintext, &[])
        .map_err(|e| e.to_string())?;
    db::save_session(dr.to_session())?;
    Ok(ciphertext)
}
```

### 4d. WebTransport

```rust
// quinn в Tauri backend
use quinn::{Endpoint, ClientConfig, ServerConfig};

async fn connect_webtransport(domain: &str, token: &str) -> Result<Connection> {
    let mut endpoint = Endpoint::client("0.0.0.0:0".parse().unwrap())?;
    endpoint.set_default_client_config(ClientConfig::new(
        Arc::new(rustls::ClientConfig::builder()
            .with_safe_defaults()
            .with_no_root_store()
            .with_single_cert(certs, key)?)
    ));
    let connect = endpoint.connect(
        (domain, 9443).into(),
        "lumina.io"
    )?;
    let conn = connect.await?;
    Ok(conn)
}

// WebTransport sub-protocol поверх QUIC
// Stream 0: control (auth, typing, heartbeat)
// Stream 2: sync messages
// Stream 4: media upload
```

### 4e. UI/UX (Leptos + Tailwind)

```rust
#[component]
fn ChatList() -> impl IntoView {
    let conversations = create_resource(|| (), |_| get_conversations());
    let online_contacts = expect_context::<PresenceState>().online;
    let typing_contacts = expect_context::<PresenceState>().typing;

    view! {
        <div class="flex flex-col h-screen">
            <header class="p-4 border-b">
                <h1 class="text-xl font-bold">"Lumina"</h1>
            </header>
            <main class="flex-1 overflow-y-auto">
                <Suspense fallback=|| view! { <p>"Loading..."</p> }>
                    {move || conversations.get().map(|convs| {
                        convs.into_iter().map(|conv| {
                            let is_online = online_contacts.get().contains(&conv.peer_id);
                            let is_typing = typing_contacts.get().contains(&conv.peer_id);
                            view! {
                                <ChatListItem 
                                    conversation=conv.clone()
                                    is_online
                                    is_typing
                                    on_click=move || navigate_to_conversation(conv.id)
                                />
                            }
                        }).collect::<Vec<_>>()
                    })}
                </Suspense>
            </main>
        </div>
    }
}

#[component]
fn OnlineStatus(is_online: bool, is_typing: bool, last_seen: i64) -> impl IntoView {
    match (is_typing, is_online) {
        (true, _) => view! { <span class="text-xs text-primary">"typing..."</span> },
        (_, true) => view! { <span class="text-xs text-green-500">"online"</span> },
        _ => view! { 
            <span class="text-xs text-gray-500">
                {format!("was online {}", format_timestamp_rounded(last_seen))}
            </span> 
        },
    }
}

// Keyboard shortcuts:
//   Ctrl+N: new conversation
//   Ctrl+K: search
//   Ctrl+F: search in conversation
//   Esc: close/back
//   Ctrl+Shift+F: toggle focus mode
```

---

## 5. WEB ПРИЛОЖЕНИЕ (WASM + Leptos)

### 5a. Архитектура

```
lumina-web/
├── Cargo.toml
├── src/
│   ├── main.rs                    // WASM entry point
│   ├── app.rs                     // Root component
│   ├── pages/
│   │   ├── chat_list.rs
│   │   ├── conversation.rs
│   │   ├── contacts.rs
│   │   └── settings.rs
│   ├── components/
│   │   ├── message_bubble.rs
│   │   ├── typing_indicator.rs
│   │   └── online_status.rs
│   ├── worker/
│   │   └── service_worker.rs       // (JS, built separately)
│   ├── storage/
│   │   └── indexed_db.rs           // indexed_db wrapper
│   └── crypto/
│       └── web_crypto.rs           // Web Crypto API bindings
│
├── static/
│   ├── index.html
│   ├── manifest.json
│   └── sw.js                       // Service Worker
│
└── package.json
```

### 5b. Crypto integration

```
Решение: Web Crypto API + Rust WASM для криптографии.

│ Критерий │ Web Crypto API  │ Rust WASM          │
│──────────│─────────────────│────────────────────│
│ Audit    │ ⭐⭐⭐ (FIPS)   │ ⭐⭐⭐ (our code)  │
│ X25519   │ ❌ (ECDH P-256)│ ✅ (x25519-dalek)  │
│ Ed25519  │ ⭐⭐ (не все)  │ ✅ (ed25519-dalek) │
│ ChaCha20 │ ✅              │ ✅ (chacha20)      │
│ Bundle   │ 0 KB            │ ~200 KB (wasm)     │
│ Consistency│ ❌ (diff API) │ ✅ (same as mobile)│
│ Performance│ ⭐⭐⭐        │ ⭐⭐              │

Решение: Rust WASM для консистентности с другими платформами.
Web Crypto API только для:
  - pbkdf2 (key derivation)
  - random number generation (crypto.getRandomValues)
  - AES-GCM (encrypted IndexedDB storage)

// wasm-bindgen imports
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = crypto)]
    fn get_random_values(arr: &mut [u8]);
}

// Rust crypto, compiled to WASM
use lumina_core::crypto::{x3dh, double_ratchet, ...};
// Same code as iOS, Android, Desktop
```

### 5c. WebTransport

```
// WebTransport API (Chrome 97+, Edge 97+)
const wt = new WebTransport('https://lumina.io:9443/wt/sync');
await wt.ready;

// Auth in first stream
const control = wt.createBidirectionalStream();
const writer = control.writable.getWriter();
await writer.write(encodeAuthFrame(token, deviceId));

// Sync stream
const sync = wt.createBidirectionalStream();
// ... receive/send messages

Fallback: WebSocket
  const ws = new WebSocket('wss://lumina.io:9444/ws/sync');
  ws.onopen = () => ws.send(encodeFrame(FrameType.Auth, { token }));
  ws.onmessage = (event) => handleFrame(decodeFrame(event.data));

Browser support:
  ┌────────────┬────────────────┬──────────────────┐
  │ Browser    │ WebTransport   │ WebSocket        │
  ├────────────┼────────────────┼──────────────────┤
  │ Chrome 97+ │ ✅             │ ✅               │
  │ Edge 97+   │ ✅             │ ✅               │
  │ Firefox    │ ❌ (behind flag)│ ✅               │
  │ Safari     │ ❌             │ ✅               │
  │ Brave      │ ✅ (Chrome)    │ ✅               │
  └────────────┴────────────────┴──────────────────┘
  
  Решение: WebTransport primary with WebSocket fallback.
```

### 5d. Push notifications

```
// Service Worker registration
if ('serviceWorker' in navigator && 'PushManager' in window) {
    const registration = await navigator.serviceWorker.register('/sw.js');
    const subscription = await registration.pushManager.subscribe({
        userVisibleOnly: true,
        applicationServerKey: urlBase64ToUint8Array(VAPID_PUBLIC_KEY)
    });
    // Send subscription to server
    await fetch('/api/v1/push/register', {
        method: 'POST',
        body: JSON.stringify({ subscription, platform: 'web' })
    });
}

// Service Worker: handle push
self.addEventListener('push', event => {
    const { encrypted_preview, conversation_hash, badge_count } = 
        event.data.json();
    
    // Расшифровываем preview (key from IndexedDB)
    event.waitUntil(decryptPreview(encrypted_preview).then(preview => {
        self.registration.showNotification('Lumina', {
            body: preview,
            data: { conversation_hash },
            badge: '/icon-72x72.png',
            silent: badge_count === 0  // тихие чаты
        });
    }));
});

// Notification click -> open conversation
self.addEventListener('notificationclick', event => {
    clients.openWindow(`/conversation/${event.notification.data.conversation_hash}`);
});
```

### 5e. Ограничения

```
Storage quota:
  - Chrome/Firefox: ~60% of disk, но не более 2GB
  - Safari: ~500MB (iOS)
  - При QuotaExceededError: evict oldest messages

No persistent private keys:
  - IK хранится в IndexedDB (encrypted), зануляется при закрытии
  - При каждом открытии: X3DH заново (fetch key bundles)
  - Root key: только в sessionStorage (zeroize on tab close)

Background behaviour:
  - Service Worker background sync: ограничено (Chrome позволяет periodic sync)
  - Push notifications: работают (браузер обрабатывает даже с закрытой страницей)
  - WebTransport: только когда страница открыта
  - Решение: push + poll on page open

CORS:
  - API Gateway: Access-Control-Allow-Origin: https://web.lumina.io
  - WebTransport: не подвержен CORS (QUIC)
  - WebSocket: не подвержен CORS
```

---

## 6. SHARED RUST CORE (lumina-core)

### 6a. Что выносим в shared crate

```rust
// Cargo.toml
[package]
name = "lumina-core"
version = "0.1.0"
edition = "2024"

[dependencies]
# Crypto
ed25519-dalek = "2"
x25519-dalek = "2"
chacha20poly1305 = "0.10"
hkdf = "0.12"
sha2 = "0.10"
rand = "0.8"
zeroize = { version = "1", features = ["serde"] }

# Protocol
prost = "0.13"
serde = { version = "1", features = ["derive"] }
serde_json = "1"

# Storage
rusqlite = { version = "0.31", features = ["bundled"] }
chrono = "0.4"

# Utilities
uuid = { version = "1", features = ["v7"] }
thiserror = "2"

// === Modules ===

// lumina-core/src/
// ├── lib.rs
// ├── crypto/
// │   ├── mod.rs              // re-exports
// │   ├── x3dh.rs             // X3DH key agreement
// │   ├── double_ratchet.rs   // Double Ratchet state machine
// │   ├── sender_keys.rs      // Group chats (Phase 2)
// │   ├── key_store.rs        // Key generation, rotation, storage
// │   └── pq.rs               // Kyber hybrid (Phase 2)
// ├── protocol/
// │   ├── mod.rs
// │   ├── envelope.proto      // Protobuf definitions
// │   └── envelope.rs         // prost-generated types
// ├── sync/
// │   ├── mod.rs
// │   ├── sync_manager.rs     // delta sync logic
// │   └── pending_queue.rs    // offline send queue
// ├── storage/
// │   ├── mod.rs
// │   ├── schema.rs           // SQLite table definitions
// │   ├── migrations.rs       // schema migrations
// │   ├── conversation.rs     // CRUD for conversations
// │   ├── message.rs          // CRUD for messages
// │   └── session.rs          // CRUD for DR sessions
// └── platform/
//     ├── mod.rs
//     ├── keychain.rs         // trait Keychain
//     └── network.rs          // trait NetworkTransport
```

### 6b. Platform abstractions (traits)

```rust
// === Key Storage trait ===
#[async_trait]
pub trait KeyStorage: Send + Sync {
    async fn store_identity_key(&self, key: &IdentityKeyPair) -> Result<()>;
    async fn load_identity_key(&self) -> Result<IdentityKeyPair>;
    async fn store_pre_key(&self, key: &PreKeyPair) -> Result<()>;
    async fn load_pre_keys(&self, key_type: KeyType) -> Result<Vec<PreKeyPair>>;
    async fn delete_pre_key(&self, key_type: KeyType, key_id: u32) -> Result<()>;
    async fn wipe_all(&self) -> Result<()>;
}

// === Network Transport trait ===
#[async_trait]
pub trait NetworkTransport: Send + Sync {
    async fn connect(&self, url: &str, token: &str) -> Result<SessionId>;
    async fn send_message(&self, envelope: &Envelope) -> Result<Receipt>;
    async fn sync(&self, last_id: &Option<Uuid>) -> Result<Vec<Envelope>>;
    async fn send_typing(&self, conversation_id: &Uuid) -> Result<()>;
    async fn send_presence(&self, status: PresenceStatus) -> Result<()>;
    async fn disconnect(&self) -> Result<()>;
}

// === Database Storage trait ===
pub trait DbStorage: Send + Sync {
    fn get_conversations(&self) -> Result<Vec<Conversation>>;
    fn get_messages(&self, conv_id: &Uuid, limit: u32, offset: u32) -> Result<Vec<Message>>;
    fn insert_message(&self, msg: &Message) -> Result<()>;
    fn get_session(&self, conv_id: &Uuid, device_id: &Uuid) -> Result<SessionState>;
    fn save_session(&self, session: &SessionState) -> Result<()>;
    fn get_pending_messages(&self) -> Result<Vec<OutgoingMessage>>;
    fn delete_pending(&self, message_id: &Uuid) -> Result<()>;
}
```

### 6c. FFI boundaries

```
iOS (cbindgen):
  // Rust exports:
  #[no_mangle]
  pub extern "C" fn lumina_x3dh_compute(
      identity_priv: *const u8,
      identity_pub: *const u8,
      ephemeral: *const u8,
      bob_identity: *const u8,
      bob_spk: *const u8,
      bob_otpk: *const u8,
  ) -> *mut u8;  // returns 32-byte shared secret
  
  // Generated C header -> Swift bridging
  // Compiled as: staticlib -> .a -> XCFramework

Android (UniFFI):
  // .udl definition -> Kotlin bindings
  // UniFFI generates:
  //   - lumina-core.kt (Kotlin class)
  //   - lumina-core-jvm (JNI bridge)
  // Build: cargo uniffi-bindgen generate src/lumina.udl --language kotlin

Desktop:
  // Direct Rust dependency (no FFI)
  // Tauri backend uses lumina-core directly
  // No overhead, same types

Web (wasm-pack):
  // wasm-bindgen -> wasm32-unknown-unknown
  // compiled with wasm-pack build --target web
  // ~200KB wasm bundle (gzip ~60KB)
  // Import in JS: import init, { x3dh_compute } from './lumina_core.js'
```

### 6d. Build system

```yaml
# CI build matrix
# .github/workflows/build.yml
jobs:
  lumina-core:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build --release -p lumina-core

  lumina-ios:
    runs-on: macos-latest
    steps:
      - run: cargo build --release --target aarch64-apple-ios
      - run: cargo build --release --target aarch64-apple-ios-sim
      - run: xcodebuild -create-xcframework ...

  lumina-android:
    runs-on: ubuntu-latest
    steps:
      - run: cargo build --release --target aarch64-linux-android
      - run: cargo uniffi-bindgen generate ...
      - run: ./gradlew assembleRelease

  lumina-desktop:
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest, windows-latest]
    steps:
      - run: cargo tauri build

  lumina-web:
    runs-on: ubuntu-latest
    steps:
      - run: wasm-pack build --target web
      - run: npm run build
```

---

## 7. OFFLINE MODE И SYNC

### 7a. Sync strategy (все платформы)

```
Sequence: App opens -> Sync
  ┌────────┐          ┌────────┐          ┌────────┐
  │ Client │          │ Server │          │ SQLite │
  └────┬───┘          └────┬───┘          └────┬───┘
       │                   │                   │
       │ 1. Open app       │                   │
       │──────────────────►│                   │
       │                   │                   │
       │ 2. WebTransport   │                   │
       │   handshake       │                   │
       │◄──────────────────│                   │
       │                   │                   │
       │ 3. SyncRequest    │                   │
       │   { last_message  │                   │
       │     _id from DB } │                   │
       │──────────────────►│                   │
       │                   │                   │
       │ 4. Query delta    │                   │
       │   (messages > id) │                   │
       │                   │                   │
       │ 5. SyncResponse   │                   │
       │   { messages,     │                   │
       │     has_more }    │                   │
       │◄──────────────────│                   │
       │                   │                   │
       │ 6. Decrypt each   │                   │
       │   message with DR │                   │
       │                   │                   │
       │ 7. Insert into    │                   │
       │   local SQLite    │                   │
       │─────────────────────────────────────►│
       │                   │                   │
       │ 8. Ack            │                   │
       │   { message_ids } │                   │
       │──────────────────►│                   │
       │                   │                   │
```

### 7b. Offline send

```
Sequence: Send while offline
  ┌────────┐          ┌────────┐          ┌──────────────┐
  │ User   │          │ Client │          │ pending_msgs │
  └────┬───┘          └────┬───┘          └──────┬───────┘
       │                   │                     │
       │ 1. Send message   │                     │
       │──────────────────►│                     │
       │                   │                     │
       │ 2. Encrypt with   │                     │
       │   DR (chain keys  │                     │
       │   from SQLite)    │                     │
       │                   │                     │
       │ 3. Store in       │                     │
       │   pending_messages│                     │
       │──────────────────────────────────────►  │
       │                   │                     │
       │ 4. Show "sending" │                     │
       │   in UI           │                     │
       │◄──────────────────│                     │
       │                   │                     │
       │ 5. Reconnect       │                    │
       │   (WebTransport)  │                     │
       │                   │                     │
       │ 6. Send all       │                     │
       │   pending         │                     │
       │──────────────────►│ (server)            │
       │                   │                     │
       │ 7. Receipt        │                     │
       │◄──────────────────│                     │
       │                   │                     │
       │ 8. Update status  │                     │
       │   "sent" in UI    │                     │
       │                   │                     │
       │ 9. Delete from    │                     │
       │   pending         │                     │
       │──────────────────────────────────────►  │
```

### 7c. Presence system (online + typing)

```
Как в Telegram:

Online status:
  - Пользователь A: подключается к WebTransport
  - Server публикует: "user A is connected"
  - Клиент A отправляет heartbeat каждые 30s
  - Server: "user A was online X minutes ago"
  - Если heartbeat пропущен (60s): status = "offline", 
    server запоминает round(last_seen, 1min)

Typing indicator:
  - Пользователь A начинает печатать
  - Клиент A отправляет TypingFrame на Stream 0
    { conversation_id, is_typing: true }
  - Server relays всем устройствам B
  - Клиент B показывает "typing..." под именем контакта
  - Typing timeout: 5 секунд (авто-отмена)
  - При отправке сообщения: автоматически прекращаем "typing"
  - Server: если TypingFrame не было 5s -> "typing" исчезает

Transport:
  // Control Stream (Stream 0) — низкая задержка
  // TypingFrame:
  //   TypingFrame {
  //       conversation_id: Uuid,
  //       is_typing: bool,
  //       timestamp: i64
  //   }
  // 
  // PresenceFrame:
  //   PresenceFrame {
  //       status: Online, Offline, Idle,
  //       last_seen: i64  // rounded to 1 min
  //   }

UI поведение:
  - В списке чатов: зелёный индикатор "online" рядом с именем
  - Если не online: "was online at 14:00" (как Telegram)
  - Typing: "typing..." вместо последнего сообщения
  - В Conversation: status bar под именем контакта
  - Privacy: пользователь может скрыть online status
    (Settings > Privacy > Who can see my online status)
```

### 7d. Background sync

```
iOS:
  - Background Fetch: UIApplication.setMinimumBackgroundFetchInterval(
      UIApplication.backgroundFetchIntervalMinimum)
  - OS вызывает fetch раз в ~15-30 минут
  - Fetch: SyncRequest, decrypt, local notification if new
  - Push: APNs через Notification Service Extension

Android:
  - WorkManager PeriodicWorkRequest (15 min minimum)
  - Constraints: NetworkType.CONNECTED
  - FCM data messages: onMessageReceived в Service
  - Foreground Service для persistent WebTransport

Desktop:
  - Tauri system tray + background process
  - Period sync: каждые 5 минут (когда приложение свёрнуто)
  - Desktop notifications при новых сообщениях

Web:
  - Service Worker periodic sync (Chrome: every 12h max)
  - Push notifications через Web Push API
  - При открытии: sync from last_id
```

---

## 8. UI/UX ПРИНЦИПЫ

### 8a. Экранная структура

```
┌────────────────────────────────────────────┐
│  Tab 1: CHATS                              │
│────────────────────────────────────────────│
│  🔍 Search conversations                   │
│────────────────────────────────────────────│
│  👤 Alice            online     "Hello!"  │
│  👤 Bob              typing...  "How are" │
│  👤 Carol            was online 15:30   📷│
│────────────────────────────────────────────│
│  ── Quiet ──                              │
│  🔇 Dave             was online 10:00   ✓│
│────────────────────────────────────────────│
│  ＋ New conversation                      │
└────────────────────────────────────────────┘

┌────────────────────────────────────────────┐
│  Conversation with Alice          ◀──      │
│  online                             ⋮      │
│────────────────────────────────────────────│
│                                            │
│  ┌────────────────────── 10:00 ──┐         │
│  │ Hello!                         │         │
│  │                         ✓✓     │         │
│  └────────────────────────────────┘         │
│                                            │
│  ┌ 11:00 ───────────────────────┐          │
│  │ How are you?                  │          │
│  │                        ✓✓     │          │
│  └────────────────────────────────┘         │
│                                            │
│  ┌────────────────────── 11:01 ──┐         │
│  │ I'm fine, thanks!             │         │
│  │                         ✓✓     │         │
│  └────────────────────────────────┘         │
│                                            │
│  typing...                                  │
│                                            │
│────────────────────────────────────────────│
│  📎 📷 🎤  │  Message...  │  ➤            │
└────────────────────────────────────────────┘

┌────────────────────────────────────────────┐
│  Settings                           ◀──    │
│────────────────────────────────────────────│
│  🔒 Account                                │
│     @alice:lumina.io                       │
│────────────────────────────────────────────│
│  🎯 Focus Mode                             │
│     Off │ 30m │ 1h │ 4h                    │
│────────────────────────────────────────────│
│  🔇 Quiet Chats                  3 muted   │
│────────────────────────────────────────────│
│  📱 Devices                      2 active  │
│────────────────────────────────────────────│
│  🔐 Privacy & Security                    │
│     Online status: Everyone │ My contacts  │
│     Read receipts: ON │ OFF                │
│────────────────────────────────────────────│
│  ⚙️ General                                │
│     Theme: System │ Light │ Dark           │
│────────────────────────────────────────────│
│  📞 Contact Us                             │
│  🔓 Open Source                            │
│  ℹ️ Version 1.0.0                         │
└────────────────────────────────────────────┘
```

### 8b. Принципы осознанности

```
1. Нет бесконечных лент: только чаты (как Telegram)
   - Нет stories, нет каналов в ленте (Phase 3: отдельная вкладка)
   - Нет рекомендаций, нет "People Nearby"
   - Нет рекламы

2. Online status (как Telegram):
   - Показывается в списке чатов: зелёный "online"
   - В чате: под именем контакта
   - Если не online: "was online at HH:MM"
   - Settings > Privacy > Last Seen & Online:
     * Everybody
     * My Contacts
     * Nobody
     * Exceptions (добавить/исключить)

3. Typing indicator (как Telegram):
   - В списке чатов: "typing..." вместо последнего сообщения
   - В чате: анимированный индикатор "..."
   - Показывается только когда контакт печатает
   - Автоматически исчезает через 5s бездействия

4. Read receipts:
   - По умолчанию: ON (как Telegram)
   - Опционально: OFF (per conversation)
   - Двойная галочка ✓✓ для прочитанных
   - Если read receipts OFF: только одна галочка ✓

5. Focus Mode:
   - Toggle в таб-баре или quick action
   - Timer: 30m / 1h / 4h / Until turned off
   - Во время Focus: только priority 2 (urgent) уведомления
   - Visual indicator: status bar icon
   - Focus mode автоматически выключается по таймеру

6. Quiet chats:
   - Long press -> "Mute"
   - Duration: 8h / 1d / Forever
   - Muted: no sound, no vibration, no badge
   - В списке: отдельная секция "Quiet"
   - Push: silent (no preview)
```

### 8c. Privacy settings

```
Settings > Privacy & Security:

  Online status:
    [Everybody] [My Contacts] [Nobody]
    * Nobody: вы не видите online других, они не видят ваш

  Read receipts:
    [ON] [OFF]
    * ON: double check ✓✓
    * OFF: single check ✓

  Typing indicator:
    [ON] [OFF]
    * ON: контакт видит, когда вы печатаете
    * OFF: контакт не видит

  Profile photo:
    [Everybody] [My Contacts] [Nobody]

  Key verification:
    [Verify with contact] -> QR scanner
    [Safety numbers] -> hex comparison

  Devices:
    [Current device] (this device)
    [iPhone 15 Pro] - last active: today 16:00
    [Desktop] - last active: yesterday 10:00
    [Revoke] button per device

  Focus Mode:
    [Start Focus]
    Duration: 30m | 1h | 4h | Until off
    Allow urgent: [ON]
```

---

## 9. ТЕСТИРОВАНИЕ И ОТЛАДКА

### 9a. Unit tests (lumina-core)

```rust
#[cfg(test)]
mod tests {
    use super::*;

    // Known Answer Tests (KAT) for X3DH
    #[test]
    fn test_x3dh_known_answers() {
        // Test vectors from Signal Protocol specification
        let alice_ik = IdentityKeyPair::from_bytes(&KAT_ALICE_IK);
        let bob_ik = IdentityKeyPair::from_bytes(&KAT_BOB_IK);
        let bob_spk = PreKeyPair::from_bytes(&KAT_BOB_SPK);
        let bob_otpk = PreKeyPair::from_bytes(&KAT_BOB_OTPK);

        let sk = x3dh_compute_alice(&alice_ik, &bob_ik, &bob_spk, Some(&bob_otpk));
        assert_eq!(sk, KAT_EXPECTED_SK);
    }

    // Double Ratchet round-trip
    #[test]
    fn test_double_ratchet_roundtrip() {
        let shared = [0u8; 32];
        let alice_dh = StaticSecret::random();
        let bob_dh = StaticSecret::random();
        let bob_pub = PublicKey::from(&bob_dh);

        let mut alice_dr = DoubleRatchet::new(shared, alice_dh, bob_pub);
        let mut bob_dr = DoubleRatchet::new(shared, bob_dh, alice_pub);

        let plaintext = b"Hello, Lumina!";
        let ciphertext = alice_dr.encrypt(plaintext, b"").unwrap();
        let decrypted = bob_dr.decrypt(&ciphertext, 0, None, b"").unwrap();
        assert_eq!(plaintext.to_vec(), decrypted);
    }

    // Protobuf round-trip
    #[test]
    fn test_envelope_roundtrip() {
        let envelope = Envelope {
            message_id: Some(MessageId { uuid: vec![0; 16] }),
            encrypted_blob: vec![1, 2, 3],
            padded_length: 256,
            ..Default::default()
        };
        let bytes = envelope.encode_to_vec();
        let decoded = Envelope::decode(&bytes[..]).unwrap();
        assert_eq!(envelope.message_id, decoded.message_id);
        assert_eq!(envelope.encrypted_blob, decoded.encrypted_blob);
    }
}

// iOS: XCTest for Swift wrappers
// Android: JUnit for Kotlin wrappers
// Desktop/Web: cargo test
```

### 9b. Integration tests

```
End-to-end test:
  1. Start local test server (Docker Compose)
  2. Create user A (register flow)
  3. Create user B (register flow)
  4. A sends message to B (X3DH + DR)
  5. B syncs, decrypts
  6. Verify: B received correct plaintext

Multi-device test:
  1. User B registers on Device 1 (iOS)
  2. User B registers on Device 2 (Desktop)
  3. A sends message
  4. Device 1 receives, Device 2 receives
  5. Verify: both have the message

Offline test:
  1. User A online
  2. User B goes offline
  3. A sends message
  4. B comes online
  5. Verify: B receives message + correct lamport order

Presence test:
  1. User A connects
  2. User B sees A as "online"
  3. User A disconnects
  4. User B sees A as "was online at HH:MM"
  5. User A starts typing
  6. User B sees "typing..."
```

### 9c. Performance targets

```
│ Metric                │ Target          │ Criticality │
│───────────────────────│─────────────────│─────────────│
│ Cold start (mobile)   │ < 2s            │ High         │
│ Hot start (mobile)    │ < 500ms         │ High         │
│ Message send (E2EE)   │ < 100ms         │ High         │
│ Message receive       │ < 100ms         │ High         │
│ Sync (100 messages)   │ < 500ms         │ High         │
│ Typing indicator      │ < 50ms          │ Medium       │
│ Online status update  │ < 200ms         │ Medium       │
│ Memory (idle)         │ < 100MB         │ Medium       │
│ Memory (active chat)  │ < 200MB         │ Medium       │
│ App size (mobile)     │ < 50MB          │ Medium       │
│ WASM bundle           │ < 300KB (gzip)  │ Low          │
```

---

## OPEN QUESTIONS (для Prompt #6: Инфраструктура и DevOps)

1. **Desktop auto-update:** Tauri updater (built-in) или стороннее
   решение (Sparkle для macOS, Squirrel для Windows)?

2. **WebTransport vs WebSocket:** Как определять поддержку
   WebTransport у клиента? Feature detection с fallback?

3. **Service Worker (Web):** Как синхронизировать состояние между
   вкладками (BroadcastChannel API или SharedWorker)?

4. **iOS background fetch:** Реальное ограничение iOS —
   background fetch может не вызываться часами. Как гарантировать
   своевременную доставку?

5. **Android foreground service:** Нужен ли постоянный foreground
   service (notification) для WebTransport? Или только FCM?

6. **Multi-device typing:** Если A печатает на телефоне, а
   Desktop A тоже показывает "typing"? Как избежать двойных
   индикаторов?

7. **Typing privacy:** Должен ли быть toggle "Nobody can see
   when I'm typing" в настройках приватности?

8. **WebTransport in Tauri:** Возможно ли открыть WebTransport
   из Leptos frontend (браузерный контекст) или только через
   Tauri backend?

9. **Device-specific presence:** Если пользователь онлайн на
   десктопе, но не на телефоне — показывать "online" или
   "online from Desktop"?

10. **Focus mode sync:** Фокус-режим синхронизируется между
    устройствами? Если включил на телефоне — автоматически
    включить на десктопе?
