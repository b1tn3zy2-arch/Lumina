const App = {
  state: {
    loggedIn: false,
    userId: null,
    username: null,
    identityKey: null,
    token: null,
    activeConversation: null,
    conversations: [],
  },

  async init() {
    this.bindUI();
    await this.checkConnection();
    await this.loadIdentity();
    await this.checkAuth();
    setInterval(() => this.checkConnection(), 15000);

    const saved = localStorage.getItem('lumina-theme');
    if (saved === 'light' || saved === 'dark') {
      document.documentElement.setAttribute('data-theme', saved === 'light' ? 'light' : 'dark');
    }
  },

  bindUI() {
    document.querySelectorAll('.auth-tab').forEach(tab => {
      tab.addEventListener('click', () => this.switchAuthTab(tab.dataset.tab));
    });
    document.getElementById('register-form').addEventListener('submit', (e) => {
      e.preventDefault();
      this.handleRegister();
    });
    document.getElementById('login-form').addEventListener('submit', (e) => {
      e.preventDefault();
      this.handleLogin();
    });
    document.getElementById('logout-btn').addEventListener('click', () => this.handleLogout());
    document.getElementById('devices-btn').addEventListener('click', () => this.showDevices());
    document.getElementById('device-modal-close').addEventListener('click', () => this.hideDevices());
    document.querySelector('#device-modal .modal-overlay').addEventListener('click', () => this.hideDevices());
    document.getElementById('send-btn').addEventListener('click', () => this.handleSend());
    document.getElementById('message-input').addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey) { e.preventDefault(); this.handleSend(); }
    });

    const searchInput = document.getElementById('search-input');
    searchInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && searchInput.value.trim()) {
        this.addContact(searchInput.value.trim());
      }
    });
    searchInput.addEventListener('input', () => this.filterConversations(searchInput.value));

    document.getElementById('new-chat-btn').addEventListener('click', () => {
      document.getElementById('search-input').focus();
    });

    document.getElementById('theme-toggle').addEventListener('click', () => this.toggleTheme());

    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') this.hideDevices();
    });
  },

  async invoke(cmd, args = {}) {
    try {
      return await window.__TAURI__.core.invoke(cmd, args);
    } catch (e) {
      console.error(`Invoke ${cmd} failed:`, e);
      throw e;
    }
  },

  toggleTheme() {
    const html = document.documentElement;
    const isLight = html.getAttribute('data-theme') === 'light';
    html.setAttribute('data-theme', isLight ? 'dark' : 'light');
    localStorage.setItem('lumina-theme', isLight ? 'dark' : 'light');
  },

  showToast(message, type = 'success') {
    const container = document.getElementById('toast-container');
    const toast = document.createElement('div');
    toast.className = `toast ${type}`;
    toast.textContent = message;
    container.appendChild(toast);
    setTimeout(() => {
      toast.classList.add('removing');
      setTimeout(() => toast.remove(), 250);
    }, 3000);
  },

  async checkConnection() {
    const bar = document.getElementById('connection-bar');
    const text = document.getElementById('connection-text');
    try {
      bar.className = 'connection-bar connecting';
      text.textContent = 'Connecting...';
      const auth = await this.invoke('get_auth_status');
      if (auth.server_connected) {
        bar.className = 'connection-bar connected';
        text.textContent = auth.logged_in ? `Online` : 'Server connected';
        if (this.state.loggedIn) {
          document.getElementById('nav-user-status').textContent = 'online';
        }
      } else {
        bar.className = 'connection-bar disconnected';
        text.textContent = 'Server offline';
        if (this.state.loggedIn) {
          document.getElementById('nav-user-status').textContent = 'offline';
        }
      }
    } catch {
      bar.className = 'connection-bar disconnected';
      text.textContent = 'Server offline';
      if (this.state.loggedIn) {
        document.getElementById('nav-user-status').textContent = 'offline';
      }
    }
  },

  async loadIdentity() {
    try {
      const info = await this.invoke('get_identity');
      this.state.identityKey = info;
    } catch (e) {
      console.error('loadIdentity:', e);
    }
  },

  async checkAuth() {
    try {
      const status = await this.invoke('get_auth_status');
      this.state.loggedIn = status.logged_in;
      this.state.userId = status.user_id;
      if (status.logged_in) {
        this.showMainScreen();
        await this.loadConversations();
      }
    } catch (e) {
      console.error('checkAuth:', e);
    }
  },

  switchAuthTab(tab) {
    document.querySelectorAll('.auth-tab').forEach(t => t.classList.remove('active'));
    document.querySelector(`.auth-tab[data-tab="${tab}"]`).classList.add('active');
    document.getElementById('register-form').classList.toggle('hidden', tab !== 'register');
    document.getElementById('login-form').classList.toggle('hidden', tab !== 'login');
  },

  async handleRegister() {
    const username = document.getElementById('reg-username').value.trim();
    const seed = document.getElementById('reg-seed').value.trim();
    const device = document.getElementById('reg-device').value.trim();
    const btn = document.getElementById('register-btn');
    const errorEl = document.getElementById('register-error');
    if (!username || !seed) { errorEl.textContent = 'Fill all fields'; return; }
    if (username.length < 3) { errorEl.textContent = 'Username must be 3+ characters'; return; }
    btn.classList.add('loading');
    btn.disabled = true;
    errorEl.textContent = '';
    try {
      await this.invoke('init_identity', { params: { seed_phrase: seed } });
      await this.loadIdentity();
      const result = await this.invoke('register_user', {
        params: { username, seed_phrase: seed, device_name: device }
      });
      this.state.token = result.token;
      this.state.loggedIn = true;
      this.state.username = username;
      this.showMainScreen();
      await this.loadConversations();
      this.showToast(`Welcome, ${username}!`, 'success');
    } catch (e) {
      errorEl.textContent = String(e);
    } finally {
      btn.classList.remove('loading');
      btn.disabled = false;
    }
  },

  async handleLogin() {
    const username = document.getElementById('login-username').value.trim();
    const seed = document.getElementById('login-seed').value.trim();
    const device = document.getElementById('login-device').value.trim();
    const btn = document.getElementById('login-btn');
    const errorEl = document.getElementById('login-error');
    if (!username || !seed) { errorEl.textContent = 'Fill all fields'; return; }
    btn.classList.add('loading');
    btn.disabled = true;
    errorEl.textContent = '';
    try {
      await this.invoke('init_identity', { params: { seed_phrase: seed } });
      await this.loadIdentity();
      const result = await this.invoke('login_user', {
        params: { username, device_name: device }
      });
      this.state.token = result.token;
      this.state.loggedIn = true;
      this.state.username = username;
      this.showMainScreen();
      await this.loadConversations();
      this.showToast(`Welcome back, ${username}!`, 'success');
    } catch (e) {
      errorEl.textContent = String(e);
    } finally {
      btn.classList.remove('loading');
      btn.disabled = false;
    }
  },

  async handleLogout() {
    this.stopPolling();
    try {
      await this.invoke('logout_user');
    } catch (e) {
      console.error('logout failed:', e);
    }
    this.state.loggedIn = false;
    this.state.token = null;
    this.state.username = null;
    this.state.conversations = [];
    this.state.activeConversation = null;
    document.getElementById('auth-screen').classList.add('active');
    document.getElementById('main-screen').classList.remove('active');
    document.getElementById('register-error').textContent = '';
    document.getElementById('login-error').textContent = '';
    this.showToast('Signed out', 'success');
  },

  async showDevices() {
    document.getElementById('device-modal').classList.remove('hidden');
    await this.loadDevices();
  },

  hideDevices() {
    document.getElementById('device-modal').classList.add('hidden');
  },

  async loadDevices() {
    const list = document.getElementById('device-list');
    list.innerHTML = '<div class="empty-state"><span>Loading...</span></div>';
    try {
      const devices = await this.invoke('list_devices');
      if (!devices || devices.length === 0) {
        list.innerHTML = '<div class="empty-state"><span>No devices found</span></div>';
        return;
      }
      list.innerHTML = devices.map(d => {
        const isCurrent = d.current_session;
        const icon = this.deviceIcon(d.platform);
        const lastActive = d.last_active ? this.formatTime(d.last_active) : 'never';
        return `
          <div class="device-item">
            <div class="device-icon">${icon}</div>
            <div class="device-info">
              <div class="device-name">
                ${this.escapeHtml(d.device_name)}
                ${isCurrent ? '<span class="device-badge">Current</span>' : ''}
              </div>
              <div class="device-meta">
                ${this.escapeHtml(d.platform || 'unknown')} &middot; Last seen: ${lastActive}
              </div>
            </div>
            ${!isCurrent ? `<button class="revoke-btn" data-id="${d.device_id}">Revoke</button>` : ''}
          </div>
        `;
      }).join('');
      list.querySelectorAll('.revoke-btn').forEach(btn => {
        btn.addEventListener('click', () => this.revokeDevice(btn.dataset.id));
      });
    } catch (e) {
      list.innerHTML = `<div class="empty-state"><span>Error loading devices</span><small>${this.escapeHtml(String(e))}</small></div>`;
    }
  },

  async revokeDevice(deviceId) {
    if (!confirm('Revoke this device? It will be signed out immediately.')) return;
    try {
      await this.invoke('revoke_device', { deviceId });
      await this.loadDevices();
      this.showToast('Device revoked', 'success');
    } catch (e) {
      console.error('revoke failed:', e);
      this.showToast(`Failed to revoke: ${e}`, 'error');
    }
  },

  deviceIcon(platform) {
    switch ((platform || '').toLowerCase()) {
      case 'ios': return '\u{1F4F1}';
      case 'macos': return '\u{1F5A5}';
      case 'android': return '\u{1F4F2}';
      case 'web': return '\u{1F310}';
      case 'windows': return '\u{1F5B9}';
      case 'linux': return '\u{1F427}';
      default: return '\u{1F4BB}';
    }
  },

  showMainScreen() {
    document.getElementById('auth-screen').classList.remove('active');
    document.getElementById('main-screen').classList.add('active');
    document.getElementById('nav-username').textContent = this.state.username || 'User';
    document.getElementById('nav-user-status').textContent = 'online';
    if (this.state.token) this.startPolling();
  },

  async addContact(username) {
    try {
      await this.invoke('add_contact', { params: { username } });
      await this.loadConversations();
      document.getElementById('search-input').value = '';
      const conv = this.state.conversations.find(c => c.peer_user_id === username);
      if (conv) this.openConversation(conv);
    } catch (e) {
      console.error('addContact:', e);
      const conv = this.state.conversations.find(c => c.peer_user_id === username);
      if (conv) this.openConversation(conv);
    }
  },

  async loadConversations() {
    try {
      const convs = await this.invoke('get_conversations');
      this.state.conversations = convs;
      this.renderConversations();
    } catch (e) {
      console.error('loadConversations:', e);
    }
  },

  renderConversations() {
    const list = document.getElementById('conversation-list');
    const convs = this.state.conversations;
    if (!convs || convs.length === 0) {
      list.innerHTML = `
        <div class="empty-state">
          <svg width="40" height="40" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5"><path d="M21 15a2 2 0 0 1-2 2H7l-4 4V5a2 2 0 0 1 2-2h14a2 2 0 0 1 2 2z"/></svg>
          <span>No conversations yet</span>
          <small>Search a username above to start</small>
        </div>`;
      return;
    }
    list.innerHTML = convs.map(c => {
      const name = c.peer_display_name || c.peer_user_id || 'Unknown';
      const initial = name.charAt(0).toUpperCase();
      const time = c.last_message_at ? this.formatTime(c.last_message_at) : '';
      const preview = c.last_message_text || 'No messages yet';
      const isActive = this.state.activeConversation &&
        this.bytesEqual(c.conversation_id, this.state.activeConversation.conversation_id);
      return `
        <div class="conversation-item ${isActive ? 'active' : ''}"
             data-conv-id="${this.bytesToHex(c.conversation_id)}"
             data-conv-json='${this.escapeJson(JSON.stringify(c))}'>
          <div class="avatar">${initial}</div>
          <div class="conv-info">
            <div class="conv-name">${this.escapeHtml(name)}</div>
            <div class="conv-preview">${this.escapeHtml(preview)}</div>
          </div>
          <div class="conv-meta">
            <div class="conv-time">${time}</div>
          </div>
        </div>
      `;
    }).join('');
    list.querySelectorAll('.conversation-item').forEach(el => {
      el.addEventListener('click', () => {
        this.openConversation(JSON.parse(el.dataset.convJson));
      });
    });
  },

  openConversation(conv) {
    this.state.activeConversation = conv;
    document.getElementById('chat-placeholder').classList.add('hidden');
    const chatView = document.getElementById('chat-view');
    chatView.classList.remove('hidden');
    const name = conv.peer_display_name || conv.peer_user_id || 'Unknown';
    document.getElementById('chat-partner-name').textContent = name;
    document.getElementById('chat-partner-status').textContent = 'offline';
    document.getElementById('chat-avatar').textContent = name.charAt(0).toUpperCase();
    const keyEl = document.getElementById('chat-partner-key');
    keyEl.textContent = '';
    document.getElementById('message-input').disabled = false;
    document.getElementById('send-btn').disabled = false;
    document.getElementById('message-input').focus();
    this.renderConversations();
    this.loadMessages(conv.conversation_id);
    this.startPolling();
  },

  async loadMessages(conversationId) {
    try {
      if (this.state.token) {
        const serverMsgs = await this.invoke('fetch_messages', {
          params: { conversationId, limit: 100, offset: 0 }
        });
        this.renderMessages(serverMsgs);
        return;
      }
    } catch (e) {
      console.log('Server fetch unavailable, using local:', e);
    }
    try {
      const msgs = await this.invoke('get_messages', {
        conversationId, limit: 100, offset: 0
      });
      this.renderMessages(msgs);
    } catch (e) {
      console.error('loadMessages:', e);
    }
  },

  renderMessages(msgs) {
    const list = document.getElementById('message-list');
    if (!msgs || msgs.length === 0) {
      list.innerHTML = '<div class="empty-state"><span>No messages yet</span><small>Send a message to start the conversation</small></div>';
      return;
    }
    const peerId = this.state.activeConversation?.peer_user_id || '';
    const isServerMsg = msgs[0].sender_id !== undefined;
    list.innerHTML = msgs.map(m => {
      let text, senderId;
      if (isServerMsg) {
        text = m.encrypted_blob ? this.bytesToStr(m.encrypted_blob) : '(empty)';
        senderId = m.sender_id;
      } else {
        text = m.plaintext ? this.bytesToStr(m.plaintext) : '(encrypted)';
        senderId = m.sender_user_id;
      }
      const isOutgoing = senderId !== peerId;
      const time = this.formatTime(m.created_at);
      return `
        <div class="message ${isOutgoing ? 'outgoing' : 'incoming'}" style="animation-delay: 0s">
          ${this.escapeHtml(text)}
          <div class="msg-time">${time}</div>
        </div>
      `;
    }).join('');
    setTimeout(() => { list.scrollTop = list.scrollHeight; }, 50);
  },

  startPolling() {
    this.stopPolling();
    this._retryInterval = setInterval(() => this.retryPendingMessages(), 15000);
    this._pollInterval = setInterval(() => {
      if (this.state.activeConversation && this.state.token) {
        this.loadMessages(this.state.activeConversation.conversation_id);
      }
    }, 5000);
  },

  async retryPendingMessages() {
    if (!this.state.token) return;
    try {
      const sent = await this.invoke('retry_pending_messages');
      if (sent > 0) {
        console.log(`Retried ${sent} pending messages`);
        if (this.state.activeConversation) {
          this.loadMessages(this.state.activeConversation.conversation_id);
        }
      }
    } catch (e) {
      // silently ignore — will retry next cycle
    }
  },

  stopPolling() {
    if (this._pollInterval) {
      clearInterval(this._pollInterval);
      this._pollInterval = null;
    }
    if (this._retryInterval) {
      clearInterval(this._retryInterval);
      this._retryInterval = null;
    }
  },

  async handleSend() {
    const input = document.getElementById('message-input');
    const text = input.value.trim();
    if (!text || !this.state.activeConversation) return;
    const convId = this.state.activeConversation.conversation_id;
    const recipient = this.state.activeConversation.peer_user_id;
    input.disabled = true;
    document.getElementById('send-btn').disabled = true;
    try {
      const result = await this.invoke('send_message', {
        params: { conversationId: convId, recipientUsername: recipient, plaintext: text }
      });
      const list = document.getElementById('message-list');
      const empty = list.querySelector('.empty-state');
      if (empty) empty.remove();
      const time = this.formatTime(result.created_at || Date.now());
      const msgEl = document.createElement('div');
      msgEl.className = 'message outgoing';
      msgEl.innerHTML = `${this.escapeHtml(text)}<div class="msg-time">${time}</div>`;
      list.appendChild(msgEl);
      setTimeout(() => { list.scrollTop = list.scrollHeight; }, 50);
      input.value = '';
    } catch (e) {
      console.error('send failed:', e);
      this.showToast('Send failed — offline', 'error');
      setTimeout(() => this.checkConnection(), 3000);
    } finally {
      input.disabled = false;
      document.getElementById('send-btn').disabled = false;
      input.focus();
    }
  },

  filterConversations(query) {
    document.querySelectorAll('.conversation-item').forEach(el => {
      const data = JSON.parse(el.dataset.convJson);
      const name = (data.peer_display_name || data.peer_user_id || '').toLowerCase();
      el.style.display = name.includes(query.toLowerCase()) ? '' : 'none';
    });
  },

  // ─── Helpers ───

  formatTime(ts) {
    if (!ts) return '';
    const d = new Date(ts);
    const now = new Date();
    const sameDay = d.toDateString() === now.toDateString();
    if (sameDay) return d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    const diffDays = Math.floor((now - d) / (1000 * 60 * 60 * 24));
    if (diffDays === 1) return 'Yesterday';
    if (diffDays < 7) return d.toLocaleDateString([], { weekday: 'short' });
    return d.toLocaleDateString([], { month: 'short', day: 'numeric' });
  },

  bytesToHex(bytes) {
    return Array.from(new Uint8Array(bytes)).map(b => b.toString(16).padStart(2, '0')).join('');
  },

  bytesEqual(a, b) {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) { if (a[i] !== b[i]) return false; }
    return true;
  },

  bytesToStr(bytes) {
    return new TextDecoder().decode(new Uint8Array(bytes));
  },

  strToBytes(str) {
    return Array.from(new TextEncoder().encode(str));
  },

  escapeHtml(str) {
    const div = document.createElement('div');
    div.textContent = str;
    return div.innerHTML;
  },

  escapeJson(str) {
    return str.replace(/'/g, '\\u0027');
  },
};

document.addEventListener('DOMContentLoaded', () => App.init());
