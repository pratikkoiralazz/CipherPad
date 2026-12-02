    // PWA Service Worker & Install Prompt Registration
    (function setupPWA() {
      const svgIcon = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 512 512"><rect width="512" height="512" rx="128" fill="#0F172A"/><path d="M256 88L392 148V252C392 340.8 333.6 416.8 256 440C178.4 416.8 120 340.8 120 252V148L256 88Z" fill="none" stroke="#94A3B8" stroke-width="20" stroke-opacity="0.45"/><rect x="184" y="240" width="144" height="112" rx="28" fill="#4F46E5"/><path d="M212 240V204C212 179.7 231.7 160 256 160C280.3 160 300 179.7 300 204V240" fill="none" stroke="#FFFFFF" stroke-width="20" stroke-linecap="round"/><circle cx="256" cy="288" r="14" fill="#FFFFFF"/><path d="M256 300V320" stroke="#FFFFFF" stroke-width="16" stroke-linecap="round"/></svg>`;
      const appleLink = document.createElement('link');
      appleLink.rel = 'apple-touch-icon';
      appleLink.href = 'data:image/svg+xml;charset=utf-8,' + encodeURIComponent(svgIcon);
      document.head.appendChild(appleLink);

      if ('serviceWorker' in navigator && window.location.protocol.startsWith('http')) {
        navigator.serviceWorker.register('./sw.js', { scope: './' }).catch(() => {});
      }

      window.addEventListener('beforeinstallprompt', (e) => {
        e.preventDefault();
        window.deferredInstallPrompt = e;
        const installBtn = document.getElementById('install-pwa-btn');
        if (installBtn) {
          installBtn.classList.remove('hidden');
          installBtn.classList.add('inline-flex');
        }
      });
    })();

    // Web Crypto Engine (PBKDF2, AES-GCM, TOTP 2FA & Recovery Key Hashing)
    const VaultCrypto = {
      bufToBase64(buf) {
        const bytes = new Uint8Array(buf);
        let binary = '';
        const chunkSize = 0x8000;
        for (let i = 0; i < bytes.length; i += chunkSize) {
          binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
        }
        return btoa(binary);
      },

      base64ToBuf(base64) {
        const binary = atob(base64);
        const bytes = new Uint8Array(binary.length);
        for (let i = 0; i < binary.length; i++) {
          bytes[i] = binary.charCodeAt(i);
        }
        return bytes;
      },

      randomBytes(length) {
        return crypto.getRandomValues(new Uint8Array(length));
      },

      async hashSecret(secret, saltBase64) {
        const enc = new TextEncoder();
        const combined = enc.encode(saltBase64 + ':' + secret);
        const hashBuf = await crypto.subtle.digest('SHA-256', combined);
        return this.bufToBase64(hashBuf);
      },

      async deriveKey(secret, saltBase64, extractable = false) {
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'PBKDF2' }, false, ['deriveKey']);
        return crypto.subtle.deriveKey(
          { name: 'PBKDF2', salt: this.base64ToBuf(saltBase64), iterations: 120000, hash: 'SHA-256' },
          keyMaterial,
          { name: 'AES-GCM', length: 256 },
          extractable,
          ['encrypt', 'decrypt']
        );
      },

      async encryptObject(key, obj) {
        const iv = this.randomBytes(12);
        const plaintext = new TextEncoder().encode(JSON.stringify(obj));
        const cipherBuf = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintext);
        return { iv: this.bufToBase64(iv), data: this.bufToBase64(cipherBuf) };
      },

      async decryptObject(key, payload) {
        const iv = this.base64ToBuf(payload.iv);
        const data = this.base64ToBuf(payload.data);
        const plainBuf = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
        return JSON.parse(new TextDecoder().decode(plainBuf));
      },

      generateRecoveryKey() {
        const alphabet = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
        const bytes = this.randomBytes(24);
        const blocks = [];
        for (let b = 0; b < 6; b++) {
          let block = '';
          for (let i = 0; i < 4; i++) block += alphabet[bytes[b * 4 + i] % alphabet.length];
          blocks.push(block);
        }
        return blocks.join('-');
      },

      normalizeRecoveryKey(raw) {
        return String(raw || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
      },

      base32ToBytes(base32) {
        const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
        const cleaned = String(base32 || '').toUpperCase().replace(/=+$/, '').replace(/[^A-Z2-7]/g, '');
        let bits = 0, value = 0;
        const out = [];
        for (let i = 0; i < cleaned.length; i++) {
          value = (value << 5) | alphabet.indexOf(cleaned[i]);
          bits += 5;
          if (bits >= 8) {
            out.push((value >>> (bits - 8)) & 255);
            bits -= 8;
          }
        }
        return new Uint8Array(out);
      },

      extractTotpSecret(raw) {
        const val = String(raw || '').trim();
        if (!val) return '';
        if (val.toLowerCase().startsWith('otpauth://')) {
          try {
            const url = new URL(val);
            return url.searchParams.get('secret') || '';
          } catch (_) {
            const m = val.match(/secret=([A-Za-z2-7]+)/i);
            return m ? m[1] : '';
          }
        }
        return val.replace(/\s+/g, '');
      },

      async generateTOTP(rawSecret) {
        const secret = this.extractTotpSecret(rawSecret);
        if (!secret) return null;
        const keyBytes = this.base32ToBytes(secret);
        if (!keyBytes.length) return null;

        const epoch = Math.floor(Date.now() / 1000);
        const counter = Math.floor(epoch / 30);
        const remaining = 30 - (epoch % 30);

        const counterBuf = new ArrayBuffer(8);
        const view = new DataView(counterBuf);
        view.setUint32(0, Math.floor(counter / 0x100000000));
        view.setUint32(4, counter >>> 0);

        const hmacKey = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
        const sig = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, counterBuf));
        const offset = sig[sig.length - 1] & 0x0f;
        const codeInt =
          ((sig[offset] & 0x7f) << 24) |
          ((sig[offset + 1] & 0xff) << 16) |
          ((sig[offset + 2] & 0xff) << 8) |
          (sig[offset + 3] & 0xff);
        const code = String(codeInt % 1000000).padStart(6, '0');
        return { code, remaining };
      }
    };

    // IndexedDB Encrypted Storage Layer
    const VaultDB = {
      dbName: 'CipherPadEncryptedDB',
      dbVersion: 1,
      db: null,

      async init() {
        return new Promise((resolve, reject) => {
          const req = indexedDB.open(this.dbName, this.dbVersion);
          req.onupgradeneeded = (e) => {
            const db = e.target.result;
            if (!db.objectStoreNames.contains('meta')) db.createObjectStore('meta', { keyPath: 'key' });
            if (!db.objectStoreNames.contains('items')) {
              const store = db.createObjectStore('items', { keyPath: 'id' });
              store.createIndex('type', 'type', { unique: false });
            }
          };
          req.onsuccess = (e) => { this.db = e.target.result; resolve(this.db); };
          req.onerror = (e) => reject(e.target.error);
        });
      },

      async getMeta(key) {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction('meta', 'readonly');
          const req = tx.objectStore('meta').get(key);
          req.onsuccess = () => resolve(req.result ? req.result.value : null);
          req.onerror = () => reject(req.error);
        });
      },

      async setMeta(key, value) {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction('meta', 'readwrite');
          const req = tx.objectStore('meta').put({ key, value });
          req.onsuccess = () => resolve();
          req.onerror = () => reject(req.error);
        });
      },

      async putItem(record) {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction('items', 'readwrite');
          const req = tx.objectStore('items').put(record);
          req.onsuccess = () => resolve();
          req.onerror = () => reject(req.error);
        });
      },

      async getItem(id) {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction('items', 'readonly');
          const req = tx.objectStore('items').get(id);
          req.onsuccess = () => resolve(req.result || null);
          req.onerror = () => reject(req.error);
        });
      },

      async deleteItem(id) {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction('items', 'readwrite');
          const req = tx.objectStore('items').delete(id);
          req.onsuccess = () => resolve();
          req.onerror = () => reject(req.error);
        });
      },

      async getAllEncryptedItems() {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction('items', 'readonly');
          const req = tx.objectStore('items').getAll();
          req.onsuccess = () => resolve(req.result || []);
          req.onerror = () => reject(req.error);
        });
      },

      async clearAll() {
        return new Promise((resolve, reject) => {
          const tx = this.db.transaction(['meta', 'items'], 'readwrite');
          tx.objectStore('meta').clear();
          tx.objectStore('items').clear();
          tx.oncomplete = () => resolve();
          tx.onerror = () => reject(tx.error);
        });
      }
    };

    // Global State
    const State = {
      isSetupMode: false,
      authMode: 'pin',
      pinBuffer: '',
      setupFirstPin: '',
      cryptoKey: null,
      authMeta: null,

      activeTab: 'notes',
      searchQuery: '',
      selectedNoteTag: 'All',
      selectedPwCategory: 'All',
      auditIssuesOnly: false,
      selectedAlbum: 'All',
      batchSelectMode: false,
      selectedPhotoIds: new Set(),

      notes: [],
      passwords: [],
      cards: [],
      photos: [],
      trash: [],
      photoAlbums: ['Personal', 'Documents & IDs', 'Receipts', 'PDFs'],
      photoThumbnailsRevealed: false,

      editingNotePinned: false,
      activeLightboxPhotoId: null,
      activePhotoObjectUrl: null,
      lightboxZoomed: false,

      pendingRecoveryKey: null,
      resetCountdownRemaining: 5,
      resetCountdownTimer: null,
      totpTicker: null,

      autoLockMinutes: 5,
      autoLockTimer: null,
      clipboardAutoClear: true,
      clipboardClearTimer: null
    };
    const PHOTO_ALBUMS_RECORD_ID = '__cipherpad_photo_albums__';

    // UI Helpers (Toasts, Confirm Dialog, Clipboard Auto-Clear, Formatters)
    function showToast(message, type = 'info') {
      const container = document.getElementById('toast-container');
      const toast = document.createElement('div');
      const accentColor = type === 'error'
        ? 'border-red-200 bg-red-50 text-red-900'
        : type === 'success'
        ? 'border-indigo-200 bg-white text-ink'
        : 'border-borderSubtle bg-white text-ink';

      const iconSvg = type === 'error'
        ? `<svg class="w-4 h-4 text-red-600 shrink-0" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M12 9v3.75m9-.75a9 9 0 11-18 0 9 9 0 0118 0zm-9 3.75h.008v.008H12v-.008z"/></svg>`
        : `<svg class="w-4 h-4 text-accent shrink-0" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M9 12.75L11.25 15 15 9.75M21 12a9 9 0 11-18 0 9 9 0 0118 0z"/></svg>`;

      toast.className = `pointer-events-auto flex items-center gap-2.5 px-4 py-3 rounded-2xl border shadow-card text-xs font-medium animate-fade-in ${accentColor}`;
      toast.innerHTML = `${iconSvg}<span class="leading-snug">${escapeHtml(message)}</span>`;
      container.appendChild(toast);

      setTimeout(() => {
        toast.style.opacity = '0';
        toast.style.transform = 'translateY(-4px)';
        toast.style.transition = 'all 0.2s ease';
        setTimeout(() => toast.remove(), 220);
      }, 2800);
    }

    function customConfirm({ title, message, confirmText = 'Delete', danger = true }) {
      return new Promise((resolve) => {
        const modal = document.getElementById('confirm-modal');
        document.getElementById('confirm-title').textContent = title;
        document.getElementById('confirm-message').textContent = message;
        const okBtn = document.getElementById('confirm-ok-btn');
        const cancelBtn = document.getElementById('confirm-cancel-btn');

        okBtn.textContent = confirmText;
        okBtn.className = danger
          ? 'px-4 py-2 text-sm font-medium text-white bg-red-600 hover:bg-red-700 rounded-xl transition shadow-subtle'
          : 'px-4 py-2 text-sm font-medium text-white bg-accent hover:bg-accentHover rounded-xl transition shadow-subtle';

        modal.classList.remove('hidden');
        modal.classList.add('flex');

        const cleanup = (result) => {
          modal.classList.add('hidden');
          modal.classList.remove('flex');
          okBtn.onclick = null;
          cancelBtn.onclick = null;
          resolve(result);
        };

        okBtn.onclick = () => cleanup(true);
        cancelBtn.onclick = () => cleanup(false);
      });
    }

    function escapeHtml(str) {
      if (!str) return '';
      return String(str)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#039;');
    }

    function copyTextToClipboard(text, label = 'Copied', isSensitive = false) {
      const textarea = document.createElement('textarea');
      textarea.value = text;
      textarea.style.position = 'fixed';
      textarea.style.opacity = '0';
      document.body.appendChild(textarea);
      textarea.select();
      try {
        document.execCommand('copy');
        if (isSensitive && State.clipboardAutoClear) {
          showToast(`${label} copied (clears in 30s)`, 'success');
          if (State.clipboardClearTimer) clearTimeout(State.clipboardClearTimer);
          State.clipboardClearTimer = setTimeout(() => {
            if (navigator.clipboard && navigator.clipboard.writeText) {
              navigator.clipboard.writeText('').catch(() => {});
            }
          }, 30000);
        } else {
          showToast(`${label} copied to clipboard`, 'success');
        }
      } catch (err) {
        showToast('Failed to copy text', 'error');
      }
      document.body.removeChild(textarea);
    }

    function formatDate(ts) {
      return new Date(ts).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
    }

    function formatBytes(bytes) {
      if (!bytes) return '0 KB';
      const k = 1024;
      const sizes = ['B', 'KB', 'MB', 'GB'];
      const i = Math.floor(Math.log(bytes) / Math.log(k));
      return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
    }

    function generateId() {
      return Date.now().toString(36) + '-' + Math.random().toString(36).substring(2, 9);
    }

    // Biometric WebAuthn Unlock Helpers
    async function enableBiometricUnlock() {
      if (!window.PublicKeyCredential || !State.cryptoKey) {
        showToast('Biometrics not supported on this browser/device', 'error');
        return;
      }
      try {
        const rawKey = await crypto.subtle.exportKey('raw', State.cryptoKey);
        const credId = VaultCrypto.randomBytes(32);
        await navigator.credentials.create({
          publicKey: {
            challenge: VaultCrypto.randomBytes(32),
            rp: { name: 'CipherPad Vault' },
            user: { id: VaultCrypto.randomBytes(16), name: 'vault-owner@local', displayName: 'CipherPad Owner' },
            pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
            authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required' },
            timeout: 60000
          }
        });
        const authMeta = await VaultDB.getMeta('auth');
        authMeta.biometricEnabled = true;
        authMeta.biometricCredId = VaultCrypto.bufToBase64(credId);
        authMeta.biometricWrappedKey = VaultCrypto.bufToBase64(rawKey);
        await VaultDB.setMeta('auth', authMeta);
        State.authMeta = authMeta;
        updateBiometricSettingsUI();
        showToast('Fingerprint / Face ID unlock enabled', 'success');
      } catch (err) {
        console.warn(err);
        showToast('Biometric enrollment cancelled or unavailable', 'error');
      }
    }

    async function disableBiometricUnlock() {
      const authMeta = await VaultDB.getMeta('auth');
      if (!authMeta) return;
      delete authMeta.biometricEnabled;
      delete authMeta.biometricCredId;
      delete authMeta.biometricWrappedKey;
      await VaultDB.setMeta('auth', authMeta);
      State.authMeta = authMeta;
      updateBiometricSettingsUI();
      showToast('Biometric unlock disabled');
    }

    async function attemptBiometricUnlock() {
      try {
        const authMeta = await VaultDB.getMeta('auth');
        if (!authMeta || !authMeta.biometricEnabled || !authMeta.biometricWrappedKey) return;
        await navigator.credentials.get({
          publicKey: {
            challenge: VaultCrypto.randomBytes(32),
            userVerification: 'required',
            timeout: 60000
          }
        });
        const rawKey = VaultCrypto.base64ToBuf(authMeta.biometricWrappedKey);
        const key = await crypto.subtle.importKey('raw', rawKey, { name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
        State.authMeta = authMeta;
        State.cryptoKey = key;
        await loadAndDecryptAllVaultData();
        await enterUnlockedApp();
        showToast('Unlocked with biometrics', 'success');
      } catch (err) {
        showToast('Biometric verification failed — use PIN', 'error');
      }
    }

    function updateBiometricSettingsUI() {
      const btn = document.getElementById('toggle-biometric-btn');
      const desc = document.getElementById('biometric-status-desc');
      const enabled = !!(State.authMeta && State.authMeta.biometricEnabled);
      if (enabled) {
        btn.textContent = 'Disable';
        btn.className = 'px-3.5 py-2 rounded-xl bg-red-50 hover:bg-red-100 text-xs font-medium text-red-600 transition shrink-0';
        desc.textContent = 'Enabled — Fingerprint / Face ID active on this device.';
      } else {
        btn.textContent = 'Enable';
        btn.className = 'px-3.5 py-2 rounded-xl bg-indigo-50 hover:bg-indigo-100 text-xs font-medium text-accent transition shrink-0';
        desc.textContent = 'Use device biometrics for quick local unlocking.';
      }
    }

    // Master PIN / Passphrase Auth, Re-Encryption & Recovery Key
    async function initAuthScreen() {
      const authMeta = await VaultDB.getMeta('auth');
      State.authMeta = authMeta;
      State.pinBuffer = '';
      State.setupFirstPin = '';

      const titleEl = document.getElementById('lock-title');
      const subtitleEl = document.getElementById('lock-subtitle');
      const pinSubmitBtn = document.getElementById('pin-submit-btn');
      const passSubmitBtn = document.getElementById('passphrase-submit-btn');
      const passConfirmWrap = document.getElementById('passphrase-confirm-wrap');
      const emergencyBtn = document.getElementById('emergency-recovery-btn');
      const bioWrap = document.getElementById('biometric-unlock-wrap');

      if (!authMeta) {
        State.isSetupMode = true;
        titleEl.textContent = 'Set Up CipherPad';
        subtitleEl.textContent = 'Create a 4–6 digit PIN or passphrase to locally encrypt all your notes, passwords, and files.';
        pinSubmitBtn.textContent = 'Next';
        passSubmitBtn.textContent = 'Create CipherPad';
        passConfirmWrap.classList.remove('hidden');
        emergencyBtn.classList.add('hidden');
        bioWrap.classList.add('hidden');
        setAuthMode('pin');
      } else {
        State.isSetupMode = false;
        titleEl.textContent = 'Unlock CipherPad';
        subtitleEl.textContent = 'Enter your Master PIN or passphrase to decrypt your vault.';
        pinSubmitBtn.textContent = 'Unlock';
        passSubmitBtn.textContent = 'Unlock CipherPad';
        passConfirmWrap.classList.add('hidden');
        emergencyBtn.classList.remove('hidden');
        bioWrap.classList.toggle('hidden', !authMeta.biometricEnabled);
        setAuthMode(authMeta.authMode || 'pin');
      }

      renderPinDots();
    }

    function setAuthMode(mode) {
      State.authMode = mode;
      State.pinBuffer = '';
      State.setupFirstPin = '';
      renderPinDots();

      const pinBtn = document.getElementById('mode-pin-btn');
      const passBtn = document.getElementById('mode-pass-btn');
      const pinPad = document.getElementById('pin-pad-container');
      const passForm = document.getElementById('passphrase-form');

      if (mode === 'pin') {
        pinBtn.className = 'px-3 py-1.5 rounded-lg bg-white text-ink shadow-subtle transition';
        passBtn.className = 'px-3 py-1.5 rounded-lg text-inkMuted hover:text-ink transition';
        pinPad.classList.remove('hidden');
        passForm.classList.add('hidden');
      } else {
        passBtn.className = 'px-3 py-1.5 rounded-lg bg-white text-ink shadow-subtle transition';
        pinBtn.className = 'px-3 py-1.5 rounded-lg text-inkMuted hover:text-ink transition';
        pinPad.classList.add('hidden');
        passForm.classList.remove('hidden');
        setTimeout(() => document.getElementById('passphrase-input').focus(), 50);
      }
    }

    function renderPinDots() {
      const dotsWrap = document.getElementById('pin-dots');
      const hintEl = document.getElementById('pin-hint');
      let html = '';
      for (let i = 0; i < 6; i++) {
        const filled = i < State.pinBuffer.length;
        html += `<span class="w-3.5 h-3.5 rounded-full transition-all duration-150 ${filled ? 'bg-accent scale-110' : 'bg-slate-200 border border-slate-300'}"></span>`;
      }
      dotsWrap.innerHTML = html;
      hintEl.textContent = State.isSetupMode
        ? (State.setupFirstPin ? 'Re-enter your PIN to confirm' : 'Choose a 4 to 6 digit PIN')
        : 'Enter 4 to 6 digits';
    }

    function triggerPinShake(msg) {
      const dots = document.getElementById('pin-dots');
      dots.classList.remove('animate-shake');
      void dots.offsetWidth;
      dots.classList.add('animate-shake');
      State.pinBuffer = '';
      renderPinDots();
      if (msg) showToast(msg, 'error');
    }

    async function handlePinSubmit() {
      const pin = State.pinBuffer;
      if (pin.length < 4 || pin.length > 6) {
        triggerPinShake('PIN must be 4 to 6 digits');
        return;
      }
      if (State.isSetupMode) {
        if (!State.setupFirstPin) {
          State.setupFirstPin = pin;
          State.pinBuffer = '';
          document.getElementById('pin-submit-btn').textContent = 'Confirm';
          renderPinDots();
          return;
        }
        if (pin !== State.setupFirstPin) {
          State.setupFirstPin = '';
          document.getElementById('pin-submit-btn').textContent = 'Next';
          triggerPinShake('PINs did not match. Try again.');
          return;
        }
        await createNewVault(pin, 'pin');
      } else {
        await attemptUnlockVault(pin);
      }
    }

    async function createNewVault(secret, authMode) {
      try {
        const salt = VaultCrypto.bufToBase64(VaultCrypto.randomBytes(16));
        const verifier = await VaultCrypto.hashSecret(secret, salt);
        const key = await VaultCrypto.deriveKey(secret, salt, true);
        const recoveryKey = VaultCrypto.generateRecoveryKey();
        const recoveryKeyId = generateId();
        const recoveryKeyHash = await VaultCrypto.hashSecret(
          recoveryKeyId + ':' + VaultCrypto.normalizeRecoveryKey(recoveryKey),
          salt
        );

        const authMeta = { salt, verifier, recoveryKeyId, recoveryKeyHash, authMode, createdAt: Date.now() };
        await VaultDB.setMeta('auth', authMeta);

        State.authMeta = authMeta;
        State.cryptoKey = key;
        State.notes = [];
        State.passwords = [];
        State.cards = [];
        State.photos = [];

        openRecoverySetupModal(recoveryKey, false);
        showToast('CipherPad encrypted vault created locally', 'success');
      } catch (err) {
        console.error(err);
        showToast('Error initializing encryption', 'error');
      }
    }

    async function changeMasterSecretAndReEncrypt(newSecret) {
      const trimmed = String(newSecret || '').trim();
      if (trimmed.length < 4) {
        showToast('New PIN or passphrase must be at least 4 characters', 'error');
        return;
      }
      const isPin = /^\d{4,6}$/.test(trimmed);
      const newAuthMode = isPin ? 'pin' : 'passphrase';

      const confirmed = await customConfirm({
        title: 'Change Master PIN / Passphrase?',
        message: 'All notes, passwords, cards, files, and photo album metadata will be re-encrypted with your new credentials. Your existing Recovery Key remains valid.',
        confirmText: 'Update & Re-Encrypt',
        danger: false
      });
      if (!confirmed) return;

      try {
        const oldAuth = await VaultDB.getMeta('auth');
        const newVerifier = await VaultCrypto.hashSecret(trimmed, oldAuth.salt);
        const newKey = await VaultCrypto.deriveKey(trimmed, oldAuth.salt, true);

        const records = await VaultDB.getAllEncryptedItems();
        for (const record of records) {
          const value = await VaultCrypto.decryptObject(State.cryptoKey, record.payload);
          const payload = await VaultCrypto.encryptObject(newKey, value);
          await VaultDB.putItem(Object.assign({}, record, { payload }));
        }

        oldAuth.verifier = newVerifier;
        oldAuth.authMode = newAuthMode;
        if (oldAuth.biometricEnabled) {
          const exportedRaw = await crypto.subtle.exportKey('raw', newKey);
          oldAuth.biometricWrappedKey = VaultCrypto.bufToBase64(exportedRaw);
        }
        await VaultDB.setMeta('auth', oldAuth);
        State.authMeta = oldAuth;
        State.cryptoKey = newKey;
        document.getElementById('new-master-secret-input').value = '';
        showToast('Master PIN/Passphrase updated & vault re-encrypted', 'success');
      } catch (err) {
        console.error(err);
        showToast('Failed to re-encrypt vault', 'error');
      }
    }

    function downloadRecoveryKeyTxt(recoveryKey) {
      const content = [
        '============================================================',
        'CIPHERPAD — PERSONAL ENCRYPTED VAULT RECOVERY KEY',
        '============================================================',
        '',
        `Latest Recovery Key: ${recoveryKey}`,
        `Generated At: ${new Date().toISOString()}`,
        '',
        'Keep this file offline. Only your LATEST generated Recovery Key',
        'is valid for authorizing a Hardened Vault Reset.',
        '============================================================'
      ].join('\n');

      const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'cipherpad-recovery-key.txt';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
      showToast('Downloaded cipherpad-recovery-key.txt', 'success');
    }

    function openRecoverySetupModal(recoveryKey, isRotation = false) {
      State.pendingRecoveryKey = recoveryKey;
      document.getElementById('setup-recovery-key-display').textContent = recoveryKey;
      const chk = document.getElementById('setup-recovery-confirm-chk');
      const continueBtn = document.getElementById('setup-continue-vault-btn');
      chk.checked = false;
      continueBtn.disabled = true;
      continueBtn.textContent = isRotation ? 'Done & Return to Vault' : 'Continue to CipherPad';
      continueBtn.dataset.isRotation = isRotation ? 'true' : 'false';

      const modal = document.getElementById('recovery-setup-modal');
      modal.classList.remove('hidden');
      modal.classList.add('flex');
    }

    async function closeRecoverySetupModal() {
      const modal = document.getElementById('recovery-setup-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
      const isRotation = document.getElementById('setup-continue-vault-btn').dataset.isRotation === 'true';
      State.pendingRecoveryKey = null;
      if (!isRotation) {
        try {
          await enterUnlockedApp();
        } catch (error) {
          showToast(error.message || 'Could not open the vault', 'error');
        }
      }
    }

    async function verifyRecoveryKeyAgainstMeta(candidateKey) {
      const authMeta = State.authMeta || (await VaultDB.getMeta('auth'));
      if (!authMeta || !authMeta.recoveryKeyHash) return false;
      const normalized = VaultCrypto.normalizeRecoveryKey(candidateKey);
      if (normalized.length !== 24) return false;
      const payload = authMeta.recoveryKeyId ? `${authMeta.recoveryKeyId}:${normalized}` : normalized;
      const candidateHash = await VaultCrypto.hashSecret(payload, authMeta.salt);
      return candidateHash === authMeta.recoveryKeyHash;
    }

    async function rotateRecoveryKeyInSettings() {
      const confirmed = await customConfirm({
        title: 'Generate New Recovery Key?',
        message: 'Your previous 24-character Recovery Key will immediately expire. Only the new key will be accepted for resets.',
        confirmText: 'Generate New Key',
        danger: false
      });
      if (!confirmed) return;

      const authMeta = await VaultDB.getMeta('auth');
      if (!authMeta) return;
      const newKey = VaultCrypto.generateRecoveryKey();
      const newKeyId = generateId();
      authMeta.recoveryKeyId = newKeyId;
      authMeta.recoveryKeyHash = await VaultCrypto.hashSecret(
        `${newKeyId}:${VaultCrypto.normalizeRecoveryKey(newKey)}`,
        authMeta.salt
      );
      await VaultDB.setMeta('auth', authMeta);
      State.authMeta = authMeta;
      openRecoverySetupModal(newKey, true);
      showToast('New Recovery Key generated', 'success');
    }

    async function attemptUnlockVault(secret) {
      try {
        const authMeta = await VaultDB.getMeta('auth');
        if (!authMeta) return;
        const candidateHash = await VaultCrypto.hashSecret(secret, authMeta.salt);
        if (candidateHash !== authMeta.verifier) {
          if (State.authMode === 'pin') triggerPinShake('Incorrect PIN');
          else showToast('Incorrect passphrase', 'error');
          return;
        }
        const key = await VaultCrypto.deriveKey(secret, authMeta.salt, true);
        State.authMeta = authMeta;
        State.cryptoKey = key;
        await loadAndDecryptAllVaultData();
        await enterUnlockedApp();
      } catch (err) {
        console.error(err);
        showToast('Failed to unlock vault', 'error');
      }
    }

    async function savePhotoAlbums() {
      const payload = await VaultCrypto.encryptObject(State.cryptoKey, State.photoAlbums);
      await VaultDB.putItem({
        id: PHOTO_ALBUMS_RECORD_ID,
        type: 'photoAlbums',
        updatedAt: Date.now(),
        payload
      });
    }

    async function setPhotoAlbums(albums) {
      const previous = State.photoAlbums;
      State.photoAlbums = albums;
      try {
        await savePhotoAlbums();
      } catch (error) {
        State.photoAlbums = previous;
        throw error;
      }
    }

    async function loadPhotoAlbums() {
      const record = await VaultDB.getItem(PHOTO_ALBUMS_RECORD_ID);
      if (!record) {
        const legacyAlbums = localStorage.getItem('cipherpad-photo-albums-v1');
        let albums = PhotoAlbumManager.defaults.slice();
        if (legacyAlbums) {
          try {
            albums = PhotoAlbumManager.load(JSON.parse(legacyAlbums));
          } catch (error) {
            throw new Error(`Could not migrate photo albums: ${error.message}`);
          }
        }
        State.photoAlbums = albums;
        await savePhotoAlbums();
        if (legacyAlbums) localStorage.removeItem('cipherpad-photo-albums-v1');
        return;
      }
      if (record.type !== 'photoAlbums') throw new Error('Photo album vault record is invalid');
      State.photoAlbums = PhotoAlbumManager.load(
        await VaultCrypto.decryptObject(State.cryptoKey, record.payload)
      );
    }

    async function loadAndDecryptAllVaultData() {
      const records = await VaultDB.getAllEncryptedItems();
      const notes = [], passwords = [], cards = [], photos = [], trash = [];
      for (const rec of records) {
        if (rec.type === 'photoAlbums') continue;
        try {
          const plain = await VaultCrypto.decryptObject(State.cryptoKey, rec.payload);
          if (TrashManager.isTrashable(rec.type) && Number.isFinite(plain.deletedAt)) {
            if (TrashManager.isExpired(plain.deletedAt)) {
              await VaultDB.deleteItem(rec.id);
            } else {
              if (rec.type === 'photo') delete plain.dataUrl;
              trash.push({ id: rec.id, type: rec.type, value: plain });
            }
            continue;
          }
          if (rec.type === 'note') notes.push(plain);
          else if (rec.type === 'password') passwords.push(plain);
          else if (rec.type === 'card') cards.push(plain);
          else if (rec.type === 'photo') {
            const photoSummary = Object.assign({}, plain);
            delete photoSummary.dataUrl;
            photos.push(photoSummary);
          }
        } catch (_) {}
      }
      State.notes = notes;
      State.passwords = passwords;
      State.cards = cards;
      State.photos = photos;
      State.trash = trash;
    }

    async function enterUnlockedApp() {
      await loadPhotoAlbums();
      State.pinBuffer = '';
      State.setupFirstPin = '';
      document.getElementById('passphrase-input').value = '';
      document.getElementById('passphrase-confirm-input').value = '';
      document.getElementById('lock-screen').classList.add('hidden');
      document.getElementById('app-shell').classList.remove('hidden');

      if (State.totpTicker) clearInterval(State.totpTicker);
      State.totpTicker = setInterval(() => {
        if (State.activeTab === 'passwords' && State.cryptoKey) refreshVisibleTotpCodes();
      }, 1000);

      switchTab(State.activeTab);
      updateSectionCounts();
      resetAutoLockTimer();
    }

    function lockVault() {
      State.cryptoKey = null;
      State.notes = [];
      State.passwords = [];
      State.cards = [];
      State.photos = [];
      State.trash = [];
      State.photoAlbums = PhotoAlbumManager.defaults.slice();
      State.selectedPhotoIds.clear();
      State.photoThumbnailsRevealed = false;
      if (State.totpTicker) clearInterval(State.totpTicker);

      closeNoteModal();
      closePasswordModal();
      closeCardModal();
      closeLightbox();
      closeSettingsModal();
      closeHardenedResetModal();
      closeAlbumManager();
      QrTransfer.stopSend();
      QrTransfer.closeReceive();

      document.getElementById('app-shell').classList.add('hidden');
      document.getElementById('lock-screen').classList.remove('hidden');
      initAuthScreen();
      showToast('CipherPad locked');
    }

    function resetAutoLockTimer() {
      if (State.autoLockTimer) clearTimeout(State.autoLockTimer);
      if (!State.cryptoKey || State.autoLockMinutes <= 0) return;
      State.autoLockTimer = setTimeout(() => {
        if (State.cryptoKey) {
          lockVault();
          showToast('Locked due to inactivity');
        }
      }, State.autoLockMinutes * 60 * 1000);
    }

    // Navigation & Tab Switching
    function switchTab(tabName) {
      State.activeTab = tabName;

      document.querySelectorAll('.nav-item').forEach((btn) => {
        const active = btn.dataset.tab === tabName;
        btn.className = active
          ? 'nav-item w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium bg-indigo-50 text-accent transition'
          : 'nav-item w-full flex items-center justify-between px-3.5 py-2.5 rounded-xl text-sm font-medium text-inkMuted hover:text-ink hover:bg-slate-100/80 transition';
      });

      document.querySelectorAll('.mobile-nav-item').forEach((btn) => {
        const active = btn.dataset.tab === tabName;
        btn.className = active
          ? 'mobile-nav-item flex flex-col items-center justify-center gap-1 text-[11px] font-semibold text-accent transition'
          : 'mobile-nav-item flex flex-col items-center justify-center gap-1 text-[11px] font-medium text-inkMuted hover:text-ink transition';
      });

      document.getElementById('view-notes').classList.toggle('hidden', tabName !== 'notes');
      document.getElementById('view-passwords').classList.toggle('hidden', tabName !== 'passwords');
      document.getElementById('view-cards').classList.toggle('hidden', tabName !== 'cards');
      document.getElementById('view-photos').classList.toggle('hidden', tabName !== 'photos');
      document.getElementById('view-trash').classList.toggle('hidden', tabName !== 'trash');

      const headerTitle = document.getElementById('header-section-title');
      const addLabel = document.getElementById('primary-add-label');

      if (tabName === 'notes') {
        headerTitle.textContent = 'Secure Notes';
        addLabel.textContent = 'New Note';
        renderNotes();
      } else if (tabName === 'passwords') {
        headerTitle.textContent = 'Passwords & 2FA';
        addLabel.textContent = 'Add Login';
        renderPasswords();
      } else if (tabName === 'cards') {
        headerTitle.textContent = 'Cards & IDs';
        addLabel.textContent = 'Add Card';
        renderCards();
      } else if (tabName === 'photos') {
        headerTitle.textContent = 'Private Files';
        addLabel.textContent = 'Upload';
        renderPhotos();
      } else if (tabName === 'trash') {
        headerTitle.textContent = 'Trash';
        addLabel.textContent = '';
        document.getElementById('primary-add-btn').classList.add('hidden');
        renderTrash();
      }
      if (tabName !== 'trash') document.getElementById('primary-add-btn').classList.remove('hidden');
    }

    function updateSectionCounts() {
      document.getElementById('count-notes-desktop').textContent = State.notes.length;
      document.getElementById('count-passwords-desktop').textContent = State.passwords.length;
      document.getElementById('count-cards-desktop').textContent = State.cards.length;
      document.getElementById('count-photos-desktop').textContent = State.photos.length;
      document.getElementById('count-trash-desktop').textContent = State.trash.length;
    }

    async function softDeleteVaultItem(type, id) {
      const record = await VaultDB.getItem(id);
      if (!record || record.type !== type) throw new Error('Vault item no longer exists');
      const value = await VaultCrypto.decryptObject(State.cryptoKey, record.payload);
      const deleted = await TrashManager.softDelete({ id, type, value }, State.cryptoKey, VaultCrypto, VaultDB);
      const listName = type === 'note' ? 'notes' : type === 'password' ? 'passwords' : 'photos';
      State[listName] = State[listName].filter((item) => item.id !== id);
      if (type === 'photo') State.selectedPhotoIds.delete(id);
      const trashValue = Object.assign({}, deleted);
      if (type === 'photo') delete trashValue.dataUrl;
      State.trash.unshift({ id, type, value: trashValue });
      if (State.activeTab === 'trash') renderTrash();
      updateSectionCounts();
    }

    async function restoreTrashItem(id) {
      const entry = State.trash.find((item) => item.id === id);
      if (!entry) return;
      try {
        const record = await VaultDB.getItem(id);
        if (!record) throw new Error('Trash item no longer exists');
        const fullEntry = Object.assign({}, entry, {
          value: await VaultCrypto.decryptObject(State.cryptoKey, record.payload)
        });
        const value = await TrashManager.restore(fullEntry, State.cryptoKey, VaultCrypto, VaultDB);
        State.trash = State.trash.filter((item) => item.id !== id);
        if (entry.type === 'note') State.notes.unshift(value);
        else if (entry.type === 'password') State.passwords.unshift(value);
        else if (entry.type === 'photo') {
          const summary = Object.assign({}, value);
          delete summary.dataUrl;
          State.photos.unshift(summary);
        }
        updateSectionCounts();
        renderTrash();
        showToast('Item restored to your vault', 'success');
      } catch (error) {
        showToast(error.message || 'Could not restore item', 'error');
      }
    }

    async function deleteTrashItemForever(id) {
      const entry = State.trash.find((item) => item.id === id);
      if (!entry) return;
      const confirmed = await customConfirm({
        title: 'Delete Forever?',
        message: 'This encrypted item will be permanently removed from your device.',
        confirmText: 'Delete Forever'
      });
      if (!confirmed) return;
      try {
        await VaultDB.deleteItem(id);
        State.trash = State.trash.filter((item) => item.id !== id);
        updateSectionCounts();
        renderTrash();
        showToast('Item permanently deleted');
      } catch (error) {
        showToast(error.message || 'Could not permanently delete item', 'error');
      }
    }

    async function emptyTrash() {
      if (State.trash.length === 0) return;
      const confirmed = await customConfirm({
        title: 'Empty Trash?',
        message: `Permanently delete all ${State.trash.length} trashed items from this device?`,
        confirmText: 'Empty Trash'
      });
      if (!confirmed) return;
      try {
        for (const item of State.trash) await VaultDB.deleteItem(item.id);
        State.trash = [];
        updateSectionCounts();
        renderTrash();
        showToast('Trash emptied');
      } catch (error) {
        showToast(error.message || 'Could not empty Trash', 'error');
      }
    }

    function renderTrash() {
      const list = document.getElementById('trash-list');
      const empty = document.getElementById('trash-empty');
      const emptyButton = document.getElementById('empty-trash-btn');
      if (!list) return;
      emptyButton.disabled = State.trash.length === 0;
      emptyButton.classList.toggle('opacity-50', State.trash.length === 0);
      if (State.trash.length === 0) {
        list.innerHTML = '';
        empty.classList.remove('hidden');
        empty.classList.add('flex');
        return;
      }
      empty.classList.add('hidden');
      empty.classList.remove('flex');
      list.innerHTML = State.trash
        .slice()
        .sort((a, b) => b.value.deletedAt - a.value.deletedAt)
        .map((item) => {
          const title = item.type === 'note' ? item.value.title : item.type === 'password' ? item.value.service : item.value.name;
          const days = TrashManager.daysRemaining(item.value.deletedAt);
          return `<article class="bg-surface border border-borderSubtle rounded-2xl p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div class="min-w-0">
              <h4 class="text-sm font-semibold text-ink truncate">${escapeHtml(title || 'Untitled item')}</h4>
              <p class="text-xs text-inkMuted mt-1">${escapeHtml(item.type)} · ${days} day${days === 1 ? '' : 's'} until permanent deletion</p>
            </div>
            <div class="flex items-center gap-2 shrink-0">
              <button type="button" onclick="restoreTrashItem('${item.id}')" class="px-3 py-1.5 rounded-lg bg-indigo-50 hover:bg-indigo-100 text-xs font-medium text-accent">Restore</button>
              <button type="button" onclick="deleteTrashItemForever('${item.id}')" class="px-3 py-1.5 rounded-lg bg-red-50 hover:bg-red-100 text-xs font-medium text-red-600">Delete Forever</button>
            </div>
          </article>`;
        })
        .join('');
    }

    // Secure Notes with Interactive Checklists & Markdown Preview
    function renderNotes() {
      const tagBar = document.getElementById('notes-tag-bar');
      const grid = document.getElementById('notes-grid');
      const emptyEl = document.getElementById('notes-empty');

      const tagSet = new Set(['All']);
      State.notes.forEach((n) => (n.tags || []).forEach((t) => tagSet.add(t)));
      if (!tagSet.has(State.selectedNoteTag)) State.selectedNoteTag = 'All';

      tagBar.innerHTML = Array.from(tagSet)
        .map((tag) => {
          const active = tag === State.selectedNoteTag;
          return `<button type="button" onclick="selectNoteTag('${escapeHtml(tag)}')" class="px-3 py-1.5 rounded-xl text-xs font-medium whitespace-nowrap transition ${
            active ? 'bg-ink text-white shadow-subtle' : 'bg-surface border border-borderSubtle text-inkMuted hover:text-ink'
          }">${escapeHtml(tag)}</button>`;
        })
        .join('');

      const q = State.searchQuery.trim().toLowerCase();
      const filtered = State.notes
        .filter((n) => {
          const matchesTag = State.selectedNoteTag === 'All' || (n.tags || []).includes(State.selectedNoteTag);
          const matchesQuery = !q || n.title.toLowerCase().includes(q) || n.content.toLowerCase().includes(q) || (n.tags || []).some((t) => t.toLowerCase().includes(q));
          return matchesTag && matchesQuery;
        })
        .sort((a, b) => (b.pinned ? 1 : 0) - (a.pinned ? 1 : 0) || b.updatedAt - a.updatedAt);

      if (filtered.length === 0) {
        grid.innerHTML = '';
        emptyEl.classList.remove('hidden');
        emptyEl.classList.add('flex');
        return;
      }

      emptyEl.classList.add('hidden');
      emptyEl.classList.remove('flex');

      grid.innerHTML = filtered
        .map((note) => {
          const tagsHtml = (note.tags || []).slice(0, 3).map((t) => `<span class="px-2 py-0.5 rounded-md bg-slate-100 text-inkMuted text-[11px] font-medium">#${escapeHtml(t)}</span>`).join('');
          const checkMatches = note.content.match(/^- \[( |x|X)\] /gm) || [];
          const doneMatches = note.content.match(/^- \[(x|X)\] /gm) || [];
          const checkBadge = checkMatches.length > 0
            ? `<span class="px-2 py-0.5 rounded-md bg-indigo-50 text-accent text-[10px] font-medium">${doneMatches.length}/${checkMatches.length} tasks</span>`
            : '';

          return `
            <article onclick="openNoteModal('${note.id}')" class="group bg-surface border border-borderSubtle hover:border-indigo-300 rounded-2xl p-5 shadow-subtle hover:shadow-card transition cursor-pointer flex flex-col justify-between min-h-[168px]">
              <div>
                <div class="flex items-start justify-between gap-2">
                  <h3 class="font-semibold text-sm text-ink group-hover:text-accent transition line-clamp-1">${escapeHtml(note.title)}</h3>
                  ${note.pinned ? `<span class="text-accent shrink-0" title="Pinned"><svg class="w-4 h-4 fill-indigo-100" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M17.593 3.322c1.1.128 1.907 1.077 1.907 2.185V21L12 17.25 4.5 21V5.507c0-1.108.806-2.057 1.907-2.185a48.507 48.507 0 0111.186 0z"/></svg></span>` : ''}
                </div>
                <p class="text-xs text-inkMuted mt-2 line-clamp-4 leading-relaxed whitespace-pre-line">${escapeHtml(note.content)}</p>
              </div>
              <div class="mt-4 pt-3 border-t border-slate-100 flex items-center justify-between gap-2">
                <div class="flex items-center gap-1.5 flex-wrap">${checkBadge}${tagsHtml}</div>
                <div class="flex items-center gap-2 shrink-0">
                  <button type="button" onclick="event.stopPropagation();shareVaultItemViaQr('note','${note.id}')" class="text-[10px] font-medium text-accent hover:underline">Share via QR</button>
                  <span class="text-[11px] text-slate-400">${formatDate(note.updatedAt)}</span>
                </div>
              </div>
            </article>
          `;
        })
        .join('');
    }

    function selectNoteTag(tag) {
      State.selectedNoteTag = tag;
      renderNotes();
    }

    function setNoteModalTab(mode) {
      const editBtn = document.getElementById('note-mode-edit-btn');
      const prevBtn = document.getElementById('note-mode-preview-btn');
      const editWrap = document.getElementById('note-editor-wrap');
      const prevWrap = document.getElementById('note-preview-wrap');

      if (mode === 'edit') {
        editBtn.className = 'px-2.5 py-1 rounded-md bg-white text-ink shadow-subtle transition';
        prevBtn.className = 'px-2.5 py-1 rounded-md text-inkMuted hover:text-ink transition';
        editWrap.classList.remove('hidden');
        prevWrap.classList.add('hidden');
      } else {
        prevBtn.className = 'px-2.5 py-1 rounded-md bg-white text-ink shadow-subtle transition';
        editBtn.className = 'px-2.5 py-1 rounded-md text-inkMuted hover:text-ink transition';
        editWrap.classList.add('hidden');
        prevWrap.classList.remove('hidden');
        renderNotePreview();
      }
    }

    function renderNotePreview() {
      const raw = document.getElementById('note-content-input').value;
      const lines = raw.split('\n');
      const html = lines
        .map((line, idx) => {
          const checkMatch = line.match(/^- \[( |x|X)\] (.*)$/);
          if (checkMatch) {
            const checked = checkMatch[1].toLowerCase() === 'x';
            return `<label class="flex items-start gap-2.5 py-1 cursor-pointer select-none">
              <input type="checkbox" ${checked ? 'checked' : ''} onchange="toggleNoteChecklistLine(${idx}, this.checked)" class="mt-1 rounded text-accent focus:ring-accent" />
              <span class="${checked ? 'line-through text-inkMuted' : 'text-ink'}">${escapeHtml(checkMatch[2])}</span>
            </label>`;
          }
          if (line.startsWith('### ')) return `<h4 class="font-semibold text-sm text-ink pt-1">${escapeHtml(line.slice(4))}</h4>`;
          if (line.startsWith('## ')) return `<h3 class="font-semibold text-base text-ink pt-1">${escapeHtml(line.slice(3))}</h3>`;
          if (line.startsWith('# ')) return `<h2 class="font-bold text-lg text-ink pt-1">${escapeHtml(line.slice(2))}</h2>`;
          if (!line.trim()) return '<div class="h-2"></div>';
          let formatted = escapeHtml(line)
            .replace(/\*\*(.+?)\*\*/g, '<strong>$1</strong>')
            .replace(/`(.+?)`/g, '<code class="px-1.5 py-0.5 rounded bg-slate-200/70 font-mono text-xs">$1</code>');
          return `<p>${formatted}</p>`;
        })
        .join('');
      document.getElementById('note-preview-wrap').innerHTML = html || '<p class="text-xs text-inkMuted">Nothing to preview yet.</p>';
    }

    function toggleNoteChecklistLine(lineIndex, isChecked) {
      const textarea = document.getElementById('note-content-input');
      const lines = textarea.value.split('\n');
      if (lines[lineIndex]) {
        lines[lineIndex] = lines[lineIndex].replace(/^- \[( |x|X)\]/, isChecked ? '- [x]' : '- [ ]');
        textarea.value = lines.join('\n');
        renderNotePreview();
      }
    }

    function openNoteModal(noteId = null) {
      const modal = document.getElementById('note-modal');
      const heading = document.getElementById('note-modal-heading');
      const idInput = document.getElementById('note-id-input');
      const titleInput = document.getElementById('note-title-input');
      const tagsInput = document.getElementById('note-tags-input');
      const contentInput = document.getElementById('note-content-input');
      const deleteBtn = document.getElementById('note-delete-btn');

      if (noteId) {
        const note = State.notes.find((n) => n.id === noteId);
        if (!note) return;
        heading.textContent = 'Edit Secure Note';
        idInput.value = note.id;
        titleInput.value = note.title;
        tagsInput.value = (note.tags || []).join(', ');
        contentInput.value = note.content;
        State.editingNotePinned = !!note.pinned;
        deleteBtn.classList.remove('hidden');
        deleteBtn.onclick = () => deleteNoteById(note.id);
        setNoteModalTab(note.content.includes('- [') ? 'preview' : 'edit');
      } else {
        heading.textContent = 'New Secure Note';
        idInput.value = '';
        titleInput.value = '';
        tagsInput.value = '';
        contentInput.value = '';
        State.editingNotePinned = false;
        deleteBtn.classList.add('hidden');
        deleteBtn.onclick = null;
        setNoteModalTab('edit');
      }

      updateNotePinIcon();
      modal.classList.remove('hidden');
      modal.classList.add('flex');
      setTimeout(() => titleInput.focus(), 50);
    }

    function closeNoteModal() {
      const modal = document.getElementById('note-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    function updateNotePinIcon() {
      const btn = document.getElementById('note-pin-toggle');
      btn.className = State.editingNotePinned
        ? 'p-1.5 rounded-lg text-accent bg-indigo-50 transition'
        : 'p-1.5 rounded-lg text-inkMuted hover:text-accent hover:bg-indigo-50 transition';
    }

    async function saveNoteForm(e) {
      e.preventDefault();
      const id = document.getElementById('note-id-input').value || generateId();
      const title = document.getElementById('note-title-input').value.trim();
      const content = document.getElementById('note-content-input').value.trim();
      const tags = document.getElementById('note-tags-input').value.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
      if (!title || !content) return;

      const existing = State.notes.find((n) => n.id === id);
      const noteObj = {
        id,
        title,
        content,
        tags: Array.from(new Set(tags)),
        pinned: State.editingNotePinned,
        createdAt: existing ? existing.createdAt : Date.now(),
        updatedAt: Date.now()
      };

      const payload = await VaultCrypto.encryptObject(State.cryptoKey, noteObj);
      await VaultDB.putItem({ id, type: 'note', updatedAt: noteObj.updatedAt, payload });

      if (existing) State.notes[State.notes.findIndex((n) => n.id === id)] = noteObj;
      else State.notes.unshift(noteObj);

      closeNoteModal();
      updateSectionCounts();
      renderNotes();
      showToast('Note encrypted & saved', 'success');
    }

    async function deleteNoteById(id) {
      const ok = await customConfirm({ title: 'Move Secure Note to Trash?', message: 'You can restore this note for 30 days before it is permanently deleted.' });
      if (!ok) return;
      try {
        await softDeleteVaultItem('note', id);
        closeNoteModal();
        renderNotes();
        showToast('Note moved to Trash');
      } catch (error) {
        showToast(error.message || 'Could not move note to Trash', 'error');
      }
    }

    // Passwords, Built-in TOTP 2FA Codes, Health Audit & CSV Import
    function evaluatePasswordIssues() {
      const counts = {};
      State.passwords.forEach((p) => { counts[p.password] = (counts[p.password] || 0) + 1; });
      const sixMonthsMs = 180 * 24 * 60 * 60 * 1000;
      const issueMap = {};

      State.passwords.forEach((p) => {
        const reasons = [];
        if (p.password.length < 10 || !/[A-Z]/.test(p.password) || !/[0-9]/.test(p.password)) reasons.push('Weak');
        if (counts[p.password] > 1) reasons.push('Reused');
        if (Date.now() - (p.updatedAt || 0) > sixMonthsMs) reasons.push('Old');
        if (reasons.length > 0) issueMap[p.id] = reasons;
      });
      return issueMap;
    }

    async function refreshVisibleTotpCodes() {
      for (const item of State.passwords) {
        if (!item.totpSecret) continue;
        const codeEl = document.getElementById(`totp-code-${item.id}`);
        const timerEl = document.getElementById(`totp-timer-${item.id}`);
        if (!codeEl || !timerEl) continue;
        const res = await VaultCrypto.generateTOTP(item.totpSecret);
        if (res) {
          codeEl.textContent = `${res.code.slice(0, 3)} ${res.code.slice(3)}`;
          timerEl.textContent = `${res.remaining}s`;
        }
      }
    }

    function renderPasswords() {
      const catBar = document.getElementById('passwords-category-bar');
      const listEl = document.getElementById('passwords-list');
      const emptyEl = document.getElementById('passwords-empty');
      const healthBanner = document.getElementById('pw-health-banner');
      const csvEmptyBtn = document.getElementById('import-csv-empty-btn');

      const issueMap = evaluatePasswordIssues();
      const issueCount = Object.keys(issueMap).length;

      if (State.passwords.length > 0) {
        healthBanner.classList.remove('hidden');
        csvEmptyBtn.classList.add('hidden');
        const hIcon = document.getElementById('pw-health-icon');
        const hTitle = document.getElementById('pw-health-title');
        const hSub = document.getElementById('pw-health-sub');
        const auditBtn = document.getElementById('toggle-audit-filter-btn');

        if (issueCount === 0) {
          hIcon.className = 'w-10 h-10 rounded-xl bg-emerald-50 text-emerald-600 flex items-center justify-center shrink-0';
          hTitle.textContent = `Password Health: 100% Strong (${State.passwords.length} logins)`;
          hSub.textContent = 'No weak, reused, or outdated passwords detected.';
          auditBtn.classList.add('hidden');
          State.auditIssuesOnly = false;
        } else {
          hIcon.className = 'w-10 h-10 rounded-xl bg-amber-50 text-amber-600 flex items-center justify-center shrink-0';
          hTitle.textContent = `Password Health: ${issueCount} login${issueCount > 1 ? 's' : ''} need attention`;
          hSub.textContent = 'Flagged for weak complexity, password reuse, or age > 6 months.';
          auditBtn.classList.remove('hidden');
          auditBtn.textContent = State.auditIssuesOnly ? 'Show All Logins' : `Show ${issueCount} Issue${issueCount > 1 ? 's' : ''}`;
        }
      } else {
        healthBanner.classList.add('hidden');
        csvEmptyBtn.classList.remove('hidden');
      }

      const categories = ['All', 'Personal', 'Finance', 'Work', 'Social', 'Developer'];
      catBar.innerHTML = categories
        .map((cat) => {
          const active = cat === State.selectedPwCategory;
          return `<button type="button" onclick="selectPwCategory('${cat}')" class="px-3 py-1.5 rounded-xl text-xs font-medium whitespace-nowrap transition ${
            active ? 'bg-ink text-white shadow-subtle' : 'bg-surface border border-borderSubtle text-inkMuted hover:text-ink'
          }">${cat}</button>`;
        })
        .join('');

      const q = State.searchQuery.trim().toLowerCase();
      const filtered = State.passwords
        .filter((p) => {
          const matchesCat = State.selectedPwCategory === 'All' || p.category === State.selectedPwCategory;
          const matchesAudit = !State.auditIssuesOnly || !!issueMap[p.id];
          const matchesQuery = !q || p.service.toLowerCase().includes(q) || p.username.toLowerCase().includes(q) || (p.url || '').toLowerCase().includes(q);
          return matchesCat && matchesAudit && matchesQuery;
        })
        .sort((a, b) => a.service.localeCompare(b.service));

      if (filtered.length === 0) {
        listEl.innerHTML = '';
        emptyEl.classList.remove('hidden');
        emptyEl.classList.add('flex');
        return;
      }

      emptyEl.classList.add('hidden');
      emptyEl.classList.remove('flex');

      listEl.innerHTML = filtered
        .map((item) => {
          const initial = (item.service[0] || '?').toUpperCase();
          const issues = issueMap[item.id] || [];
          const issueBadges = issues.map((r) => `<span class="px-2 py-0.5 rounded-md bg-amber-50 text-amber-700 border border-amber-200 text-[10px] font-medium">${r}</span>`).join('');
          const totpHtml = item.totpSecret
            ? `<div class="flex items-center justify-between gap-2 px-3 py-1.5 rounded-xl bg-indigo-50/70 border border-indigo-100">
                <div class="flex items-center gap-2">
                  <span class="text-[10px] font-semibold uppercase tracking-wider text-accent">2FA Code</span>
                  <span id="totp-code-${item.id}" class="font-mono text-xs font-semibold text-ink">••••••</span>
                </div>
                <div class="flex items-center gap-2">
                  <span id="totp-timer-${item.id}" class="font-mono text-[10px] text-inkMuted">30s</span>
                  <button type="button" onclick="copyTotpCode('${item.id}')" class="px-2 py-0.5 rounded-md bg-white text-[11px] font-medium text-accent shadow-subtle hover:bg-indigo-50 transition">Copy 2FA</button>
                </div>
              </div>`
            : '';

          return `
            <div class="bg-surface border border-borderSubtle hover:border-indigo-300 rounded-2xl p-4 sm:p-5 shadow-subtle transition flex flex-col justify-between gap-3">
              <div class="flex items-start justify-between gap-3">
                <div class="flex items-center gap-3 min-w-0">
                  <div class="w-10 h-10 rounded-xl bg-slate-900 text-white font-semibold text-sm flex items-center justify-center shrink-0">${escapeHtml(initial)}</div>
                  <div class="min-w-0">
                    <div class="flex items-center gap-1.5 flex-wrap">
                      <h3 class="font-semibold text-sm text-ink truncate">${escapeHtml(item.service)}</h3>
                      <span class="px-2 py-0.5 rounded-md bg-slate-100 text-inkMuted text-[10px] font-medium">${escapeHtml(item.category || 'Personal')}</span>
                      ${issueBadges}
                    </div>
                    <p class="text-xs text-inkMuted truncate mt-0.5">${escapeHtml(item.username)}</p>
                  </div>
                </div>
                <div class="flex items-center gap-1">
                  <button type="button" onclick="event.stopPropagation();shareVaultItemViaQr('password','${item.id}')" class="px-2 py-1 rounded-lg text-[10px] font-medium text-accent hover:bg-indigo-50 transition">Share via QR</button>
                  <button type="button" onclick="openPasswordModal('${item.id}')" class="p-1.5 rounded-lg text-inkMuted hover:text-ink hover:bg-slate-100 transition" title="Edit Credential">
                    <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M16.862 4.487l1.687-1.688a1.875 1.875 0 112.652 2.652L6.832 19.82a4.5 4.5 0 01-1.897 1.13l-2.685.8.8-2.685a4.5 4.5 0 011.13-1.897L16.863 4.487z"/></svg>
                  </button>
                </div>
              </div>

              <div class="flex items-center justify-between gap-2 px-3 py-2 rounded-xl bg-slate-50 border border-borderSubtle">
                <span id="pw-mask-${item.id}" data-revealed="false" class="font-mono text-xs text-ink truncate select-all">••••••••••••</span>
                <div class="flex items-center gap-1 shrink-0">
                  <button type="button" onclick="toggleRevealPassword('${item.id}')" class="p-1.5 rounded-lg text-inkMuted hover:text-ink hover:bg-white transition" title="Show/Hide">
                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M2.036 12.322a1.012 1.012 0 010-.639C3.423 7.51 7.36 4.5 12 4.5c4.638 0 8.573 3.007 9.963 7.178.07.207.07.431 0 .639C20.577 16.49 16.64 19.5 12 19.5c-4.638 0-8.573-3.007-9.963-7.178z"/><path stroke-linecap="round" stroke-linejoin="round" d="M15 12a3 3 0 11-6 0 3 3 0 016 0z"/></svg>
                  </button>
                  <button type="button" onclick="copyCredentialField('${item.id}', 'username')" class="px-2 py-1 rounded-lg text-[11px] font-medium text-inkMuted hover:text-ink hover:bg-white transition">User</button>
                  <button type="button" onclick="copyCredentialField('${item.id}', 'password')" class="px-2 py-1 rounded-lg text-[11px] font-medium text-accent hover:bg-indigo-50 transition">Copy</button>
                </div>
              </div>
              ${totpHtml}
            </div>
          `;
        })
        .join('');

      refreshVisibleTotpCodes();
    }

    function selectPwCategory(cat) {
      State.selectedPwCategory = cat;
      renderPasswords();
    }

    function toggleRevealPassword(id) {
      const item = State.passwords.find((p) => p.id === id);
      const maskEl = document.getElementById(`pw-mask-${id}`);
      if (!item || !maskEl) return;
      const isRevealed = maskEl.dataset.revealed === 'true';
      maskEl.textContent = isRevealed ? '••••••••••••' : item.password;
      maskEl.dataset.revealed = isRevealed ? 'false' : 'true';
    }

    function copyCredentialField(id, field) {
      const item = State.passwords.find((p) => p.id === id);
      if (!item) return;
      if (field === 'username') copyTextToClipboard(item.username, 'Username', false);
      else copyTextToClipboard(item.password, 'Password', true);
    }

    async function copyTotpCode(id) {
      const item = State.passwords.find((p) => p.id === id);
      if (!item || !item.totpSecret) return;
      const res = await VaultCrypto.generateTOTP(item.totpSecret);
      if (res) copyTextToClipboard(res.code, '2FA code', true);
      else showToast('Invalid 2FA Base32 secret', 'error');
    }

    function openPasswordModal(pwId = null) {
      const modal = document.getElementById('password-modal');
      const heading = document.getElementById('password-modal-heading');
      const idInput = document.getElementById('pw-id-input');
      const serviceInput = document.getElementById('pw-service-input');
      const catInput = document.getElementById('pw-category-input');
      const urlInput = document.getElementById('pw-url-input');
      const userInput = document.getElementById('pw-username-input');
      const secretInput = document.getElementById('pw-secret-input');
      const totpInput = document.getElementById('pw-totp-input');
      const notesInput = document.getElementById('pw-notes-input');
      const deleteBtn = document.getElementById('pw-delete-btn');
      document.getElementById('pw-generator-panel').classList.add('hidden');

      if (pwId) {
        const item = State.passwords.find((p) => p.id === pwId);
        if (!item) return;
        heading.textContent = 'Edit Credential';
        idInput.value = item.id;
        serviceInput.value = item.service;
        catInput.value = item.category || 'Personal';
        urlInput.value = item.url || '';
        userInput.value = item.username;
        secretInput.value = item.password;
        totpInput.value = item.totpSecret || '';
        notesInput.value = item.notes || '';
        deleteBtn.classList.remove('hidden');
        deleteBtn.onclick = () => deletePasswordById(item.id);
      } else {
        heading.textContent = 'Add Credential';
        idInput.value = '';
        serviceInput.value = '';
        catInput.value = 'Personal';
        urlInput.value = '';
        userInput.value = '';
        secretInput.value = '';
        totpInput.value = '';
        notesInput.value = '';
        deleteBtn.classList.add('hidden');
        deleteBtn.onclick = null;
      }

      updatePasswordStrengthUI(secretInput.value);
      modal.classList.remove('hidden');
      modal.classList.add('flex');
      setTimeout(() => serviceInput.focus(), 50);
    }

    function closePasswordModal() {
      const modal = document.getElementById('password-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    function generateStrongPassword() {
      const length = parseInt(document.getElementById('gen-length-slider').value, 10) || 18;
      let charset = 'abcdefghijklmnopqrstuvwxyz';
      if (document.getElementById('gen-upper').checked) charset += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
      if (document.getElementById('gen-numbers').checked) charset += '0123456789';
      if (document.getElementById('gen-symbols').checked) charset += '!@#$%^&*()-_=+[]{}|;:,.<>?';

      const randomVals = VaultCrypto.randomBytes(length);
      let result = '';
      for (let i = 0; i < length; i++) result += charset[randomVals[i] % charset.length];
      document.getElementById('pw-secret-input').value = result;
      updatePasswordStrengthUI(result);
    }

    function updatePasswordStrengthUI(pw) {
      const bar = document.getElementById('pw-strength-bar');
      const label = document.getElementById('pw-strength-label');
      if (!pw) {
        bar.style.width = '0%';
        bar.className = 'h-full w-0 bg-slate-300 transition-all duration-300';
        label.textContent = 'Empty';
        return;
      }
      let score = 0;
      if (pw.length >= 8) score++;
      if (pw.length >= 14) score++;
      if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
      if (/[0-9]/.test(pw)) score++;
      if (/[^A-Za-z0-9]/.test(pw)) score++;

      if (score <= 2) { bar.style.width = '33%'; bar.className = 'h-full bg-red-500 transition-all duration-300'; label.textContent = 'Weak'; }
      else if (score <= 4) { bar.style.width = '68%'; bar.className = 'h-full bg-amber-500 transition-all duration-300'; label.textContent = 'Good'; }
      else { bar.style.width = '100%'; bar.className = 'h-full bg-emerald-500 transition-all duration-300'; label.textContent = 'Strong'; }
    }

    async function savePasswordForm(e) {
      e.preventDefault();
      const id = document.getElementById('pw-id-input').value || generateId();
      const service = document.getElementById('pw-service-input').value.trim();
      const category = document.getElementById('pw-category-input').value;
      const url = document.getElementById('pw-url-input').value.trim();
      const username = document.getElementById('pw-username-input').value.trim();
      const password = document.getElementById('pw-secret-input').value;
      const totpSecret = document.getElementById('pw-totp-input').value.trim();
      const notes = document.getElementById('pw-notes-input').value.trim();
      if (!service || !username || !password) return;

      const existing = State.passwords.find((p) => p.id === id);
      const pwObj = { id, service, category, url, username, password, totpSecret, notes, updatedAt: Date.now() };
      const payload = await VaultCrypto.encryptObject(State.cryptoKey, pwObj);
      await VaultDB.putItem({ id, type: 'password', updatedAt: pwObj.updatedAt, payload });

      if (existing) State.passwords[State.passwords.findIndex((p) => p.id === id)] = pwObj;
      else State.passwords.unshift(pwObj);

      closePasswordModal();
      updateSectionCounts();
      renderPasswords();
      showToast('Credential encrypted & saved', 'success');
    }

    async function deletePasswordById(id) {
      const ok = await customConfirm({ title: 'Move Login to Trash?', message: 'You can restore this credential for 30 days before it is permanently deleted.' });
      if (!ok) return;
      try {
        await softDeleteVaultItem('password', id);
        closePasswordModal();
        renderPasswords();
        showToast('Credential moved to Trash');
      } catch (error) {
        showToast(error.message || 'Could not move credential to Trash', 'error');
      }
    }

    async function importPasswordsFromCSV(file) {
      if (!file) return;
      try {
        const text = await file.text();
        const rows = [];
        let row = [], cell = '', inQuotes = false;
        for (let i = 0; i < text.length; i++) {
          const ch = text[i], next = text[i + 1];
          if (ch === '"' && inQuotes && next === '"') { cell += '"'; i++; }
          else if (ch === '"') { inQuotes = !inQuotes; }
          else if (ch === ',' && !inQuotes) { row.push(cell.trim()); cell = ''; }
          else if ((ch === '\n' || ch === '\r') && !inQuotes) {
            if (cell.length || row.length) { row.push(cell.trim()); rows.push(row); row = []; cell = ''; }
          } else { cell += ch; }
        }
        if (cell.length || row.length) { row.push(cell.trim()); rows.push(row); }
        if (rows.length < 2) { showToast('CSV file is empty or invalid', 'error'); return; }

        const headers = rows[0].map((h) => h.toLowerCase());
        const nameIdx = headers.findIndex((h) => h.includes('name') || h.includes('title') || h.includes('service'));
        const urlIdx = headers.findIndex((h) => h.includes('url') || h.includes('website'));
        const userIdx = headers.findIndex((h) => h.includes('user') || h.includes('email') || h.includes('login'));
        const passIdx = headers.findIndex((h) => h.includes('pass'));
        const totpIdx = headers.findIndex((h) => h.includes('totp') || h.includes('otp'));

        if (passIdx === -1 || userIdx === -1) {
          showToast('CSV must contain username and password columns', 'error');
          return;
        }

        let imported = 0;
        for (let r = 1; r < rows.length; r++) {
          const cols = rows[r];
          const username = cols[userIdx] || '';
          const password = cols[passIdx] || '';
          if (!username || !password) continue;
          const url = urlIdx >= 0 ? cols[urlIdx] || '' : '';
          let service = nameIdx >= 0 ? cols[nameIdx] || '' : '';
          if (!service && url) {
            try { service = new URL(url.startsWith('http') ? url : 'https://' + url).hostname.replace(/^www\./, ''); }
            catch (_) { service = url; }
          }
          if (!service) service = 'Imported Login';

          const id = generateId();
          const pwObj = {
            id,
            service,
            category: 'Personal',
            url,
            username,
            password,
            totpSecret: totpIdx >= 0 ? cols[totpIdx] || '' : '',
            notes: '',
            updatedAt: Date.now()
          };
          const payload = await VaultCrypto.encryptObject(State.cryptoKey, pwObj);
          await VaultDB.putItem({ id, type: 'password', updatedAt: pwObj.updatedAt, payload });
          State.passwords.unshift(pwObj);
          imported++;
        }

        updateSectionCounts();
        renderPasswords();
        showToast(`Imported & encrypted ${imported} login${imported === 1 ? '' : 's'}`, 'success');
      } catch (err) {
        console.error(err);
        showToast('Failed to parse CSV file', 'error');
      }
    }

    // Payment Cards & Government IDs CRUD & Rendering
    function renderCards() {
      const grid = document.getElementById('cards-grid');
      const emptyEl = document.getElementById('cards-empty');
      const q = State.searchQuery.trim().toLowerCase();

      const filtered = State.cards
        .filter((c) => !q || c.label.toLowerCase().includes(q) || c.holder.toLowerCase().includes(q) || c.type.toLowerCase().includes(q))
        .sort((a, b) => b.updatedAt - a.updatedAt);

      if (filtered.length === 0) {
        grid.innerHTML = '';
        emptyEl.classList.remove('hidden');
        emptyEl.classList.add('flex');
        return;
      }

      emptyEl.classList.add('hidden');
      emptyEl.classList.remove('flex');

      grid.innerHTML = filtered
        .map((card) => {
          const isGov = card.type === 'Government ID';
          const last4 = card.number.slice(-4);
          return `
            <div class="rounded-2xl p-5 shadow-card border border-borderSubtle ${isGov ? 'bg-surface text-ink' : 'bg-slate-900 text-white'} flex flex-col justify-between gap-4">
              <div class="flex items-start justify-between gap-2">
                <div>
                  <span class="text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded-md ${isGov ? 'bg-indigo-50 text-accent' : 'bg-white/10 text-indigo-300'}">${escapeHtml(card.type)}</span>
                  <h3 class="text-base font-semibold mt-1.5">${escapeHtml(card.label)}</h3>
                </div>
                <button type="button" onclick="openCardModal('${card.id}')" class="p-1.5 rounded-lg ${isGov ? 'text-inkMuted hover:bg-slate-100' : 'text-slate-400 hover:bg-white/10'} transition">
                  <svg class="w-4 h-4" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M16.862 4.487l1.687-1.688a1.875 1.875 0 112.652 2.652L6.832 19.82a4.5 4.5 0 01-1.897 1.13l-2.685.8.8-2.685a4.5 4.5 0 011.13-1.897L16.863 4.487z"/></svg>
                </button>
              </div>

              <div class="font-mono text-sm tracking-wider flex items-center justify-between gap-2 px-3 py-2 rounded-xl ${isGov ? 'bg-slate-50 border border-borderSubtle' : 'bg-white/10'}">
                <span id="card-num-${card.id}" data-revealed="false">•••• •••• ${escapeHtml(last4)}</span>
                <div class="flex items-center gap-1.5">
                  <button type="button" onclick="toggleRevealCard('${card.id}')" class="px-2 py-0.5 rounded text-[11px] font-sans font-medium ${isGov ? 'text-inkMuted hover:bg-white' : 'text-slate-300 hover:bg-white/10'}">Show</button>
                  <button type="button" onclick="copyCardField('${card.id}', 'number')" class="px-2 py-0.5 rounded text-[11px] font-sans font-medium ${isGov ? 'text-accent hover:bg-indigo-50' : 'text-indigo-300 hover:bg-white/10'}">Copy</button>
                </div>
              </div>

              <div class="flex items-center justify-between text-xs ${isGov ? 'text-inkMuted' : 'text-slate-300'}">
                <div>
                  <p class="text-[10px] uppercase opacity-70">Holder</p>
                  <p class="font-medium ${isGov ? 'text-ink' : 'text-white'}">${escapeHtml(card.holder)}</p>
                </div>
                <div class="flex items-center gap-4">
                  ${card.expiry ? `<div><p class="text-[10px] uppercase opacity-70">Exp / Date</p><p class="font-mono">${escapeHtml(card.expiry)}</p></div>` : ''}
                  ${card.cvv ? `<div><p class="text-[10px] uppercase opacity-70">CVV / PIN</p><button type="button" onclick="copyCardField('${card.id}', 'cvv')" class="font-mono underline">Copy</button></div>` : ''}
                </div>
              </div>
            </div>
          `;
        })
        .join('');
    }

    function toggleRevealCard(id) {
      const card = State.cards.find((c) => c.id === id);
      const el = document.getElementById(`card-num-${id}`);
      if (!card || !el) return;
      const rev = el.dataset.revealed === 'true';
      el.textContent = rev ? `•••• •••• ${card.number.slice(-4)}` : card.number;
      el.dataset.revealed = rev ? 'false' : 'true';
    }

    function copyCardField(id, field) {
      const card = State.cards.find((c) => c.id === id);
      if (!card) return;
      if (field === 'number') copyTextToClipboard(card.number, 'Number', true);
      else if (field === 'cvv') copyTextToClipboard(card.cvv, 'CVV / PIN', true);
    }

    function openCardModal(cardId = null) {
      const modal = document.getElementById('card-modal');
      const heading = document.getElementById('card-modal-heading');
      const idInput = document.getElementById('card-id-input');
      const typeInput = document.getElementById('card-type-input');
      const labelInput = document.getElementById('card-label-input');
      const holderInput = document.getElementById('card-holder-input');
      const numInput = document.getElementById('card-number-input');
      const expInput = document.getElementById('card-expiry-input');
      const cvvInput = document.getElementById('card-cvv-input');
      const deleteBtn = document.getElementById('card-delete-btn');

      if (cardId) {
        const card = State.cards.find((c) => c.id === cardId);
        if (!card) return;
        heading.textContent = 'Edit Card or ID';
        idInput.value = card.id;
        typeInput.value = card.type;
        labelInput.value = card.label;
        holderInput.value = card.holder;
        numInput.value = card.number;
        expInput.value = card.expiry || '';
        cvvInput.value = card.cvv || '';
        deleteBtn.classList.remove('hidden');
        deleteBtn.onclick = () => deleteCardById(card.id);
      } else {
        heading.textContent = 'Add Card or ID';
        idInput.value = '';
        typeInput.value = 'Payment Card';
        labelInput.value = '';
        holderInput.value = '';
        numInput.value = '';
        expInput.value = '';
        cvvInput.value = '';
        deleteBtn.classList.add('hidden');
        deleteBtn.onclick = null;
      }

      modal.classList.remove('hidden');
      modal.classList.add('flex');
    }

    function closeCardModal() {
      const modal = document.getElementById('card-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    async function saveCardForm(e) {
      e.preventDefault();
      const id = document.getElementById('card-id-input').value || generateId();
      const type = document.getElementById('card-type-input').value;
      const label = document.getElementById('card-label-input').value.trim();
      const holder = document.getElementById('card-holder-input').value.trim();
      const number = document.getElementById('card-number-input').value.trim();
      const expiry = document.getElementById('card-expiry-input').value.trim();
      const cvv = document.getElementById('card-cvv-input').value.trim();
      if (!label || !holder || !number) return;

      const existing = State.cards.find((c) => c.id === id);
      const cardObj = { id, type, label, holder, number, expiry, cvv, updatedAt: Date.now() };
      const payload = await VaultCrypto.encryptObject(State.cryptoKey, cardObj);
      await VaultDB.putItem({ id, type: 'card', updatedAt: cardObj.updatedAt, payload });

      if (existing) State.cards[State.cards.findIndex((c) => c.id === id)] = cardObj;
      else State.cards.unshift(cardObj);

      closeCardModal();
      updateSectionCounts();
      renderCards();
      showToast('Card / ID encrypted & saved', 'success');
    }

    async function deleteCardById(id) {
      const ok = await customConfirm({ title: 'Delete Card / ID?', message: 'This item will be permanently removed from your local vault.' });
      if (!ok) return;
      await VaultDB.deleteItem(id);
      State.cards = State.cards.filter((c) => c.id !== id);
      closeCardModal();
      updateSectionCounts();
      renderCards();
      showToast('Item deleted');
    }

    // Private Photos, Albums, Batch Operations & Encrypted PDFs
    async function handlePhotoFilesUpload(fileList) {
      const files = Array.from(fileList || []).filter((f) => f.type.startsWith('image/') || f.type === 'application/pdf');
      if (files.length === 0) {
        showToast('Select valid image or PDF files', 'error');
        return;
      }

      const targetAlbum = State.selectedAlbum === 'All' ? 'Personal' : State.selectedAlbum;
      showToast(`Encrypting ${files.length} file${files.length > 1 ? 's' : ''} into ${targetAlbum}...`);

      for (const file of files) {
        try {
          const isPdf = file.type === 'application/pdf';
          const fileAlbum = targetAlbum === 'PDFs' && !isPdf ? 'Personal' : targetAlbum;
          const { dataUrl, thumbUrl } = isPdf ? await readFileAsDataUrl(file) : await processImageForVault(file);
          const id = generateId();
          const photoObj = {
            id,
            name: file.name,
            size: file.size,
            mimeType: file.type,
            album: fileAlbum,
            dataUrl,
            thumbUrl,
            createdAt: Date.now()
          };

          const payload = await VaultCrypto.encryptObject(State.cryptoKey, photoObj);
          await VaultDB.putItem({ id, type: 'photo', updatedAt: photoObj.createdAt, payload });
          const summary = Object.assign({}, photoObj);
          delete summary.dataUrl;
          State.photos.unshift(summary);
        } catch (err) {
          console.error(err);
          showToast(`Failed to encrypt ${file.name}`, 'error');
        }
      }

      updateSectionCounts();
      renderPhotos();
      showToast('Files encrypted in vault', 'success');
    }

    function readFileAsDataUrl(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (e) => resolve({ dataUrl: e.target.result, thumbUrl: '' });
        reader.onerror = () => reject(reader.error);
        reader.readAsDataURL(file);
      });
    }

    function processImageForVault(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = (e) => {
          const fullDataUrl = e.target.result;
          const img = new Image();
          img.onload = () => {
            const maxDim = 420;
            let w = img.width, h = img.height;
            if (w > h && w > maxDim) { h = Math.round((h * maxDim) / w); w = maxDim; }
            else if (h >= w && h > maxDim) { w = Math.round((w * maxDim) / h); h = maxDim; }
            const canvas = document.createElement('canvas');
            canvas.width = w; canvas.height = h;
            canvas.getContext('2d').drawImage(img, 0, 0, w, h);
            resolve({ dataUrl: fullDataUrl, thumbUrl: canvas.toDataURL('image/jpeg', 0.78) });
          };
          img.onerror = () => resolve({ dataUrl: fullDataUrl, thumbUrl: fullDataUrl });
          img.src = fullDataUrl;
        };
        reader.onerror = () => reject(reader.error);
        reader.readAsDataURL(file);
      });
    }

    function renderPhotos() {
      const albumBar = document.getElementById('photos-album-bar');
      const grid = document.getElementById('photos-grid');
      const emptyEl = document.getElementById('photos-empty');

      const albums = ['All', ...State.photoAlbums];
      albumBar.innerHTML = albums
        .map((alb) => {
          const active = alb === State.selectedAlbum;
          return `<button type="button" data-photo-album="${escapeHtml(alb)}" class="px-3 py-1.5 rounded-xl text-xs font-medium whitespace-nowrap transition ${
            active ? 'bg-ink text-white shadow-subtle' : 'bg-surface border border-borderSubtle text-inkMuted hover:text-ink'
          }">${escapeHtml(alb)}</button>`;
        })
        .join('');

      const batchBtn = document.getElementById('toggle-batch-select-btn');
      const batchExpBtn = document.getElementById('batch-export-btn');
      const batchDelBtn = document.getElementById('batch-delete-btn');
      document.getElementById('toggle-photo-thumbnails-btn').textContent =
        State.photoThumbnailsRevealed ? 'Hide Thumbnails' : 'Show Thumbnails';
      batchBtn.textContent = State.batchSelectMode ? 'Cancel Selection' : 'Select Multiple';
      const hasSel = State.batchSelectMode && State.selectedPhotoIds.size > 0;
      batchExpBtn.classList.toggle('hidden', !hasSel);
      batchDelBtn.classList.toggle('hidden', !hasSel);

      const q = State.searchQuery.trim().toLowerCase();
      const filtered = State.photos
        .filter((p) => {
          const isPdf = p.mimeType === 'application/pdf';
          const matchesAlbum =
            State.selectedAlbum === 'All' ||
            (State.selectedAlbum === 'PDFs' ? isPdf : (p.album || 'Personal') === State.selectedAlbum);
          const matchesQuery = !q || p.name.toLowerCase().includes(q);
          return matchesAlbum && matchesQuery;
        })
        .sort((a, b) => b.createdAt - a.createdAt);

      if (filtered.length === 0) {
        grid.innerHTML = '';
        emptyEl.classList.remove('hidden');
        emptyEl.classList.add('flex');
        return;
      }

      emptyEl.classList.add('hidden');
      emptyEl.classList.remove('flex');

      grid.innerHTML = filtered
        .map((photo) => {
          const isPdf = photo.mimeType === 'application/pdf';
          const checked = State.selectedPhotoIds.has(photo.id);
          const checkOverlay = State.batchSelectMode
            ? `<div class="absolute top-2.5 right-2.5 z-10 w-6 h-6 rounded-full flex items-center justify-center border ${checked ? 'bg-accent border-accent text-white' : 'bg-white/80 border-slate-300 text-transparent'}">✓</div>`
            : '';

          const albumOptions = State.photoAlbums
            .filter((album) => album !== 'PDFs' || isPdf)
            .map((album) => `<option value="${escapeHtml(album)}" ${album === (photo.album || 'Personal') ? 'selected' : ''}>${escapeHtml(album)}</option>`)
            .join('');
          const mediaHtml = isPdf
            ? `<div class="w-full h-full flex flex-col items-center justify-center p-4 bg-slate-50 text-center">
                <div class="w-12 h-12 rounded-2xl bg-red-50 text-red-600 flex items-center justify-center font-bold text-xs mb-2">PDF</div>
                <p class="text-xs font-medium text-ink line-clamp-2">${escapeHtml(photo.name)}</p>
                <p class="text-[10px] text-inkMuted mt-1">${formatBytes(photo.size)}</p>
              </div>`
            : `${photo.thumbUrl
                ? `<img src="${photo.thumbUrl}" alt="${escapeHtml(photo.name)}" loading="lazy" class="w-full h-full object-cover group-hover:scale-105 transition-transform duration-300 ${State.photoThumbnailsRevealed ? '' : 'blur-xl'}" />`
                : `<div class="w-full h-full flex items-center justify-center bg-slate-100 text-inkMuted"><span class="text-xs">Private photo</span></div>`}
               ${State.photoThumbnailsRevealed ? '' : `<div class="absolute inset-0 flex items-center justify-center pointer-events-none"><span class="rounded-full bg-slate-950/45 p-2 text-white" aria-label="Thumbnail hidden"><svg class="w-5 h-5" fill="none" stroke="currentColor" stroke-width="2" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" d="M3 3l18 18M10.58 10.59a2 2 0 002.83 2.82M9.88 5.09A10.94 10.94 0 0112 4.88c4.64 0 8.58 3.01 9.96 7.18a1.01 1.01 0 010 .64 10.96 10.96 0 01-2.27 3.53M6.23 6.24a11.01 11.01 0 00-4.19 5.82 1.01 1.01 0 000 .64 10.99 10.99 0 0010.35 7.18c1.23 0 2.42-.2 3.52-.58"/></svg></span></div>`}
               ${!State.batchSelectMode ? `<button type="button" onclick="event.stopPropagation();sharePhotoViaQr('${photo.id}')" class="absolute top-2 left-2 z-10 rounded-lg bg-white/90 px-2 py-1 text-[10px] font-medium text-ink shadow-subtle">Share QR</button>
               <select aria-label="Move photo to album" onclick="event.stopPropagation()" onchange="event.stopPropagation();movePhotoToAlbum('${photo.id}',this.value).catch(error=>showToast(error.message || 'Could not move photo', 'error'))" class="absolute top-2 right-2 z-10 max-w-[46%] rounded-lg bg-white/90 px-1.5 py-1 text-[10px] text-ink shadow-subtle">${albumOptions}</select>` : ''}
               <div class="absolute inset-x-0 bottom-0 p-2.5 bg-gradient-to-t from-slate-950/75 via-slate-950/30 to-transparent opacity-100 sm:opacity-0 sm:group-hover:opacity-100 transition-opacity">
                 <p class="text-[11px] font-medium text-white truncate">${escapeHtml(photo.name)}</p>
                 <p class="text-[10px] text-slate-300">${escapeHtml(photo.album || 'Personal')} · ${formatBytes(photo.size)}</p>
               </div>`;

          return `
            <div onclick="handlePhotoTileClick('${photo.id}')" class="group relative aspect-square rounded-2xl overflow-hidden bg-slate-100 border ${checked ? 'border-accent ring-2 ring-accent/30' : 'border-borderSubtle'} shadow-subtle cursor-pointer">
              ${checkOverlay}
              ${mediaHtml}
            </div>
          `;
        })
        .join('');
    }

    function selectPhotoAlbum(album) {
      State.selectedAlbum = album;
      renderPhotos();
    }

    function openAlbumManager() {
      renderAlbumManager();
      const modal = document.getElementById('album-manager-modal');
      modal.classList.remove('hidden');
      modal.classList.add('flex');
    }

    function closeAlbumManager() {
      const modal = document.getElementById('album-manager-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    function renderAlbumManager() {
      const list = document.getElementById('album-manager-list');
      list.innerHTML = State.photoAlbums.map((album) => `
        <div class="py-3 flex items-center justify-between gap-3">
          <span class="text-sm text-ink truncate">${escapeHtml(album)}</span>
          <div class="flex items-center gap-2 shrink-0">
            ${album === 'Personal' ? '' : `<button type="button" data-album-action="rename" data-album="${escapeHtml(album)}" class="text-xs font-medium text-accent">Rename</button>
            <button type="button" data-album-action="delete" data-album="${escapeHtml(album)}" class="text-xs font-medium text-red-600">Delete</button>`}
          </div>
        </div>`).join('');
    }

    async function createPhotoAlbum() {
      try {
        await setPhotoAlbums(PhotoAlbumManager.add(State.photoAlbums, document.getElementById('new-album-name-input').value));
        document.getElementById('new-album-name-input').value = '';
        renderAlbumManager();
        renderPhotos();
      } catch (error) {
        showToast(error.message || 'Could not create album', 'error');
      }
    }

    async function movePhotoToAlbum(photoId, album) {
      if (!State.photoAlbums.includes(album)) {
        throw new Error('Choose an existing album');
      }
      const record = await VaultDB.getItem(photoId);
      if (!record || record.type !== 'photo') throw new Error('Photo no longer exists');
      const value = await VaultCrypto.decryptObject(State.cryptoKey, record.payload);
      value.album = album;
      const payload = await VaultCrypto.encryptObject(State.cryptoKey, value);
      await VaultDB.putItem(Object.assign({}, record, { payload }));
      const summary = State.photos.find((photo) => photo.id === photoId);
      if (summary) summary.album = album;
      renderPhotos();
    }

    async function renamePhotoAlbum(oldName) {
      const newName = window.prompt('Rename album', oldName);
      if (newName === null) return;
      try {
        await setPhotoAlbums(PhotoAlbumManager.rename(State.photoAlbums, oldName, newName));
        const photosToMove = State.photos.filter((photo) => (photo.album || 'Personal') === oldName);
        for (const photo of photosToMove) await movePhotoToAlbum(photo.id, newName.trim());
        if (State.selectedAlbum === oldName) State.selectedAlbum = newName.trim();
        renderAlbumManager();
        renderPhotos();
      } catch (error) {
        showToast(error.message || 'Could not rename album', 'error');
      }
    }

    async function deletePhotoAlbum(name) {
      const confirmed = await customConfirm({
        title: `Delete "${name}" Album?`,
        message: 'Photos in this album will be moved to Personal, not deleted.',
        confirmText: 'Delete Album'
      });
      if (!confirmed) return;
      try {
        const photosToMove = State.photos.filter((photo) => (photo.album || 'Personal') === name);
        for (const photo of photosToMove) await movePhotoToAlbum(photo.id, 'Personal');
        await setPhotoAlbums(PhotoAlbumManager.remove(State.photoAlbums, name));
        if (State.selectedAlbum === name) State.selectedAlbum = 'All';
        renderAlbumManager();
        renderPhotos();
      } catch (error) {
        showToast(error.message || 'Could not delete album', 'error');
      }
    }

    async function sharePhotoViaQr(photoId) {
      try {
        const record = await VaultDB.getItem(photoId);
        if (!record || record.type !== 'photo') throw new Error('Photo no longer exists');
        const photo = await VaultCrypto.decryptObject(State.cryptoKey, record.payload);
        await QrTransfer.share('photo', photo);
      } catch (error) {
        showToast(error.message || 'Could not share photo', 'error');
      }
    }

    async function shareVaultItemViaQr(type, id) {
      const collection = type === 'note' ? State.notes : State.passwords;
      const item = collection.find((entry) => entry.id === id);
      if (item) await QrTransfer.share(type, item);
    }

    async function saveImportedTransferItem(type, source) {
      if (!State.cryptoKey) throw new Error('Unlock this vault before saving a transfer');
      const id = generateId();
      const now = Date.now();
      let value;
      if (type === 'note') {
        value = Object.assign({}, source, { id, createdAt: now, updatedAt: now });
        delete value.deletedAt;
      } else if (type === 'password') {
        value = Object.assign({}, source, { id, updatedAt: now });
        delete value.deletedAt;
      } else if (type === 'photo' && source.mimeType !== 'application/pdf') {
        const blob = await (await fetch(source.dataUrl)).blob();
        const file = new File([blob], source.name || 'transferred-photo', { type: blob.type || source.mimeType });
        const processed = await processImageForVault(file);
        value = Object.assign({}, source, {
          id,
          dataUrl: processed.dataUrl,
          thumbUrl: processed.thumbUrl,
          size: blob.size,
          album: State.selectedAlbum === 'All' ? 'Personal' : State.selectedAlbum,
          createdAt: now
        });
        delete value.deletedAt;
      } else {
        throw new Error('Unsupported or invalid transferred item');
      }

      const payload = await VaultCrypto.encryptObject(State.cryptoKey, value);
      await VaultDB.putItem({ id, type, updatedAt: now, payload });
      if (type === 'note') State.notes.unshift(value);
      else if (type === 'password') State.passwords.unshift(value);
      else {
        const summary = Object.assign({}, value);
        delete summary.dataUrl;
        State.photos.unshift(summary);
      }
      updateSectionCounts();
      if (State.activeTab === 'notes') renderNotes();
      else if (State.activeTab === 'passwords') renderPasswords();
      else if (State.activeTab === 'photos') renderPhotos();
    }

    function handlePhotoTileClick(id) {
      if (State.batchSelectMode) {
        if (State.selectedPhotoIds.has(id)) State.selectedPhotoIds.delete(id);
        else State.selectedPhotoIds.add(id);
        renderPhotos();
      } else {
        openLightbox(id).catch((error) => showToast(error.message || 'Could not open private file', 'error'));
      }
    }

    async function batchExportSelectedPhotos() {
      const selected = State.photos.filter((p) => State.selectedPhotoIds.has(p.id));
      try {
        for (const item of selected) {
          const record = await VaultDB.getItem(item.id);
          if (!record) continue;
          const value = await VaultCrypto.decryptObject(State.cryptoKey, record.payload);
          const url = URL.createObjectURL(await (await fetch(value.dataUrl)).blob());
          const a = document.createElement('a');
          a.href = url;
          a.download = item.name || 'cipherpad-file';
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
        showToast(`Exported ${selected.length} file${selected.length > 1 ? 's' : ''}`, 'success');
      } catch (error) {
        showToast(error.message || 'Could not export selected files', 'error');
      }
    }

    async function batchDeleteSelectedPhotos() {
      const count = State.selectedPhotoIds.size;
      if (!count) return;
      const ok = await customConfirm({ title: `Move ${count} Files to Trash?`, message: 'You can restore these files for 30 days before they are permanently deleted.' });
      if (!ok) return;

      try {
        for (const id of State.selectedPhotoIds) await softDeleteVaultItem('photo', id);
        State.selectedPhotoIds.clear();
        State.batchSelectMode = false;
        updateSectionCounts();
        renderPhotos();
        showToast(`${count} file${count === 1 ? '' : 's'} moved to Trash`);
      } catch (error) {
        showToast(error.message || 'Could not move selected files to Trash', 'error');
      }
    }

    async function openLightbox(photoId) {
      const photo = State.photos.find((p) => p.id === photoId);
      if (!photo || !State.cryptoKey) return;
      closeLightbox();
      const key = State.cryptoKey;
      const record = await VaultDB.getItem(photoId);
      if (!record || State.cryptoKey !== key) return;
      const value = await VaultCrypto.decryptObject(key, record.payload);
      if (State.cryptoKey !== key) return;
      const blob = await (await fetch(value.dataUrl)).blob();
      State.activePhotoObjectUrl = URL.createObjectURL(blob);
      State.activeLightboxPhotoId = photoId;
      State.lightboxZoomed = false;

      const lb = document.getElementById('photo-lightbox');
      const img = document.getElementById('lightbox-img');
      const pdfFrame = document.getElementById('lightbox-pdf');
      const zoomBtn = document.getElementById('lightbox-zoom-btn');

      document.getElementById('lightbox-title').textContent = photo.name;
      document.getElementById('lightbox-meta').textContent = `${photo.album || 'Personal'} • ${formatBytes(photo.size)} • ${formatDate(photo.createdAt)}`;

      if (photo.mimeType === 'application/pdf') {
        img.classList.add('hidden');
        zoomBtn.classList.add('hidden');
        pdfFrame.classList.remove('hidden');
        pdfFrame.src = State.activePhotoObjectUrl;
      } else {
        pdfFrame.classList.add('hidden');
        pdfFrame.src = '';
        img.classList.remove('hidden');
        zoomBtn.classList.remove('hidden');
        img.src = State.activePhotoObjectUrl;
        img.style.transform = 'scale(1)';
      }

      lb.classList.remove('hidden');
      lb.classList.add('flex');
    }

    function closeLightbox() {
      const lb = document.getElementById('photo-lightbox');
      lb.classList.add('hidden');
      lb.classList.remove('flex');
      document.getElementById('lightbox-img').src = '';
      document.getElementById('lightbox-pdf').src = '';
      if (State.activePhotoObjectUrl) URL.revokeObjectURL(State.activePhotoObjectUrl);
      State.activePhotoObjectUrl = null;
      State.activeLightboxPhotoId = null;
    }

    function toggleLightboxZoom() {
      const img = document.getElementById('lightbox-img');
      State.lightboxZoomed = !State.lightboxZoomed;
      img.style.transform = State.lightboxZoomed ? 'scale(1.75)' : 'scale(1)';
    }

    async function downloadActivePhoto() {
      const photo = State.photos.find((p) => p.id === State.activeLightboxPhotoId);
      if (!photo) return;
      const record = await VaultDB.getItem(photo.id);
      if (!record) return;
      const value = await VaultCrypto.decryptObject(State.cryptoKey, record.payload);
      const url = URL.createObjectURL(await (await fetch(value.dataUrl)).blob());
      const a = document.createElement('a');
      a.href = url;
      a.download = photo.name || 'cipherpad-file';
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    }

    async function deleteActivePhoto() {
      const id = State.activeLightboxPhotoId;
      if (!id) return;
      const ok = await customConfirm({ title: 'Move Private File to Trash?', message: 'You can restore this file for 30 days before it is permanently deleted.' });
      if (!ok) return;
      try {
        await softDeleteVaultItem('photo', id);
        closeLightbox();
        renderPhotos();
        showToast('File moved to Trash');
      } catch (error) {
        showToast(error.message || 'Could not move file to Trash', 'error');
      }
    }

    // Storage Quota, Backup Export/Restore & Hardened Reset
    async function updateStorageQuotaUI() {
      const textEl = document.getElementById('storage-quota-text');
      const barEl = document.getElementById('storage-quota-bar');
      if (navigator.storage && navigator.storage.estimate) {
        const est = await navigator.storage.estimate();
        const used = est.usage || 0;
        const quota = est.quota || 1;
        const pct = Math.min(100, Math.max(1, Math.round((used / quota) * 100)));
        textEl.textContent = `${formatBytes(used)} / ${formatBytes(quota)}`;
        barEl.style.width = `${pct}%`;
      } else {
        textEl.textContent = 'Local IndexedDB';
      }
    }

    function openSettingsModal() {
      document.getElementById('settings-verify-key-input').value = '';
      updateBiometricSettingsUI();
      updateStorageQuotaUI();
      const modal = document.getElementById('settings-modal');
      modal.classList.remove('hidden');
      modal.classList.add('flex');
    }

    function closeSettingsModal() {
      const modal = document.getElementById('settings-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    function formatRecoveryKeyInput(raw) {
      const clean = VaultCrypto.normalizeRecoveryKey(raw).slice(0, 24);
      return (clean.match(/.{1,4}/g) || []).join('-');
    }

    function openHardenedResetModal(fromLockScreen = false) {
      const modal = document.getElementById('hardened-reset-modal');
      document.getElementById('reset-modal-title').textContent = fromLockScreen ? 'Reset Vault (Recovery Key Required)' : 'Hardened Vault Reset';
      const keyInput = document.getElementById('reset-recovery-key-input');
      const phraseInput = document.getElementById('reset-phrase-input');
      const statusEl = document.getElementById('reset-key-status');

      keyInput.value = '';
      phraseInput.value = '';
      statusEl.textContent = 'Only the most recently generated Recovery Key is accepted.';
      statusEl.className = 'text-[11px] text-inkMuted';

      if (State.resetCountdownTimer) clearInterval(State.resetCountdownTimer);
      State.resetCountdownRemaining = 5;
      updateHardenedResetButtonState();

      State.resetCountdownTimer = setInterval(() => {
        State.resetCountdownRemaining = Math.max(0, State.resetCountdownRemaining - 1);
        updateHardenedResetButtonState();
        if (State.resetCountdownRemaining === 0) {
          clearInterval(State.resetCountdownTimer);
          State.resetCountdownTimer = null;
        }
      }, 1000);

      modal.classList.remove('hidden');
      modal.classList.add('flex');
      setTimeout(() => keyInput.focus(), 50);
    }

    function closeHardenedResetModal() {
      if (State.resetCountdownTimer) clearInterval(State.resetCountdownTimer);
      const modal = document.getElementById('hardened-reset-modal');
      modal.classList.add('hidden');
      modal.classList.remove('flex');
    }

    function updateHardenedResetButtonState() {
      const wipeBtn = document.getElementById('confirm-wipe-vault-btn');
      const keyVal = VaultCrypto.normalizeRecoveryKey(document.getElementById('reset-recovery-key-input').value);
      const phraseVal = document.getElementById('reset-phrase-input').value.trim();

      if (State.resetCountdownRemaining > 0) {
        wipeBtn.disabled = true;
        wipeBtn.textContent = `Wait ${State.resetCountdownRemaining}s...`;
        return;
      }
      wipeBtn.disabled = !(keyVal.length === 24 && phraseVal === 'DELETE ALL DATA');
      wipeBtn.textContent = 'Download Backup & Wipe Vault';
    }

    async function executeHardenedVaultReset() {
      const keyInput = document.getElementById('reset-recovery-key-input');
      const phraseInput = document.getElementById('reset-phrase-input');
      const statusEl = document.getElementById('reset-key-status');

      if (State.resetCountdownRemaining > 0 || phraseInput.value.trim() !== 'DELETE ALL DATA') return;
      const validKey = await verifyRecoveryKeyAgainstMeta(keyInput.value);
      if (!validKey) {
        statusEl.textContent = 'Invalid or outdated Recovery Key. Only your latest generated key works.';
        statusEl.className = 'text-[11px] font-medium text-red-600';
        showToast('Invalid or outdated Recovery Key', 'error');
        return;
      }

      try {
        const authMeta = await VaultDB.getMeta('auth');
        const items = await VaultDB.getAllEncryptedItems();
        if (authMeta) {
          const emergencyPayload = { app: 'CipherPad', type: 'emergency-auto-backup', version: 1, exportedAt: new Date().toISOString(), auth: authMeta, items };
          const blob = new Blob([JSON.stringify(emergencyPayload, null, 2)], { type: 'application/json' });
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url;
          a.download = `cipherpad-emergency-backup-${new Date().toISOString().slice(0, 10)}.json`;
          document.body.appendChild(a);
          a.click();
          document.body.removeChild(a);
          URL.revokeObjectURL(url);
        }
      } catch (_) {}

      await VaultDB.clearAll();
      State.cryptoKey = null;
      State.authMeta = null;
      State.notes = [];
      State.passwords = [];
      State.cards = [];
      State.photos = [];
      State.trash = [];
      State.photoAlbums = PhotoAlbumManager.defaults.slice();

      closeLightbox();
      closeAlbumManager();
      QrTransfer.stopSend();
      QrTransfer.closeReceive();
      closeHardenedResetModal();
      closeSettingsModal();
      document.getElementById('app-shell').classList.add('hidden');
      document.getElementById('lock-screen').classList.remove('hidden');
      await initAuthScreen();
      showToast('Emergency backup saved & CipherPad reset', 'success');
    }

    async function exportEncryptedVaultBackup() {
      try {
        const authMeta = await VaultDB.getMeta('auth');
        const items = await VaultDB.getAllEncryptedItems();
        const backupPayload = { app: 'CipherPad', version: 1, exportedAt: new Date().toISOString(), auth: authMeta, items };
        const blob = new Blob([JSON.stringify(backupPayload, null, 2)], { type: 'application/json' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `cipherpad-backup-${new Date().toISOString().slice(0, 10)}.json`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        showToast('Encrypted backup downloaded', 'success');
      } catch (_) {
        showToast('Failed to export backup', 'error');
      }
    }

    async function importEncryptedVaultBackup(file) {
      if (!file) return;
      try {
        const parsed = JSON.parse(await file.text());
        if (!parsed || !parsed.auth || !Array.isArray(parsed.items)) {
          showToast('Invalid CipherPad backup file', 'error');
          return;
        }
        const confirmed = await customConfirm({
          title: 'Restore Encrypted Backup?',
          message: `Replaces local data with ${parsed.items.length} encrypted items. Unlock using that backup's Master PIN/Passphrase.`,
          confirmText: 'Restore Backup',
          danger: false
        });
        if (!confirmed) return;

        await VaultDB.clearAll();
        await VaultDB.setMeta('auth', parsed.auth);
        for (const rec of parsed.items) await VaultDB.putItem(rec);
        closeSettingsModal();
        lockVault();
        showToast('Backup restored! Unlock with your Master PIN.', 'success');
      } catch (_) {
        showToast('Corrupt or unreadable backup file', 'error');
      }
    }

    // Event Wiring
    window.addEventListener('DOMContentLoaded', async () => {
      QrTransfer.configure({
        state: State,
        crypto: VaultCrypto,
        toast: showToast,
        saveImported: saveImportedTransferItem
      });
      await VaultDB.init();
      await initAuthScreen();

      document.getElementById('biometric-unlock-btn').addEventListener('click', attemptBiometricUnlock);
      document.getElementById('toggle-biometric-btn').addEventListener('click', () => {
        if (State.authMeta && State.authMeta.biometricEnabled) disableBiometricUnlock();
        else enableBiometricUnlock();
      });

      document.getElementById('change-master-secret-btn').addEventListener('click', () => {
        changeMasterSecretAndReEncrypt(document.getElementById('new-master-secret-input').value);
      });

      document.getElementById('mode-pin-btn').addEventListener('click', () => setAuthMode('pin'));
      document.getElementById('mode-pass-btn').addEventListener('click', () => setAuthMode('passphrase'));

      document.querySelectorAll('.pin-key').forEach((btn) => {
        btn.addEventListener('click', () => {
          if (State.pinBuffer.length < 6) {
            State.pinBuffer += btn.dataset.digit;
            renderPinDots();
            if (!State.isSetupMode && State.pinBuffer.length === 6) handlePinSubmit();
          }
        });
      });

      document.getElementById('pin-backspace-btn').addEventListener('click', () => {
        State.pinBuffer = State.pinBuffer.slice(0, -1);
        renderPinDots();
      });
      document.getElementById('pin-submit-btn').addEventListener('click', handlePinSubmit);

      document.getElementById('toggle-passphrase-vis').addEventListener('click', () => {
        const inp = document.getElementById('passphrase-input');
        inp.type = inp.type === 'password' ? 'text' : 'password';
      });

      document.getElementById('passphrase-form').addEventListener('submit', async (e) => {
        e.preventDefault();
        const pass = document.getElementById('passphrase-input').value;
        if (pass.length < 4) { showToast('Passphrase must be at least 4 characters', 'error'); return; }
        if (State.isSetupMode) {
          if (pass !== document.getElementById('passphrase-confirm-input').value) { showToast('Passphrases do not match', 'error'); return; }
          await createNewVault(pass, 'passphrase');
        } else {
          await attemptUnlockVault(pass);
        }
      });

      document.getElementById('setup-copy-key-btn').addEventListener('click', () => {
        if (State.pendingRecoveryKey) copyTextToClipboard(State.pendingRecoveryKey, 'Recovery Key');
      });
      document.getElementById('setup-download-key-btn').addEventListener('click', () => {
        if (State.pendingRecoveryKey) downloadRecoveryKeyTxt(State.pendingRecoveryKey);
      });
      document.getElementById('setup-recovery-confirm-chk').addEventListener('change', (e) => {
        document.getElementById('setup-continue-vault-btn').disabled = !e.target.checked;
      });
      document.getElementById('setup-continue-vault-btn').addEventListener('click', closeRecoverySetupModal);

      document.getElementById('restore-from-lock-btn').addEventListener('click', () => document.getElementById('import-backup-input').click());
      document.getElementById('emergency-recovery-btn').addEventListener('click', () => openHardenedResetModal(true));

      document.querySelectorAll('.nav-item, .mobile-nav-item').forEach((btn) => {
        btn.addEventListener('click', () => switchTab(btn.dataset.tab));
      });
      document.getElementById('empty-trash-btn').addEventListener('click', emptyTrash);
      document.getElementById('scan-qr-transfer-btn').addEventListener('click', QrTransfer.startReceive);

      document.getElementById('primary-add-btn').addEventListener('click', () => {
        if (State.activeTab === 'notes') openNoteModal();
        else if (State.activeTab === 'passwords') openPasswordModal();
        else if (State.activeTab === 'cards') openCardModal();
        else if (State.activeTab === 'photos') document.getElementById('photo-upload-input').click();
      });

      document.getElementById('desktop-lock-btn').addEventListener('click', lockVault);
      document.getElementById('top-lock-btn').addEventListener('click', lockVault);
      document.getElementById('desktop-settings-btn').addEventListener('click', openSettingsModal);
      document.getElementById('mobile-settings-btn').addEventListener('click', openSettingsModal);
      document.getElementById('export-vault-btn').addEventListener('click', exportEncryptedVaultBackup);
      document.getElementById('import-vault-btn').addEventListener('click', () => document.getElementById('import-backup-input').click());
      document.getElementById('import-backup-input').addEventListener('change', (e) => {
        importEncryptedVaultBackup(e.target.files[0]);
        e.target.value = '';
      });

      document.getElementById('toggle-audit-filter-btn').addEventListener('click', () => {
        State.auditIssuesOnly = !State.auditIssuesOnly;
        renderPasswords();
      });
      document.getElementById('import-csv-btn').addEventListener('click', () => document.getElementById('import-csv-input').click());
      document.getElementById('import-csv-empty-btn').addEventListener('click', () => document.getElementById('import-csv-input').click());
      document.getElementById('import-csv-input').addEventListener('change', (e) => {
        importPasswordsFromCSV(e.target.files[0]);
        e.target.value = '';
      });

      const settingsVerifyInput = document.getElementById('settings-verify-key-input');
      settingsVerifyInput.addEventListener('input', (e) => { e.target.value = formatRecoveryKeyInput(e.target.value); });
      document.getElementById('settings-verify-key-btn').addEventListener('click', async () => {
        const ok = await verifyRecoveryKeyAgainstMeta(settingsVerifyInput.value);
        showToast(ok ? 'Recovery Key verified!' : 'Invalid or outdated Recovery Key.', ok ? 'success' : 'error');
      });
      document.getElementById('settings-rotate-key-btn').addEventListener('click', rotateRecoveryKeyInSettings);
      document.getElementById('settings-open-reset-btn').addEventListener('click', () => openHardenedResetModal(false));

      const resetKeyInput = document.getElementById('reset-recovery-key-input');
      resetKeyInput.addEventListener('input', (e) => {
        e.target.value = formatRecoveryKeyInput(e.target.value);
        updateHardenedResetButtonState();
      });
      document.getElementById('reset-phrase-input').addEventListener('input', updateHardenedResetButtonState);
      document.getElementById('confirm-wipe-vault-btn').addEventListener('click', executeHardenedVaultReset);

      document.getElementById('autolock-select').addEventListener('change', (e) => {
        State.autoLockMinutes = parseInt(e.target.value, 10);
        resetAutoLockTimer();
        showToast(State.autoLockMinutes > 0 ? `Auto-lock set to ${State.autoLockMinutes} min` : 'Auto-lock disabled');
      });
      document.getElementById('clipboard-clear-chk').addEventListener('change', (e) => {
        State.clipboardAutoClear = e.target.checked;
      });
      ['click', 'keydown', 'touchstart'].forEach((evt) => window.addEventListener(evt, resetAutoLockTimer, { passive: true }));

      const handleSearchInput = (e) => {
        State.searchQuery = e.target.value;
        document.getElementById('global-search-input').value = State.searchQuery;
        document.getElementById('mobile-search-input').value = State.searchQuery;
        if (State.activeTab === 'notes') renderNotes();
        else if (State.activeTab === 'passwords') renderPasswords();
        else if (State.activeTab === 'cards') renderCards();
        else if (State.activeTab === 'photos') renderPhotos();
        else if (State.activeTab === 'trash') renderTrash();
      };
      document.getElementById('global-search-input').addEventListener('input', handleSearchInput);
      document.getElementById('mobile-search-input').addEventListener('input', handleSearchInput);

      document.getElementById('note-pin-toggle').addEventListener('click', () => {
        State.editingNotePinned = !State.editingNotePinned;
        updateNotePinIcon();
      });
      document.getElementById('note-mode-edit-btn').addEventListener('click', () => setNoteModalTab('edit'));
      document.getElementById('note-mode-preview-btn').addEventListener('click', () => setNoteModalTab('preview'));
      document.getElementById('note-insert-check-btn').addEventListener('click', () => {
        setNoteModalTab('edit');
        const ta = document.getElementById('note-content-input');
        const prefix = ta.value && !ta.value.endsWith('\n') ? '\n' : '';
        ta.value += `${prefix}- [ ] `;
        ta.focus();
      });
      document.getElementById('note-copy-btn').addEventListener('click', () => {
        const content = document.getElementById('note-content-input').value;
        if (content) copyTextToClipboard(content, 'Note content');
      });
      document.getElementById('note-form').addEventListener('submit', saveNoteForm);

      document.getElementById('password-form').addEventListener('submit', savePasswordForm);
      document.getElementById('pw-secret-input').addEventListener('input', (e) => updatePasswordStrengthUI(e.target.value));
      document.getElementById('toggle-pw-generator-btn').addEventListener('click', () => {
        const panel = document.getElementById('pw-generator-panel');
        panel.classList.toggle('hidden');
        if (!panel.classList.contains('hidden')) generateStrongPassword();
      });
      document.getElementById('quick-roll-pw-btn').addEventListener('click', generateStrongPassword);
      document.getElementById('gen-length-slider').addEventListener('input', (e) => {
        document.getElementById('gen-length-val').textContent = e.target.value;
        generateStrongPassword();
      });
      ['gen-upper', 'gen-numbers', 'gen-symbols'].forEach((id) => document.getElementById(id).addEventListener('change', generateStrongPassword));

      document.getElementById('card-form').addEventListener('submit', saveCardForm);

      document.getElementById('toggle-batch-select-btn').addEventListener('click', () => {
        State.batchSelectMode = !State.batchSelectMode;
        State.selectedPhotoIds.clear();
        renderPhotos();
      });
      document.getElementById('batch-export-btn').addEventListener('click', batchExportSelectedPhotos);
      document.getElementById('batch-delete-btn').addEventListener('click', batchDeleteSelectedPhotos);
      document.getElementById('photos-album-bar').addEventListener('click', (e) => {
        const button = e.target.closest('[data-photo-album]');
        if (button) selectPhotoAlbum(button.dataset.photoAlbum);
      });
      document.getElementById('manage-albums-btn').addEventListener('click', openAlbumManager);
      document.getElementById('close-album-manager-btn').addEventListener('click', closeAlbumManager);
      document.getElementById('create-album-btn').addEventListener('click', createPhotoAlbum);
      document.getElementById('new-album-name-input').addEventListener('keydown', (e) => {
        if (e.key === 'Enter') createPhotoAlbum();
      });
      document.getElementById('album-manager-list').addEventListener('click', (e) => {
        const button = e.target.closest('[data-album-action]');
        if (!button) return;
        if (button.dataset.albumAction === 'rename') renamePhotoAlbum(button.dataset.album);
        else if (button.dataset.albumAction === 'delete') deletePhotoAlbum(button.dataset.album);
      });
      document.getElementById('toggle-photo-thumbnails-btn').addEventListener('click', () => {
        State.photoThumbnailsRevealed = !State.photoThumbnailsRevealed;
        renderPhotos();
      });

      const photoInput = document.getElementById('photo-upload-input');
      const dropzone = document.getElementById('photo-dropzone');
      dropzone.addEventListener('click', () => photoInput.click());
      photoInput.addEventListener('change', (e) => { handlePhotoFilesUpload(e.target.files); e.target.value = ''; });
      dropzone.addEventListener('dragover', (e) => { e.preventDefault(); dropzone.classList.add('border-accent', 'bg-indigo-50/40'); });
      dropzone.addEventListener('dragleave', () => dropzone.classList.remove('border-accent', 'bg-indigo-50/40'));
      dropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        dropzone.classList.remove('border-accent', 'bg-indigo-50/40');
        handlePhotoFilesUpload(e.dataTransfer.files);
      });

      document.getElementById('lightbox-zoom-btn').addEventListener('click', toggleLightboxZoom);
      document.getElementById('lightbox-stage').addEventListener('click', (e) => { if (e.target.id === 'lightbox-img') toggleLightboxZoom(); });
      document.getElementById('lightbox-download-btn').addEventListener('click', () => {
        downloadActivePhoto().catch((error) => showToast(error.message || 'Could not download file', 'error'));
      });
      document.getElementById('lightbox-delete-btn').addEventListener('click', deleteActivePhoto);

      document.getElementById('install-pwa-btn').addEventListener('click', async () => {
        if (!window.deferredInstallPrompt) return;
        window.deferredInstallPrompt.prompt();
        const { outcome } = await window.deferredInstallPrompt.userChoice;
        if (outcome === 'accepted') document.getElementById('install-pwa-btn').classList.add('hidden');
        window.deferredInstallPrompt = null;
      });
    });

