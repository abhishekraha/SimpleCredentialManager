// Interactive Terminal Tabs
function switchTab(tabId) {
  const buttons = document.querySelectorAll('.tab-btn');
  buttons.forEach(btn => {
    if (btn.getAttribute('data-tab') === tabId) {
      btn.classList.add('active');
    } else {
      btn.classList.remove('active');
    }
  });

  const panels = document.querySelectorAll('.tab-content');
  panels.forEach(panel => {
    if (panel.id === tabId) {
      panel.classList.add('active');
    } else {
      panel.classList.remove('active');
    }
  });
}

// Mode View Switcher (Desktop Client vs Server Mode)
function switchModeView(modeId) {
  const desktopBtn = document.getElementById('btn-mode-desktop');
  const serverBtn = document.getElementById('btn-mode-server');
  const desktopPanel = document.getElementById('mode-desktop');
  const serverPanel = document.getElementById('mode-server');

  if (modeId === 'mode-desktop') {
    if (desktopBtn) desktopBtn.classList.add('active');
    if (serverBtn) serverBtn.classList.remove('active');
    if (desktopPanel) {
      desktopPanel.classList.add('active');
      desktopPanel.style.display = 'block';
    }
    if (serverPanel) {
      serverPanel.classList.remove('active');
      serverPanel.style.display = 'none';
    }
  } else {
    if (serverBtn) serverBtn.classList.add('active');
    if (desktopBtn) desktopBtn.classList.remove('active');
    if (serverPanel) {
      serverPanel.classList.add('active');
      serverPanel.style.display = 'block';
    }
    if (desktopPanel) {
      desktopPanel.classList.remove('active');
      desktopPanel.style.display = 'none';
    }
  }
}

// OS Quickstart Tabs
function switchOsTab(osId) {
  const buttons = document.querySelectorAll('#modes .quickstart-box .os-tab');
  buttons.forEach(btn => {
    if (btn.getAttribute('data-os') === osId) {
      btn.classList.add('active');
    } else {
      btn.classList.remove('active');
    }
  });

  const panels = document.querySelectorAll('#modes .quickstart-box .os-tab-content');
  panels.forEach(panel => {
    if (panel.id === osId) {
      panel.classList.add('active');
    } else {
      panel.classList.remove('active');
    }
  });
}

function switchServerRunTab(tabId) {
  const buttons = document.querySelectorAll('.server-run-tab');
  buttons.forEach(btn => {
    if (btn.getAttribute('data-server-run') === tabId) {
      btn.classList.add('active');
    } else {
      btn.classList.remove('active');
    }
  });

  const panels = document.querySelectorAll('.server-run-panel');
  panels.forEach(panel => {
    if (panel.id === tabId) {
      panel.classList.add('active');
    } else {
      panel.classList.remove('active');
    }
  });
}

// Clipboard Copy Helper
function copyCode(btn, text) {
  navigator.clipboard.writeText(text).then(() => {
    const originalHtml = btn.innerHTML;
    btn.innerHTML = '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M20 6L9 17l-5-5"/></svg> Copied!';
    btn.style.color = '#34d399';
    btn.style.borderColor = '#10b981';

    setTimeout(() => {
      btn.innerHTML = originalHtml;
      btn.style.color = '';
      btn.style.borderColor = '';
    }, 2000);
  }).catch(err => {
    console.error('Failed to copy: ', err);
  });
}

// Mobile Menu Toggle
function toggleMobileMenu() {
  const menu = document.getElementById('mobileMenu');
  if (menu) {
    menu.classList.toggle('open');
  }
}

// Live TOTP countdown simulation in the illustrative terminal demo
let totpSeconds = 30 - (Math.floor(Date.now() / 1000) % 30);
function updateTotpCountdown() {
  const totpTimerEl = document.getElementById('liveTotpTimer');
  if (totpTimerEl) {
    totpTimerEl.textContent = `(${totpSeconds}s remaining)`;
  }
  totpSeconds--;
  if (totpSeconds < 0) {
    totpSeconds = 29;
    const totpCodeEl = document.getElementById('liveTotpCode');
    if (totpCodeEl) {
      const randomCode = Math.floor(100000 + Math.random() * 900000);
      totpCodeEl.textContent = `${String(randomCode).slice(0, 3)} ${String(randomCode).slice(3)}`;
    }
  }
}
setInterval(updateTotpCountdown, 1000);
updateTotpCountdown();

// Tech Badge Explainer Modal Knowledge Base
const TECH_SPECS = {
  'scrypt': {
    category: 'Key Derivation',
    title: 'Scrypt Split-Material Derivation',
    subtitle: 'Active v4 verifier and vault-key derivation',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>',
    what: 'SCM derives a 32-byte password verifier and a 32-byte vault key from the master password using Scrypt with a random 16-byte salt stored in <code>.simpleCredentialManager.metadata</code>.',
    why: 'Scrypt is deliberately memory- and CPU-intensive, slowing offline guessing if someone obtains the vault database and metadata. Splitting the 64-byte output keeps the stored verifier separate from the encryption key derived at unlock time.',
    how: 'The active code uses <code>Scrypt(salt, length=64, n=16384, r=8, p=1)</code>. The first 32 bytes are base64url-encoded and stored as the verifier, compared with <code>hmac.compare_digest</code>. The last 32 bytes are used as the Fernet key in process memory and zeroized on lock. Argon2id and envelope-KEK helpers exist in <code>CodecUtils.py</code> but are <strong>not wired</strong> into authentication, storage, migration, or password change.',
    code: `# Active key derivation in dev/abhishekraha/secretmanager/codec/CodecUtils.py
def _derive_key_material(master_password, salt, length):
    kdf = Scrypt(
        salt=salt,
        length=length,
        n=2 ** 14,   # 16384
        r=8,
        p=1,
    )
    return kdf.derive(master_password.encode("utf-8"))

# _build_session_material() requests 64 bytes:
# [0:32]  -> base64url verifier stored in .metadata
# [32:64] -> Fernet vault key used while unlocked`
  },
  'vault-encryption': {
    category: 'Vault Storage',
    title: 'Fernet Row-Level Field Encryption',
    subtitle: 'AES-128-CBC confidentiality + HMAC-SHA256 authentication',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="11" width="18" height="11" rx="2" ry="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>',
    what: 'Each secret row stores Fernet-encrypted <code>name_encrypted</code>, <code>username_encrypted</code>, and <code>payload_encrypted</code> fields in SQLite. The payload decrypts to JSON containing the password, URL, comments, TOTP secret, and tags.',
    why: 'Encrypting sensitive fields at the row level means the database file never stores plaintext credentials. Fernet authenticates ciphertext with HMAC-SHA256, so tampering or a wrong vault key fails decryption instead of returning garbage.',
    how: 'The Fernet key is the last 32 bytes of the Scrypt output. <code>category</code>, <code>is_favorite</code>, <code>created_at</code>, <code>updated_at</code>, and the deterministic <code>blind_index</code> remain visible metadata in SQLite. The service loads all decrypted records into memory on unlock and rewrites the rows from that map on changes. Changing the master password re-derives the key and re-encrypts every row; it is not an instant envelope re-wrap.',
    code: `-- Core SQLite schema in SqliteVaultStorage.init_db()
CREATE TABLE secrets (
    id TEXT PRIMARY KEY,
    blind_index TEXT NOT NULL,
    name_encrypted BLOB NOT NULL,
    username_encrypted BLOB NOT NULL,
    payload_encrypted BLOB NOT NULL,
    category TEXT DEFAULT 'login',
    is_favorite INTEGER DEFAULT 0,
    created_at TEXT NOT NULL,
    updated_at TEXT
);

-- payload_encrypted decrypts to JSON with:
-- { password, url, comments, totp_secret, tags }`
  },
  'sqlite-wal': {
    category: 'Storage & Indexing',
    title: 'SQLite WAL + HMAC Blind Index',
    subtitle: 'Crash-resistant local storage with exact-name indexed updates',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M4 7v10c0 2 1.5 3 3.5 3h9c2 0 3.5-1 3.5-3V7c0-2-1.5-3-3.5-3h-9C5.5 4 4 5 4 7z"/><line x1="9" y1="9" x2="15" y2="9"/><line x1="9" y1="13" x2="15" y2="13"/></svg>',
    what: 'SCM stores the vault in <code>vault.scmdb</code> using SQLite Write-Ahead Logging. A deterministic HMAC-SHA256 blind index over the lowercased, trimmed secret name supports exact-name row updates without looking up plaintext names in SQL.',
    why: 'WAL mode gives SQLite transactional durability and lets reads proceed while writes are committed. Blind indexes let the database locate a row by name without storing the name in plaintext, while keeping the search index independent from the encryption key via HKDF domain separation.',
    how: '<code>SqliteVaultStorage</code> sets <code>PRAGMA journal_mode=WAL</code>, <code>synchronous=NORMAL</code>, and <code>foreign_keys=ON</code>. The blind-index key is <code>HKDFExpand(SHA256, vault_key, info=b"scm-blind-index-key-v1", length=32)</code>; the index value is <code>HMAC-SHA256(blind_key, name.strip().lower())</code>. The active service still loads <strong>all</strong> decrypted secrets into memory on unlock; search and filtering run over that in-memory dictionary.',
    code: `PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA foreign_keys = ON;

-- From CodecUtils / SqliteVaultStorage
blind_key = HKDFExpand(
    algorithm=SHA256(),
    length=32,
    info=b"scm-blind-index-key-v1",
).derive(vault_key)

blind_index = HMAC-SHA256(
    blind_key,
    name.strip().lower().encode("utf-8"),
).hexdigest()`
  },
  'totp': {
    category: 'Multi-Factor Authentication',
    title: 'RFC 6238 TOTP Codes',
    subtitle: 'Local time-based one-time password generation',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><polyline points="12 6 12 12 16 14"/></svg>',
    what: '<strong>RFC 6238</strong> turns a shared secret and the current time step into a short-lived one-time code. SCM stores Base32 seeds or <code>otpauth://</code> URIs with a credential and generates the code locally.',
    why: 'Keeping TOTP generation inside the vault avoids a separate authenticator app and keeps the TOTP seed under the same encrypted storage and access controls as the password.',
    how: '<code>TotpService</code> parses Base32 secrets and <code>otpauth://</code> URIs and defaults to 6 digits, a 30-second period, and HMAC-SHA1. Codes are generated in the desktop UI, via <code>scm totp NAME</code>, or through the session-protected server endpoint. TOTP secrets are inside Fernet-encrypted <code>payload_encrypted</code>. There is no camera QR scanning.',
    code: `# RFC 6238 dynamic truncation (standard approach)
counter = int(time.time()) // period
digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
offset = digest[-1] & 0x0F
binary = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF
code = str(binary % (10 ** digits)).zfill(digits)

# TotpService defaults: 6 digits, 30-second period, SHA-1`
  },
  'hibp': {
    category: 'Password Health',
    title: 'HaveIBeenPwned k-Anonymity Check',
    subtitle: 'Opt-in breach lookup without sending the password or full hash',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 2a10 10 0 1 0 10 10H12V2z"/></svg>',
    what: 'The optional breach audit checks stored passwords against the HaveIBeenPwned Pwned Passwords range API using k-anonymity: the client reveals only a short SHA-1 hash prefix and matches the suffix locally.',
    why: 'Sending a plaintext password or full password hash to a third-party service would expose a reusable credential. Range queries reduce what the remote service learns while still flagging passwords found in known breaches.',
    how: 'When you run <code>scm health --breaches</code> or trigger the breach audit in the modern UI, SCM computes <code>SHA-1(password)</code> locally, sends only the first 5 hex characters over HTTPS to <code>api.pwnedpasswords.com</code>, and compares the returned suffixes locally. The audit also reports entropy/weakness, reuse, and stale passwords. The remote desktop provider runs vault auditing without the HIBP breach check.',
    code: `# k-anonymity HIBP lookup pattern
sha1_hash = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
prefix, suffix = sha1_hash[:5], sha1_hash[5:]

# HTTPS request: https://api.pwnedpasswords.com/range/<prefix>
# The response contains hash suffixes only; matching stays local.
# Only the 5-character prefix leaves the machine, and only on request.`
  },
  'secure-buffer': {
    category: 'Runtime Hygiene',
    title: 'SecureBuffer & Session Locking',
    subtitle: 'Explicit bytearray zeroization with documented limits',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1 0 2.83 2 2 0 0 1-2.83 0l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-2 2 2 2 0 0 1-2-2v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83 0 2 2 0 0 1 0-2.83l.06-.06a1.65 1.65 0 0 0 .33-1.82 1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1-2-2 2 2 0 0 1 2-2h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 0-2.83 2 2 0 0 1 2.83 0l.06.06a1.65 1.65 0 0 0 1.82.33H9a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 2-2 2 2 0 0 1 2 2v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 0 2 2 0 0 1 0 2.83l-.06.06a1.65 1.65 0 0 0-.33 1.82V9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 2 2 2 2 0 0 1-2 2h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>',
    what: '<code>SecureBuffer</code> wraps sensitive values in a mutable <code>bytearray</code> so SCM can explicitly overwrite the bytes when locking or discarding them. The derived vault key is held in a process-global bytearray and cleared with <code>zero_buffer</code> when the vault locks.',
    why: 'Normal Python strings are immutable and may remain in process memory until garbage collection or process exit. Explicitly wiping mutable buffers reduces how long keys and sensitive temporary values remain in memory, especially after the vault locks.',
    how: '<code>zero_buffer()</code> uses native zeroing where available (Windows <code>RtlSecureZeroMemory</code>/<code>RtlZeroMemory</code>; Unix <code>explicit_bzero</code>/<code>memset</code>) with a bytearray fallback. Locking clears <code>CodecUtils.DERIVED_KEY</code> and the decrypted in-memory secret map. The modern desktop window locks after 60 seconds of inactivity while its timer is running. <strong>Limitation:</strong> decrypted secrets are Python objects while unlocked, and Python string copies cannot all be guaranteed to be overwritten. Core dumps, swap, hibernation, and a compromised host remain outside the application\'s control.',
    code: `# Simplified shape of the active runtime hygiene model
class SecureBuffer:
    def __init__(self, data: bytes):
        self._buf = bytearray(data)

    def zeroize(self):
        zero_buffer(self._buf)
        self._buf = None

# On lock:
#   SecretManagerService._secrets.clear()
#   CodecUtils.clear_derived_key()   # zero_buffer(DERIVED_KEY); DERIVED_KEY = None`
  },
  'clipboard': {
    category: 'Operating System Integration',
    title: '30-Second Clipboard Auto-Clear',
    subtitle: 'Hash-checked clearing with platform privacy hints where supported',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>',
    what: 'When SCM copies a password, username, or TOTP code to the system clipboard, it schedules a background timer that clears the clipboard after 30 seconds if the clipboard still contains the value SCM copied.',
    why: 'Clipboard contents can linger long after the user finishes a task and may be recorded by clipboard managers or synced to other devices. A timed clear reduces exposure, and checking the current clipboard before clearing avoids wiping something the user copied afterward.',
    how: 'Before clearing, SCM compares a keyed HMAC of the current clipboard text with the copied value and clears only on a match. On Windows it sets the <code>ExcludeClipboardContentFromMonitorProcessing</code> clipboard format so clipboard history/cloud sync ignores the item where supported. On macOS it uses <code>org.nspasteboard.ConcealedType</code>. On Linux it uses <code>wl-copy</code> with the KDE password-manager hint where available, or <code>xclip</code>/<code>xsel</code>; privacy hints depend on the tool and compositor. Other apps and OS clipboard behavior vary.',
    code: `# Clipboard lifecycle in SecureClipboardManager
1. Set clipboard content (native API or platform tool)
2. Apply privacy hints where supported:
   - Windows: ExcludeClipboardContentFromMonitorProcessing
   - macOS:   org.nspasteboard.ConcealedType
   - Linux:   wl-copy / xclip / xsel integration
3. Start 30-second daemon timer
4. On expiry: clear only if HMAC(current clipboard) == HMAC(copied text)`
  },
  'cross-platform': {
    category: 'Deployment',
    title: 'Local, Remote Desktop, and Self-Hosted Server',
    subtitle: 'Python 3.9+ across Windows, macOS, and Linux',
    icon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="2" y="3" width="20" height="14" rx="2" ry="2"/><line x1="8" y1="21" x2="16" y2="21"/><line x1="12" y1="17" x2="12" y2="21"/></svg>',
    what: 'SCM ships as a Python package with a modern PySide6 desktop app, Typer/Rich CLI, legacy Tkinter UI and interactive CLI, and a FastAPI Server Mode with a static web dashboard. The same vault files work on Windows, macOS, and Linux.',
    why: 'Security tools should not require a vendor cloud or lock a vault to one operating system. Python plus SQLite and portable file formats keep the vault usable across workstations and self-hosted servers.',
    how: 'Package metadata targets Python 3.9+. The app stores data under <code>~/.simpleCredentialManager</code> and config/metadata under <code>~/.config/.simpleCredentialManager</code>. <code>DeviceRegistry</code> writes <code>devices.json</code> atomically with temp file + <code>os.replace</code>; <code>remote_client.json</code> is written with mode 0600 on POSIX. Docker Compose runs Server Mode as non-root UID 10001 with persistent data and config volumes, a <code>/healthz</code> healthcheck, and the <code>scm</code> command inside the container.',
    code: `~/.simpleCredentialManager/                  # APP_HOME_DIR
├── vault.scmdb                              # SQLite WAL vault
├── vault.scmdb-wal / vault.scmdb-shm        # while open
├── .simpleCredentialManager.secret          # legacy flat vault before migration
├── .simpleCredentialManager.secret.backup   # legacy backup after migration
└── secrets_export.csv / secrets_backup.scmbackup

~/.config/.simpleCredentialManager/          # APP_CONFIG_DIR
├── .simpleCredentialManager.metadata        # active salt / verifier / lockout / UI pref
├── .simpleCredentialManager.audit.log       # redacted JSONL
├── devices.json                             # Server Mode enrollment + device records
└── remote_client.json                       # remote desktop enrollment config (0600 POSIX)`
  }
};

// Modal Controller State
let currentTechKey = 'scrypt';
const techKeyOrder = ['scrypt', 'vault-encryption', 'sqlite-wal', 'totp', 'hibp', 'secure-buffer', 'clipboard', 'cross-platform'];

function openTechModal(techKey) {
  const spec = TECH_SPECS[techKey];
  if (!spec) return;

  currentTechKey = techKey;
  const modal = document.getElementById('techModal');
  const catEl = document.getElementById('modalSpecCategory');
  const titleEl = document.getElementById('modalTitle');
  const subEl = document.getElementById('modalSubtitle');
  const iconEl = document.getElementById('modalIcon');
  const whatEl = document.getElementById('modalWhat');
  const whyEl = document.getElementById('modalWhy');
  const howEl = document.getElementById('modalHow');
  const codeWrap = document.getElementById('modalCodeSnippet');
  const codeText = document.getElementById('modalCodeText');

  if (catEl) catEl.textContent = spec.category;
  if (titleEl) titleEl.textContent = spec.title;
  if (subEl) subEl.textContent = spec.subtitle;
  if (iconEl) iconEl.innerHTML = spec.icon;
  if (whatEl) whatEl.innerHTML = spec.what;
  if (whyEl) whyEl.innerHTML = spec.why;
  if (howEl) howEl.innerHTML = spec.how;

  if (spec.code && codeWrap && codeText) {
    codeText.textContent = spec.code;
    codeWrap.style.display = 'block';
  } else if (codeWrap) {
    codeWrap.style.display = 'none';
  }

  const currentIndex = techKeyOrder.indexOf(techKey);
  const prevBtn = document.getElementById('modalPrevBtn');
  const nextBtn = document.getElementById('modalNextBtn');

  if (prevBtn) {
    const prevIndex = (currentIndex - 1 + techKeyOrder.length) % techKeyOrder.length;
    prevBtn.setAttribute('title', TECH_SPECS[techKeyOrder[prevIndex]].title);
  }
  if (nextBtn) {
    const nextIndex = (currentIndex + 1) % techKeyOrder.length;
    nextBtn.setAttribute('title', TECH_SPECS[techKeyOrder[nextIndex]].title);
  }

  if (modal) {
    modal.classList.add('active');
    modal.setAttribute('aria-hidden', 'false');
    document.body.classList.add('modal-open');

    const closeBtn = modal.querySelector('.tech-modal-close');
    if (closeBtn) closeBtn.focus();
  }
}

function closeTechModal() {
  const modal = document.getElementById('techModal');
  if (modal) {
    modal.classList.remove('active');
    modal.setAttribute('aria-hidden', 'true');
    document.body.classList.remove('modal-open');

    const activeBadge = document.querySelector(`.tech-badge[data-tech="${currentTechKey}"]`);
    if (activeBadge) activeBadge.focus();
  }
}

function navigateTechModal(direction) {
  const currentIndex = techKeyOrder.indexOf(currentTechKey);
  let nextIndex = direction === 'next' ? currentIndex + 1 : currentIndex - 1;
  if (nextIndex >= techKeyOrder.length) nextIndex = 0;
  if (nextIndex < 0) nextIndex = techKeyOrder.length - 1;
  openTechModal(techKeyOrder[nextIndex]);
}

function copyModalCode() {
  const codeEl = document.getElementById('modalCodeText');
  const btn = document.getElementById('modalCopyCodeBtn');
  if (!codeEl || !btn) return;

  copyCode(btn, codeEl.textContent);
}

// Global Event Listeners for Tech Badges and Modal
document.addEventListener('DOMContentLoaded', () => {
  const badges = document.querySelectorAll('.tech-badge[data-tech]');
  badges.forEach(badge => {
    badge.addEventListener('click', (e) => {
      e.preventDefault();
      const techKey = badge.getAttribute('data-tech');
      if (techKey) openTechModal(techKey);
    });

    badge.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' || e.key === ' ') {
        e.preventDefault();
        const techKey = badge.getAttribute('data-tech');
        if (techKey) openTechModal(techKey);
      }
    });
  });

  const closeElements = document.querySelectorAll('[data-close-modal]');
  closeElements.forEach(el => {
    el.addEventListener('click', (e) => {
      e.preventDefault();
      closeTechModal();
    });
  });

  const prevBtn = document.getElementById('modalPrevBtn');
  const nextBtn = document.getElementById('modalNextBtn');
  if (prevBtn) {
    prevBtn.addEventListener('click', () => navigateTechModal('prev'));
  }
  if (nextBtn) {
    nextBtn.addEventListener('click', () => navigateTechModal('next'));
  }

  document.addEventListener('keydown', (e) => {
    const modal = document.getElementById('techModal');
    if (!modal || !modal.classList.contains('active')) return;

    if (e.key === 'Escape') {
      e.preventDefault();
      closeTechModal();
    } else if (e.key === 'ArrowRight') {
      navigateTechModal('next');
    } else if (e.key === 'ArrowLeft') {
      navigateTechModal('prev');
    }
  });

  // Scroll-spy: glow active navbar link as user scrolls through sections
  const navLinks = Array.from(document.querySelectorAll('.nav-links a[href^="#"], .mobile-menu a[href^="#"]'));
  const sectionIds = Array.from(
    new Set(
      navLinks
        .map(link => link.getAttribute('href').slice(1))
        .filter(id => id && document.getElementById(id))
    )
  );
  const trackedSections = sectionIds.map(id => document.getElementById(id));

  function updateActiveNavLink() {
    const scrollPos = window.scrollY + 140;
    let activeId = '';

    for (const section of trackedSections) {
      if (section.offsetTop <= scrollPos) {
        activeId = section.id;
      }
    }

    // Highlight last section when scrolled to bottom of page
    if (
      trackedSections.length > 0 &&
      window.innerHeight + window.scrollY >= document.documentElement.scrollHeight - 40
    ) {
      activeId = trackedSections[trackedSections.length - 1].id;
    }

    navLinks.forEach(link => {
      const target = link.getAttribute('href').slice(1);
      link.classList.toggle('active', Boolean(activeId && target === activeId));
    });
  }

  if (trackedSections.length > 0) {
    window.addEventListener('scroll', updateActiveNavLink, { passive: true });
    updateActiveNavLink();
  }
});
