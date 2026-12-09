/* PassVolt Secure System (v3.4)
 *
 * Everything sensitive happens in this file, on your device.
 *
 *   master password --PBKDF2-SHA256 (600k)--> master --HKDF--> auth key  (proves ownership to Apps Script)
 *                                                    \--HKDF--> password KEK
 *   vault key (DEK) = 32 random bytes. It encrypts every login (AES-256-GCM) and is stored only wrapped:
 *     - by the password KEK          (on the server, "wkPass")
 *     - by the recovery key          (on the server, "wkRecovery"; released only after an email code)
 *     - by a fingerprint/face secret (on this phone only, via the WebAuthn PRF extension)
 *   Changing the master password re-wraps the vault key; the logins themselves don't change.
 */
'use strict';

// BUILD must match <meta name="pv-build"> in index.html and BUILD in sw.js.
const BUILD = '3.6.0';
const HEAL_KEY = 'pv-heal';
const API_TIMEOUT_MS = 30 * 1000;
const API_TIMEOUT_LONG_MS = 60 * 1000; // batch import and the v1 upgrade
const API_URL = 'https://script.google.com/macros/s/AKfycbzFG3LfGKax-aQ6PfOWEUB5TTMOS9L5eoP_Dw7CpuhnjJjJAQEyXbFS8oyNNREWZ9Uj/exec';
const KDF_ITERATIONS = 600000;
const MIN_PASSWORD = 12;
const IDLE_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const COPIED_FLASH_MS = 1500;
const GEN_LENGTH = 20;
const MAX_CT = 49000; // one Google Sheets cell
const ICON_SIZE = 96;          // px, square
const ICON_MAX_CHARS = 24000;  // data URL; a 96 px photo is usually 4,000-9,000
const ICON_MAX_INPUT = 30 * 1024 * 1024;
const DEVICE_STORE = 'pv-device';
const BIO_DISMISSED = 'pv-bio-dismissed';
const HIDDEN_STORE = 'pv-hidden'; // { ids: { id: hiddenAt }, pending: { id: true } } — ids are random, not site names
const HIDDEN_SYNC_DELAY_MS = 800;
const PRESETS_ID = 'pv-presets';  // one encrypted row holds every reusable password
const PRESET_MAX = 50;
const PRESET_LABEL_MAX = 40;
const PRESET_PASS_MAX = 500;
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no I, O, 0, 1
const RECOVERY_LENGTH = 24; // 24 x 5 bits = 120 bits

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = crypto.subtle;
const $ = (id) => document.getElementById(id);
/** Adds a listener if the element exists, so one missing element can't stop startup. */
const on = (id, type, fn) => { const el = $(id); if (el) el.addEventListener(type, fn); };

const state = {
  salt: null,
  iterations: KDF_ITERATIONS,
  vaultVersion: 2,
  dekRaw: null,          // Uint8Array, wiped on lock
  dek: null,             // CryptoKey for AES-GCM
  authKey: null,
  deviceAuth: null,      // { deviceId, deviceSecret } after fingerprint unlock
  token: null,
  wkPass: null,
  rows: new Map(),       // id -> { id, iv, ct, updated } as stored
  entries: new Map(),    // id -> { name, url, accounts: [{ label, username, password }] } or null
  revealed: new Set(),   // "id:index"
  editingId: null,
  editAccounts: [],
  editIcon: '',          // data URL of the site photo being edited, or ''
  notesOpen: new Set(),  // "id:index"
  openCards: new Set(),  // website cards expanded by the user (memory only)
  searchOpen: new Set(),   // cards the user opened while a search is active
  showHidden: false,       // "Show all": include hidden tiles in the list
  editSnapshot: '',        // editor contents when it opened, to spot unsaved edits
  presets: [],             // reusable passwords: [{ id, label, password, updatedAt }]
  presetsError: false,     // the presets row exists but couldn't be decrypted
  presetEdit: null,        // the preset form in Settings: { id, label, password, origLabel, origPassword }
  visibleIds: [],
  pendingSite: null,     // a site to show in quick access once unlocked
  importRows: [],
  quickSite: null,
  autoBio: false,        // open the fingerprint prompt when the lock screen is ready      // site shown in the quick-access popup
  reset: null,           // { ticket, wkRecovery, dekRaw }
  bioSupported: false,
  lastActive: Date.now(),
  clipboardTimer: null,
};

/* ================================================================== */
/* Icons (inline SVG, stroke style)                                    */
/* ================================================================== */

const ICONS = {
  search: 'M10 3a7 7 0 1 0 0 14a7 7 0 1 0 0-14zM21 21l-6-6',
  lock: 'M5 11h14v10H5zM8 11V7a4 4 0 0 1 8 0v4',
  copy: 'M9 9h11v11H9zM15 9V4H4v11h5',
  check: 'M5 12l5 5L20 7',
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z',
  eyeOff: 'M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8M9.4 5.2A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6C3.9 8.3 2 12 2 12s3.5 7 10 7a9.8 9.8 0 0 0 5.4-1.6',
  plus: 'M12 5v14M5 12h14',
  x: 'M6 6l12 12M18 6L6 18',
  trash: 'M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3',
  refresh: 'M20 11A8 8 0 0 0 4.6 8M4 4v4h4M4 13a8 8 0 0 0 15.4 3M20 20v-4h-4',
  external: 'M14 4h6v6M20 4l-9 9M18 14v5H5V6h5',
  download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  clock: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 7v5l3 3',
  alert: 'M12 3l10 18H2zM12 10v4M12 17h.01',
  mail: 'M3 6h18v12H3zM3 7l9 6 9-6',
  arrowLeft: 'M19 12H5M11 6l-6 6 6 6',
  circleCheck: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM8 12l3 3 5-6',
  edit: 'M4 20h4L19 9l-4-4L4 16zM13 7l4 4',
  key: 'M8 11a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM10.8 12.2L20 3M16 7l2.5 2.5M13.5 9.5L16 12',
  fingerprint: 'M12 11v3a8 8 0 0 0 1 4M8 11a4 4 0 0 1 8 0v1.5M4.5 9A8 8 0 0 1 19 7.5M5 15a12 12 0 0 1-.5-3M16 15v1a12 12 0 0 1-1 4.5M9 21a14 14 0 0 1-1-5v-2M20 11.5a14 14 0 0 1-.4 4',
  menu: 'M4 6h16M4 12h16M4 18h16',
  fileAlert: 'M14 3v4h4M5 3h9l5 5v13H5zM12 11v4M12 18h.01',
  photo: 'M4 5h16v14H4zM4 16l5-5 4 4 3-3 4 4M15 9h.01',
  chevronDown: 'M6 9l6 6 6-6',
  unfold: 'M7 9l5-5 5 5M7 15l5 5 5-5',
  fold: 'M7 4l5 5 5-5M7 20l5-5 5 5',
  doorExit: 'M13 4H5v16h8M10 12h11M18 9l3 3-3 3',
  notes: 'M5 3h11l3 3v15H5zM9 9h6M9 13h6M9 17h4',
  fileImport: 'M14 3v4h4M6 12V5a2 2 0 0 1 2-2h6l5 5v11a2 2 0 0 1-2 2h-6M2 17h8M7 14l3 3-3 3',
  fileSpreadsheet: 'M14 3v4h4M5 3h9l5 5v13H5zM8 11h8v6H8zM8 14h8M12 11v6',
  bolt: 'M13 3v7h6l-8 11v-7H5l8-11z',
  chevronRight: 'M9 6l6 6-6 6',
  bookmark: 'M18 7v14l-6-4-6 4V7a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4z',
  share: 'M6 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6zM18 3a3 3 0 1 0 0 6a3 3 0 1 0 0-6zM18 15a3 3 0 1 0 0 6a3 3 0 1 0 0-6zM8.7 10.7l6.6-3.4M8.7 13.3l6.6 3.4',
  link: 'M9 15l6-6M11 6l.5-.5a5 5 0 0 1 7 7l-.5.5M13 18l-.4.5a5 5 0 0 1-7-7l.4-.5',
  device: 'M6 3h12v18H6zM11 4h2M12 17v.01',
  user: 'M12 3a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM5 21v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2',
  google: 'M20.9 11a9 9 0 1 1-3.3-6l-2.6 2.4a5.5 5.5 0 1 0 2.1 6.6H13v-3z',
  facebook: 'M7 10v4h3v7h4v-7h3l1-4h-4V8a1 1 0 0 1 1-1h3V3h-3a5 5 0 0 0-5 5v2z',
  apple: 'M8.3 7C5.1 7 4 10.2 4 12.9 4 16.2 6.1 21 8.3 21c1.2-.1 1.8-.5 3.2-.5s1.6.5 3.2.5S19 17.8 19 15.6c0 0-2.6-.4-2.7-3.2 0-2.3 2.6-3.2 2.7-3.2-1.1-1.6-3.2-2.1-3.8-2.2-1.5-.1-3 1.1-3.7 1.1S9.5 7 8.3 7zM12 4a2 2 0 0 0 2-2 2 2 0 0 0-2 2',
  github: 'M9 19c-4.3 1.4-4.3-2.5-6-3m12 5v-3.5c0-1 .1-1.4-.5-2 2.8-.3 5.5-1.4 5.5-6a4.6 4.6 0 0 0-1.3-3.2 4.2 4.2 0 0 0-.1-3.2s-1.1-.3-3.5 1.3a12.3 12.3 0 0 0-6.2 0C6.5 2.8 5.4 3.1 5.4 3.1a4.2 4.2 0 0 0-.1 3.2A4.6 4.6 0 0 0 4 9.5c0 4.6 2.7 5.7 5.5 6-.6.6-.6 1.2-.5 2V21',
};

const PROVIDERS = {
  google: { name: 'Google', icon: 'google' },
  facebook: { name: 'Facebook', icon: 'facebook' },
  apple: { name: 'Apple', icon: 'apple' },
  github: { name: 'GitHub', icon: 'github' },
  other: { name: 'Other', icon: 'user' },
};

function providerName(a) {
  if (a.provider === 'other') return a.providerName || 'another account';
  return (PROVIDERS[a.provider] || PROVIDERS.other).name;
}

function providerIcon(a) {
  return (PROVIDERS[a.provider] || PROVIDERS.other).icon;
}

function fmtDate(iso) {
  const d = new Date(iso);
  return isNaN(d) ? '' : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function icon(name) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  svg.setAttribute('viewBox', '0 0 24 24');
  svg.setAttribute('fill', 'none');
  svg.setAttribute('stroke', 'currentColor');
  svg.setAttribute('stroke-width', '1.8');
  svg.setAttribute('stroke-linecap', 'round');
  svg.setAttribute('stroke-linejoin', 'round');
  svg.setAttribute('aria-hidden', 'true');
  svg.classList.add('icon');
  const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  path.setAttribute('d', ICONS[name] || '');
  svg.appendChild(path);
  return svg;
}

function setIcon(el, name) {
  el.replaceChildren(icon(name));
}

/** Small DOM builder. Text is always set with textContent, never as HTML. */
function h(tag, props, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k === 'text') el.textContent = v;
    else if (k === 'dataset') Object.assign(el.dataset, v);
    else if (k === 'value') el.value = v;
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) if (c != null) el.append(c);
  return el;
}

/* ================================================================== */
/* Encoding and crypto                                                 */
/* ================================================================== */

class AppError extends Error {
  constructor(code, data) {
    super(code);
    this.code = code;
    this.data = data || {};
  }
}

function b64uEncode(buf) {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function b64uDecode(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
}

function randomBytes(n) {
  return crypto.getRandomValues(new Uint8Array(n));
}

const ZERO_SALT = new Uint8Array(32);

function hkdfAesKey(hkdfKey, info, salt = ZERO_SALT) {
  return subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt, info: te.encode(info) },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
}

/** One PBKDF2 run gives the auth key, the password KEK, and (for upgrading v1 vaults) the old vault key. */
async function deriveFromPassword(password, saltB64u, iterations) {
  const base = await subtle.importKey('raw', te.encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: b64uDecode(saltB64u), iterations }, base, 256);
  const hk = await subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const authBits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: ZERO_SALT, info: te.encode('passvolt/v1/auth-key') }, hk, 256);
  return {
    authKey: toHex(authBits),
    kek: await hkdfAesKey(hk, 'passvolt/v2/kek'),
    legacyKey: await hkdfAesKey(hk, 'passvolt/v1/vault-key'),
  };
}

async function wrapBytes(kek, bytes, purpose) {
  const iv = randomBytes(12);
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('passvolt/v2/wrap/' + purpose) }, kek, bytes);
  return { iv: b64uEncode(iv), ct: b64uEncode(ct) };
}

async function unwrapBytes(kek, wrapped, purpose) {
  const plain = await subtle.decrypt(
    { name: 'AES-GCM', iv: b64uDecode(wrapped.iv), additionalData: te.encode('passvolt/v2/wrap/' + purpose) },
    kek,
    b64uDecode(wrapped.ct)
  );
  return new Uint8Array(plain);
}

async function setDek(raw) {
  state.dekRaw = raw;
  state.dek = await subtle.importKey('raw', raw, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
}

/* ---------- Recovery key ---------- */

function generateRecoveryKey() {
  let s = '';
  for (let i = 0; i < RECOVERY_LENGTH; i++) s += RECOVERY_ALPHABET[randomIndex(RECOVERY_ALPHABET.length)];
  return s;
}

function formatRecoveryKey(s) {
  return 'PVRK-' + s.match(/.{4}/g).join('-');
}

function normalizeRecoveryKey(input) {
  let s = input.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (s.startsWith('PVRK') && s.length === RECOVERY_LENGTH + 4) s = s.slice(4);
  if (s.length !== RECOVERY_LENGTH || [...s].some((c) => !RECOVERY_ALPHABET.includes(c))) return null;
  return s;
}

async function recoveryKek(normalizedKey, saltB64u) {
  const hk = await subtle.importKey('raw', te.encode(normalizedKey), 'HKDF', false, ['deriveKey']);
  return hkdfAesKey(hk, 'passvolt/v2/recovery-kek', b64uDecode(saltB64u));
}

async function wrapForRecovery(recoveryKey, dekRaw) {
  const salt = b64uEncode(randomBytes(16));
  const wrapped = await wrapBytes(await recoveryKek(recoveryKey, salt), dekRaw, 'recovery');
  return { salt, ...wrapped };
}

/* ---------- Entries ---------- */

/** The entry id is bound in as additional data, so a ciphertext can't be moved to another row. */
async function encryptEntry(id, entry) {
  const iv = randomBytes(12);
  const plain = te.encode(JSON.stringify({ v: 2, ...entry }));
  const ct = b64uEncode(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('passvolt/v2/' + id) }, state.dek, plain));
  if (ct.length > MAX_CT) throw new AppError('entry_too_large', { name: entry.name });
  return { iv: b64uEncode(iv), ct };
}

/**
 * One account under a website. type "password" is a normal login; type "sso" means you sign in
 * through another provider (Google, Apple, ...), so there's no password, only the linked account.
 */
function normalizeAccount(a) {
  const type = a.type === 'sso' ? 'sso' : 'password';
  const out = {
    type,
    label: String(a.label || ''),
    username: String(a.username || ''),
    password: type === 'sso' ? '' : String(a.password || ''),
    notes: String(a.notes || ''),
  };
  if (type === 'sso') {
    out.provider = PROVIDERS[a.provider] ? a.provider : 'other';
    if (out.provider === 'other') out.providerName = String(a.providerName || '');
  } else if (a.passwordUpdatedAt) {
    out.passwordUpdatedAt = String(a.passwordUpdatedAt);
  }
  return out;
}

function blankAccount() {
  return { type: 'password', label: '', username: '', password: '', notes: '' };
}

function normalizeEntry(obj) {
  let accounts = Array.isArray(obj.accounts) ? obj.accounts : [{ label: '', username: obj.username, password: obj.password }];
  accounts = accounts.map((a) => normalizeAccount(a || {}));
  if (!accounts.length) accounts = [blankAccount()];
  const out = { name: String(obj.name || ''), url: String(obj.url || ''), accounts };
  if (validIcon(obj.icon)) out.icon = obj.icon;
  if (obj.hiddenAt && !isNaN(new Date(obj.hiddenAt))) out.hiddenAt = String(obj.hiddenAt);
  return out;
}

/** A site photo: a small square image stored as a data URL inside the encrypted login. */
function validIcon(icon) {
  return typeof icon === 'string' && icon.length <= ICON_MAX_CHARS && /^data:image\/(webp|jpeg|png);base64,[A-Za-z0-9+/=]+$/.test(icon);
}

async function decryptRow(row, key, version) {
  try {
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: b64uDecode(row.iv), additionalData: te.encode(`passvolt/v${version}/` + row.id) },
      key,
      b64uDecode(row.ct)
    );
    return normalizeEntry(JSON.parse(td.decode(plain)));
  } catch {
    return null;
  }
}

/* ================================================================== */
/* Server calls                                                        */
/* ================================================================== */

async function api(action, payload = {}, allowRelogin = true, opts = {}) {
  // Background saves (hiding a tile) don't put up the overlay.
  if (action === 'logout' || opts.quiet) return apiRaw(action, payload, allowRelogin);
  return withBusy(API_LABELS[action] || 'Syncing…', () => apiRaw(action, payload, allowRelogin));
}

async function apiRaw(action, payload, allowRelogin) {
  const body = { action, ...payload };
  if (state.token && !('token' in payload)) body.token = state.token;
  // A hung connection (weak signal, Apps Script stalling) ends in "Try again" instead of waiting forever.
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), action === 'saveBatch' || action === 'migrate' ? API_TIMEOUT_LONG_MS : API_TIMEOUT_MS);
  let res;
  let data;
  try {
    try {
      res = await fetch(API_URL, {
        method: 'POST',
        // text/plain keeps this a "simple" request, so no CORS preflight is needed.
        headers: { 'Content-Type': 'text/plain;charset=utf-8' },
        body: JSON.stringify(body),
        redirect: 'follow',
        cache: 'no-store',
        credentials: 'omit',
        signal: ctrl.signal,
      });
    } catch {
      throw new AppError(ctrl.signal.aborted ? 'timeout' : 'network');
    }
    try {
      data = await res.json();
    } catch {
      throw new AppError(ctrl.signal.aborted ? 'timeout' : 'bad_response');
    }
  } finally {
    clearTimeout(timer);
  }
  if (!data || data.ok !== true) {
    const code = (data && data.error) || 'bad_response';
    if (code === 'session_expired' && allowRelogin && (state.authKey || state.deviceAuth)) {
      await renewSession();
      return api(action, payload, false);
    }
    throw new AppError(code, data);
  }
  return data;
}

async function renewSession() {
  const res = state.authKey
    ? await api('login', { authKey: state.authKey, token: undefined }, false)
    : await api('deviceLogin', { ...state.deviceAuth, token: undefined }, false);
  state.token = res.token;
  return res;
}

function errorMessage(err) {
  const code = err && err.code;
  const d = (err && err.data) || {};
  const mins = (sec) => Math.max(1, Math.ceil((sec || 60) / 60));
  switch (code) {
    case 'network': return "Couldn't reach your vault. Check your connection and try again.";
    case 'bad_credentials':
      return d.locked
        ? 'Too many wrong tries. Your vault is locked for 15 minutes.'
        : "That master password didn't work." + (d.attemptsLeft ? ` ${d.attemptsLeft} ${d.attemptsLeft === 1 ? 'try' : 'tries'} left before a 15-minute lock.` : '');
    case 'locked': return `Too many wrong tries. Try again in ${mins(d.retryAfterSec)} min.`;
    case 'bad_setup_code':
      return d.locked ? 'Too many wrong tries. Setup is locked for 15 minutes.' : "That setup code isn't right. Check it and try again.";
    case 'no_setup_code': return 'No active setup code. Run createSetupCode in the Apps Script editor to get a new one.';
    case 'already_configured': return 'This vault is already set up. Reload the page to unlock it.';
    case 'not_configured': return "This vault isn't set up yet. Reload the page to set it up.";
    case 'not_found': return 'That login was already deleted.';
    case 'too_soon': {
      const s = d.retryAfterSec || 60;
      return `A code was just sent. You can ask for another in ${s} ${s === 1 ? 'second' : 'seconds'}.`;
    }
    case 'too_many_codes': return `Too many codes were sent. Try again in ${mins(d.retryAfterSec)} min.`;
    case 'bad_code': return "That code isn't right." + (d.attemptsLeft ? ` ${d.attemptsLeft} ${d.attemptsLeft === 1 ? 'try' : 'tries'} left.` : '');
    case 'code_expired': return d.tooManyTries ? 'Too many wrong codes. Ask for a new one.' : 'That code has expired. Ask for a new one.';
    case 'reset_expired': return 'This reset took too long. Start again from the lock screen.';
    case 'reset_unavailable': return 'Unlock once with your master password first. That sets up the recovery key a reset needs.';
    case 'no_owner_email': return "The script couldn't find the owner's email address.";
    case 'unknown_device': return 'Fingerprint unlock was turned off for this phone. Use your master password.';
    case 'too_many_devices': return 'Fingerprint unlock is already on for 10 phones. Run removeAllBiometricDevices in Apps Script to start over.';
    case 'migrate_mismatch': return 'Your vault changed during the upgrade. Unlock again to retry.';
    case 'needs_upgrade': return 'Unlock again to finish upgrading your vault.';
    case 'upgrade_failed': return "Some logins couldn't be decrypted, so the upgrade was stopped. Nothing was changed.";
    case 'prf_unsupported': return "This phone or browser can't use fingerprint unlock for PassVolt.";
    case 'bio_cancelled': return 'Fingerprint check was cancelled.';
    case 'entry_too_large': return `${d.name || 'This login'} is too large to save. Shorten its notes or split its accounts across two logins.`;
    case 'bad_photo': return "That photo couldn't be read. Try a JPG or PNG.";
    case 'bad_recovery': return "That recovery key doesn't match this vault. Check it and try again.";
    case 'timeout': return 'Apps Script took too long to answer. Check your connection and try again.';
    case 'bad_response': return 'The server sent an unexpected reply. Check that the Apps Script deployment is up to date and authorized.';
    default: return 'Something went wrong. Try again.';
  }
}

/* ================================================================== */
/* Views                                                               */
/* ================================================================== */

const VIEWS = ['view-loading', 'view-setup', 'view-lock', 'view-reset1', 'view-reset2', 'view-protect', 'view-vault', 'view-settings', 'view-import', 'view-quickset'];

function showView(id) {
  for (const v of VIEWS) $(v).hidden = v !== id;
  $('view-edit').hidden = true;
  $('quick').hidden = true;
  scrollTo(0, 0);
}

function setBusy(btn, busy, label) {
  if (busy) {
    if (!btn.disabled) btn.dataset.label = btn.textContent;
    btn.textContent = label;
    btn.disabled = true;
  } else {
    if (btn.dataset.label) btn.textContent = btn.dataset.label;
    btn.disabled = false;
  }
}

let toastTimer = null;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2400);
}

async function boot() {
  showView('view-loading');
  $('loading-error').hidden = true;
  $('loading-text').hidden = true;
  try {
    const s = await api('status', {}, false);
    if (s.configured) {
      state.salt = s.salt;
      state.iterations = s.iterations || KDF_ITERATIONS;
      state.vaultVersion = s.vaultVersion || 1;
      showLock(undefined, { auto: true });
    } else {
      showView('view-setup');
    }
  } catch (err) {
    $('loading-text').hidden = true;
    $('loading-error-text').textContent = errorMessage(err);
    $('loading-error').hidden = false;
  }
}

function showLock(message, { auto = false } = {}) {
  showView('view-lock');
  $('unlock-error').textContent = message || '';
  $('bio-unlock-wrap').hidden = !(state.bioSupported && loadDevice());
  $('lock-site').hidden = !state.pendingSite;
  if (state.pendingSite) $('lock-site-text').textContent = 'Unlock to see logins for ' + state.pendingSite;
  state.autoBio = auto && !$('bio-unlock-wrap').hidden;
  if (state.autoBio) setTimeout(tryAutoBiometric, 0);
  else setTimeout(() => $('unlock-pass').focus(), 50);
}

/* ---------- Setup ---------- */

async function onSetup(e) {
  e.preventDefault();
  const code = $('setup-code').value.trim().toUpperCase();
  const pass = $('setup-pass').value;
  const pass2 = $('setup-pass2').value;
  const err = $('setup-error');
  err.textContent = '';
  if (!/^[A-F0-9]{4}-[A-F0-9]{4}-[A-F0-9]{4}$/.test(code)) return void (err.textContent = 'Enter the setup code from Apps Script, like ABCD-1234-EF56.');
  if (pass.length < MIN_PASSWORD) return void (err.textContent = `Use at least ${MIN_PASSWORD} characters for your master password.`);
  if (pass !== pass2) return void (err.textContent = "The passwords don't match.");

  const btn = $('setup-btn');
  setBusy(btn, true, 'Creating vault…');
  busyStart('Creating your vault…');
  try {
    const salt = b64uEncode(randomBytes(16));
    const keys = await deriveFromPassword(pass, salt, KDF_ITERATIONS);
    const dekRaw = randomBytes(32);
    const recovery = generateRecoveryKey();
    const wkPass = await wrapBytes(keys.kek, dekRaw, 'pass');
    const wkRecovery = await wrapForRecovery(recovery, dekRaw);
    const res = await api('setup', { setupCode: code, salt, iterations: KDF_ITERATIONS, authKey: keys.authKey, wkPass, wkRecovery }, false);
    Object.assign(state, { salt, iterations: KDF_ITERATIONS, vaultVersion: 2, authKey: keys.authKey, token: res.token, wkPass });
    await setDek(dekRaw);
    $('setup-form').reset();
    state.rows.clear();
    state.entries.clear();
    showProtect({ recoveryKey: recovery });
  } catch (ex) {
    err.textContent = errorMessage(ex);
  } finally {
    busyEnd();
    setBusy(btn, false);
  }
}

/* ---------- Unlock with master password ---------- */

async function onUnlock(e) {
  e.preventDefault();
  const input = $('unlock-pass');
  const err = $('unlock-error');
  err.textContent = '';
  if (!input.value) return void (err.textContent = 'Enter your master password.');
  const btn = $('unlock-btn');
  setBusy(btn, true, 'Unlocking…');
  busyStart('Unlocking your vault…');
  try {
    const keys = await deriveFromPassword(input.value, state.salt, state.iterations);
    state.authKey = keys.authKey;
    const res = await renewSession();
    state.vaultVersion = res.vaultVersion || 1;
    input.value = '';
    if (state.vaultVersion < 2) {
      setBusy(btn, true, 'Upgrading vault…');
      setLoaderLabel('Upgrading your vault…');
      const recovery = await upgradeV1(keys);
      showProtect({ recoveryKey: recovery, upgraded: true });
      return;
    }
    state.wkPass = res.wkPass;
    await setDek(await unwrapBytes(keys.kek, res.wkPass, 'pass'));
    await loadVault();
    maybeOfferBiometric();
  } catch (ex) {
    wipeSecrets();
    err.textContent = errorMessage(ex);
    input.select();
  } finally {
    busyEnd();
    setBusy(btn, false);
  }
}

/** v1 encrypted logins straight with a password-derived key. Move them to a random vault key, all or nothing. */
async function upgradeV1(keys) {
  const { entries: rows } = await api('list');
  const decrypted = await Promise.all(rows.map((r) => decryptRow(r, keys.legacyKey, 1)));
  if (decrypted.some((d) => d === null)) throw new AppError('upgrade_failed');

  await setDek(randomBytes(32));
  const recovery = generateRecoveryKey();
  const wkPass = await wrapBytes(keys.kek, state.dekRaw, 'pass');
  const wkRecovery = await wrapForRecovery(recovery, state.dekRaw);
  const upgraded = [];
  for (let i = 0; i < rows.length; i++) {
    upgraded.push({ id: rows[i].id, ...(await encryptEntry(rows[i].id, decrypted[i])) });
  }
  await api('migrate', { wkPass, wkRecovery, entries: upgraded });
  state.vaultVersion = 2;
  state.wkPass = wkPass;
  state.rows.clear();
  state.entries.clear();
  upgraded.forEach((u, i) => {
    state.rows.set(u.id, { ...u, updated: new Date().toISOString() });
    state.entries.set(u.id, decrypted[i]);
  });
  return recovery;
}

/* ---------- Lock ---------- */

function wipeSecrets() {
  if (state.dekRaw) state.dekRaw.fill(0);
  if (state.reset && state.reset.dekRaw) state.reset.dekRaw.fill(0);
  Object.assign(state, { dekRaw: null, dek: null, authKey: null, deviceAuth: null, token: null, wkPass: null, editingId: null, editAccounts: [], editIcon: '', reset: null, autoBio: false });
  state.rows.clear();
  state.entries.clear();
  state.revealed.clear();
  state.notesOpen.clear();
  state.openCards.clear();
  state.searchOpen.clear();
  state.showHidden = false;
  state.editSnapshot = '';
  state.presets = [];
  state.presetsError = false;
  state.presetEdit = null;
  clearTimeout(hiddenSync.timer);
  state.importRows = [];
  state.quickSite = null;
}

function lockVault(reason, { auto = false } = {}) {
  const token = state.token;
  wipeSecrets();
  if (token) api('logout', { token }, false).catch(() => {});
  $('search').value = '';
  $('search-clear').hidden = true;
  $('list').replaceChildren();
  $('accounts').replaceChildren();
  $('edit-form').reset();
  $('recovery-key').textContent = '';
  $('import-list').replaceChildren();
  $('quick-list').replaceChildren();
  $('preset-list').replaceChildren();
  $('discard-modal').hidden = true;
  $('delete-confirm').disabled = false;
  closeDeleteModal();
  discard.onDiscard = null;
  showLock(reason, { auto });
}

function touch() {
  state.lastActive = Date.now();
}

function checkIdle() {
  if (state.dek && Date.now() - state.lastActive > IDLE_LOCK_MS) lockVault('Locked after 5 minutes of inactivity.', { auto: true });
}

/* ================================================================== */
/* Fingerprint / face unlock (WebAuthn platform authenticator + PRF)   */
/* ================================================================== */

function loadDevice() {
  try {
    const d = JSON.parse(localStorage.getItem(DEVICE_STORE));
    return d && d.v === 1 ? d : null;
  } catch {
    return null;
  }
}

function forgetDevice() {
  try { localStorage.removeItem(DEVICE_STORE); } catch { /* ignore */ }
}

async function detectBiometric() {
  try {
    if (!window.PublicKeyCredential || !PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable) return false;
    if (PublicKeyCredential.getClientCapabilities) {
      const caps = await PublicKeyCredential.getClientCapabilities();
      if (caps && caps['extension:prf'] === false) return false;
    }
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch {
    return false;
  }
}

function webauthnError(ex) {
  if (ex instanceof AppError) return ex;
  if (ex && (ex.name === 'NotAllowedError' || ex.name === 'AbortError')) return new AppError('bio_cancelled');
  return new AppError('prf_unsupported');
}

async function prfSecret(credId, prfSalt) {
  let cred;
  try {
    cred = await navigator.credentials.get({
      publicKey: {
        challenge: randomBytes(32),
        rpId: location.hostname,
        allowCredentials: [{ type: 'public-key', id: b64uDecode(credId), transports: ['internal', 'hybrid'] }],
        userVerification: 'required',
        timeout: 60000,
        extensions: { prf: { eval: { first: b64uDecode(prfSalt) } } },
      },
    });
  } catch (ex) {
    throw webauthnError(ex);
  }
  const prf = cred && cred.getClientExtensionResults().prf;
  if (!prf || !prf.results || !prf.results.first) throw new AppError('prf_unsupported');
  return new Uint8Array(prf.results.first);
}

async function deviceKek(secret) {
  const hk = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return hkdfAesKey(hk, 'passvolt/v2/device-kek');
}

function deviceName() {
  const ua = navigator.userAgent;
  if (/iPhone/.test(ua)) return 'iPhone';
  if (/iPad/.test(ua)) return 'iPad';
  if (/Android/.test(ua)) return 'Android phone';
  if (/Windows/.test(ua)) return 'Windows PC';
  if (/Mac/.test(ua)) return 'Mac';
  return 'Device';
}

async function enableBiometric() {
  const prfSalt = b64uEncode(randomBytes(32));
  let cred;
  try {
    cred = await navigator.credentials.create({
      publicKey: {
        rp: { name: 'PassVolt', id: location.hostname },
        user: { id: randomBytes(16), name: 'PassVolt vault', displayName: 'PassVolt vault' },
        challenge: randomBytes(32),
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', residentKey: 'preferred', userVerification: 'required' },
        timeout: 60000,
        extensions: { prf: { eval: { first: b64uDecode(prfSalt) } } },
      },
    });
  } catch (ex) {
    throw webauthnError(ex);
  }
  const ext = cred.getClientExtensionResults().prf;
  if (!ext || ext.enabled === false) throw new AppError('prf_unsupported');
  const credId = b64uEncode(cred.rawId);
  // Some phones return the PRF secret at creation; others need one sign-in first.
  const secret = ext.results && ext.results.first ? new Uint8Array(ext.results.first) : await prfSecret(credId, prfSalt);
  const kek = await deviceKek(secret);

  const deviceId = crypto.randomUUID();
  const deviceSecret = toHex(randomBytes(32));
  await api('deviceAdd', { deviceId, deviceSecret, name: deviceName() });
  const record = {
    v: 1,
    credId,
    prfSalt,
    deviceId,
    wDek: await wrapBytes(kek, state.dekRaw, 'device-dek'),
    wSecret: await wrapBytes(kek, te.encode(deviceSecret), 'device-secret'),
  };
  localStorage.setItem(DEVICE_STORE, JSON.stringify(record));
}

async function disableBiometric() {
  const d = loadDevice();
  forgetDevice();
  if (d) await api('deviceRemove', { deviceId: d.deviceId }).catch(() => {});
}

/** Ask the phone for its fingerprint/face secret and unwrap the vault key with it. */
async function deviceUnwrap() {
  const d = loadDevice();
  if (!d) throw new AppError('unknown_device');
  const kek = await deviceKek(await prfSecret(d.credId, d.prfSalt));
  try {
    return {
      device: d,
      dekRaw: await unwrapBytes(kek, d.wDek, 'device-dek'),
      deviceSecret: td.decode(await unwrapBytes(kek, d.wSecret, 'device-secret')),
    };
  } catch {
    throw new AppError('prf_unsupported');
  }
}

async function onBiometricUnlock(opts) {
  const auto = !!(opts && opts.auto);
  const btn = $('bio-unlock-btn');
  const err = $('unlock-error');
  err.textContent = '';
  btn.disabled = true;
  let busy = false;
  try {
    const { device, dekRaw, deviceSecret } = await deviceUnwrap();
    busy = true;
    busyStart('Unlocking your vault…');
    state.deviceAuth = { deviceId: device.deviceId, deviceSecret };
    const res = await renewSession();
    state.vaultVersion = res.vaultVersion || 2;
    state.wkPass = res.wkPass || null;
    await setDek(dekRaw);
    await loadVault();
  } catch (ex) {
    if (ex.code === 'unknown_device') {
      forgetDevice();
      $('bio-unlock-wrap').hidden = true;
    }
    wipeSecrets();
    if (!(auto && ex.code === 'bio_cancelled')) err.textContent = errorMessage(ex);
    if (auto) setTimeout(() => $('unlock-pass').focus(), 50);
  } finally {
    if (busy) busyEnd();
    btn.disabled = false;
  }
}

function maybeOfferBiometric() {
  let dismissed = false;
  try { dismissed = localStorage.getItem(BIO_DISMISSED) === '1'; } catch { /* ignore */ }
  if (state.bioSupported && !loadDevice() && !dismissed) showProtect({});
}

/* ---------- Protect screen: recovery key and fingerprint opt-in ---------- */

function showProtect({ recoveryKey, upgraded }) {
  showView('view-protect');
  const hasKey = !!recoveryKey;
  $('recovery-block').hidden = !hasKey;
  $('saved-line').hidden = !hasKey;
  $('saved-check').checked = false;
  // <wbr> lets the key wrap only after a dash; it adds nothing to the copied text.
  const parts = hasKey ? formatRecoveryKey(recoveryKey).split('-') : [];
  $('recovery-key').replaceChildren(...parts.flatMap((p, i) => (i < parts.length - 1 ? [p + '-', h('wbr')] : [p])));
  $('bio-block').hidden = !state.bioSupported;
  $('bio-toggle').checked = !!loadDevice();
  $('bio-error').textContent = '';
  $('protect-error').textContent = '';
  $('protect-continue').textContent = hasKey ? 'Continue' : 'Done';
  if (upgraded) toast('Vault upgraded. Save your new recovery key.');
}

async function onBioToggle() {
  const toggle = $('bio-toggle');
  const err = $('bio-error');
  err.textContent = '';
  toggle.disabled = true;
  try {
    if (toggle.checked) {
      await enableBiometric();
      toast('Fingerprint unlock is on for this phone');
    } else {
      await disableBiometric();
      toast('Fingerprint unlock is off for this phone');
    }
  } catch (ex) {
    toggle.checked = !toggle.checked;
    err.textContent = errorMessage(ex);
  } finally {
    toggle.disabled = false;
  }
}

async function onProtectContinue() {
  if (!$('recovery-block').hidden && !$('saved-check').checked) {
    $('protect-error').textContent = 'Save your recovery key first, then tick the box.';
    return;
  }
  if (!loadDevice()) {
    try { localStorage.setItem(BIO_DISMISSED, '1'); } catch { /* ignore */ }
  }
  $('recovery-key').textContent = '';
  if (state.rows.size || state.entries.size) {
    showVault();
  } else {
    await loadVault().catch((ex) => toast(errorMessage(ex)));
  }
}

/* ================================================================== */
/* Forgot master password                                              */
/* ================================================================== */

let resetTimers = [];

function clearResetTimers() {
  resetTimers.forEach(clearInterval);
  resetTimers = [];
}

function countdown(el, seconds, render, done) {
  let left = seconds;
  render(left);
  const t = setInterval(() => {
    left -= 1;
    if (left <= 0) {
      clearInterval(t);
      done();
    } else {
      render(left);
    }
  }, 1000);
  resetTimers.push(t);
}

const mmss = (s) => `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;

function otpInputs() {
  return [...$('otp').querySelectorAll('input')];
}

async function startReset() {
  wipeSecrets();
  showView('view-reset1');
  otpInputs().forEach((i) => (i.value = ''));
  $('reset1-error').textContent = '';
  await sendResetCode();
}

async function sendResetCode() {
  const msg = $('reset1-msg');
  const resend = $('resend-btn');
  resend.disabled = true;
  clearResetTimers();
  msg.textContent = 'Sending a 6-digit code to the vault owner’s email…';
  $('reset1-expiry').textContent = '';
  $('reset1-error').textContent = '';
  try {
    const res = await api('resetRequest', {}, false);
    msg.replaceChildren('We sent a 6-digit code to', h('br'), h('span', { class: 'accent', text: res.sentTo }));
    countdown($('reset1-expiry'), res.expiresInSec, (s) => ($('reset1-expiry').textContent = `Expires in ${mmss(s)}`), () => ($('reset1-expiry').textContent = 'This code has expired. Ask for a new one.'));
    countdown(resend, res.resendInSec, (s) => (resend.textContent = `Resend code in ${mmss(s)}`), () => {
      resend.textContent = 'Resend code';
      resend.disabled = false;
    });
    otpInputs()[0].focus();
  } catch (ex) {
    msg.textContent = 'We couldn’t send a code.';
    $('reset1-error').textContent = errorMessage(ex);
    const wait = ex.data && ex.data.retryAfterSec;
    if (wait) {
      countdown(resend, wait, (s) => (resend.textContent = `Resend code in ${mmss(s)}`), () => {
        resend.textContent = 'Resend code';
        resend.disabled = false;
      });
    } else {
      resend.textContent = 'Resend code';
      resend.disabled = false;
    }
  }
}

function onOtpInput(e) {
  const inputs = otpInputs();
  const i = inputs.indexOf(e.target);
  const digits = e.target.value.replace(/\D/g, '');
  if (digits.length > 1) {
    // A pasted or autofilled code: spread it across the boxes.
    digits.slice(0, 6 - i).split('').forEach((d, k) => (inputs[i + k].value = d));
    inputs[Math.min(i + digits.length, 5)].focus();
  } else {
    e.target.value = digits;
    if (digits && i < 5) inputs[i + 1].focus();
  }
  $('reset1-error').textContent = '';
  if (inputs.every((x) => x.value)) $('reset1-form').requestSubmit();
}

function onOtpKey(e) {
  const inputs = otpInputs();
  const i = inputs.indexOf(e.target);
  if (e.key === 'Backspace' && !e.target.value && i > 0) inputs[i - 1].focus();
}

async function onVerifyCode(e) {
  e.preventDefault();
  const code = otpInputs().map((i) => i.value).join('');
  const err = $('reset1-error');
  if (!/^\d{6}$/.test(code)) return void (err.textContent = 'Enter all 6 digits from the email.');
  const btn = $('reset1-btn');
  setBusy(btn, true, 'Checking…');
  try {
    const res = await api('resetVerify', { code }, false);
    clearResetTimers();
    state.reset = { ticket: res.ticket, wkRecovery: res.wkRecovery, dekRaw: null };
    showReset2();
  } catch (ex) {
    err.textContent = errorMessage(ex);
    otpInputs().forEach((i) => (i.value = ''));
    otpInputs()[0].focus();
  } finally {
    setBusy(btn, false);
  }
}

function showReset2() {
  showView('view-reset2');
  $('reset2-form').reset();
  $('reset2-error').textContent = '';
  $('reset-bio-wrap').hidden = !(state.bioSupported && loadDevice());
  $('reset-key-ok').hidden = true;
  $('reset-recovery').hidden = false;
}

async function onResetBiometric() {
  const err = $('reset2-error');
  err.textContent = '';
  try {
    const { dekRaw } = await deviceUnwrap();
    state.reset.dekRaw = dekRaw;
    $('reset-bio-wrap').hidden = true;
    $('reset-recovery').hidden = true;
    $('reset-key-ok').hidden = false;
    $('reset-pass').focus();
  } catch (ex) {
    err.textContent = errorMessage(ex);
  }
}

async function onResetSave(e) {
  e.preventDefault();
  const err = $('reset2-error');
  err.textContent = '';
  const pass = $('reset-pass').value;
  const pass2 = $('reset-pass2').value;
  let recovery = null;
  if (!state.reset.dekRaw) {
    recovery = normalizeRecoveryKey($('reset-recovery').value);
    if (!recovery) return void (err.textContent = 'Enter your recovery key, like PVRK-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX, or use your fingerprint.');
  }
  if (pass.length < MIN_PASSWORD) return void (err.textContent = `Use at least ${MIN_PASSWORD} characters for your new master password.`);
  if (pass !== pass2) return void (err.textContent = "The passwords don't match.");

  const btn = $('reset2-btn');
  setBusy(btn, true, 'Saving…');
  busyStart('Saving your new password…');
  try {
    let dekRaw = state.reset.dekRaw;
    if (!dekRaw) {
      const w = state.reset.wkRecovery;
      try {
        dekRaw = await unwrapBytes(await recoveryKek(recovery, w.salt), w, 'recovery');
      } catch {
        throw new AppError('bad_recovery');
      }
    }
    const salt = b64uEncode(randomBytes(16));
    const keys = await deriveFromPassword(pass, salt, KDF_ITERATIONS);
    const wkPass = await wrapBytes(keys.kek, dekRaw, 'pass');
    const res = await api('resetComplete', { ticket: state.reset.ticket, salt, iterations: KDF_ITERATIONS, authKey: keys.authKey, wkPass }, false);
    state.reset = null;
    Object.assign(state, { salt, iterations: KDF_ITERATIONS, authKey: keys.authKey, token: res.token, wkPass, vaultVersion: 2 });
    await setDek(dekRaw);
    $('reset2-form').reset();
    await loadVault();
    toast('Master password changed');
  } catch (ex) {
    err.textContent = errorMessage(ex);
  } finally {
    busyEnd();
    setBusy(btn, false);
  }
}

function onResetBack() {
  clearResetTimers();
  wipeSecrets();
  showLock();
}

/* ================================================================== */
/* Vault list                                                          */
/* ================================================================== */

async function loadVault() {
  const res = await api('list');
  state.rows.clear();
  state.entries.clear();
  for (const row of res.entries) state.rows.set(row.id, row);
  const presetRow = res.entries.find((r) => r.id === PRESETS_ID);
  const sites = res.entries.filter((r) => r.id !== PRESETS_ID);
  const [decrypted, presets] = await Promise.all([
    Promise.all(sites.map((r) => decryptRow(r, state.dek, 2))),
    presetRow ? decryptPresets(presetRow) : [],
  ]);
  sites.forEach((row, i) => state.entries.set(row.id, decrypted[i]));
  state.presetsError = presets === null;
  state.presets = presets || [];
  applyHiddenStore();
  touch();
  showVault();
}

function showVault() {
  showView('view-vault');
  renderList();
  if (state.pendingSite) {
    const site = state.pendingSite;
    state.pendingSite = null;
    showQuick(site);
  }
}

function hostOf(url) {
  try {
    return new URL(url).host.replace(/^www\./, '');
  } catch {
    return url;
  }
}

function safeHref(url) {
  try {
    const u = new URL(url);
    return u.protocol === 'https:' || u.protocol === 'http:' ? u.href : null;
  } catch {
    return null;
  }
}

function sortedIds() {
  return [...state.entries.keys()].sort((a, b) => {
    const ea = state.entries.get(a);
    const eb = state.entries.get(b);
    if (!ea || !eb) return ea ? -1 : eb ? 1 : 0;
    return ea.name.localeCompare(eb.name, undefined, { sensitivity: 'base' });
  });
}

function searchText(e) {
  return [e.name, e.url, ...e.accounts.flatMap((a) => [a.label, a.username, a.type === 'sso' ? providerName(a) : ''])].join('\n').toLowerCase();
}

function renderList() {
  const q = $('search').value.trim().toLowerCase();
  const list = $('list');
  // Search always finds hidden sites; otherwise they show only with "Show all".
  const ids = sortedIds().filter((id) => {
    const e = state.entries.get(id);
    if (q) return !!e && searchText(e).includes(q);
    return !e || !e.hiddenAt || state.showHidden;
  });
  $('count').textContent = String(state.entries.size);
  syncHiddenRow();

  state.visibleIds = [];
  syncExpandAll();
  if (!state.entries.size) {
    list.replaceChildren(
      h('div', { class: 'empty-state' },
        h('h2', { text: 'Add your first login' }),
        h('p', { text: 'Tap the + button to save a website and its accounts. Everything is encrypted on this device before it is saved.' }))
    );
    return;
  }
  if (!ids.length) {
    list.replaceChildren(h('div', { class: 'empty-state' }, h('p', {
      text: q ? `No logins match "${$('search').value.trim()}".` : 'Every site is hidden. Tap Show all to see them.',
    })));
    return;
  }
  list.replaceChildren(...ids.map(renderCard));
  state.visibleIds = ids;
  syncExpandAll();
}

function renderCard(id) {
  const e = state.entries.get(id);
  if (!e) {
    return h('article', { class: 'card broken' },
      h('div', { class: 'acc-row' }, icon('alert'), h('span', { class: 'acc-value', text: "This login couldn't be decrypted." }),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Delete this login', dataset: { action: 'delete-broken', id } }, icon('trash'))));
  }

  const href = safeHref(e.url);
  const urlEl = href
    ? h('a', { class: 'card-url', href, target: '_blank', rel: 'noopener noreferrer' }, h('span', { text: hostOf(e.url) }), icon('external'))
    : h('span', { class: 'card-url none' }, h('span', { text: 'No URL' }));

  const open = cardOpen(id);
  const n = e.accounts.length;
  const drawerId = 'drawer-' + id;
  // The whole header toggles the card; the name is the real button for keyboards and screen readers.
  const head = h('div', { class: 'card-head', dataset: { action: 'toggle-card', id } },
    siteTile(e),
    h('div', { class: 'card-titles' },
      h('div', { class: 'card-name-row' },
        h('button', { type: 'button', class: 'card-name', text: e.name || 'Untitled', 'aria-expanded': String(open), 'aria-controls': drawerId, dataset: { action: 'toggle-card', id } }),
        n > 1 ? h('span', { class: 'count-badge', text: `${n} accounts` }) : null,
        e.hiddenAt ? h('span', { class: 'hidden-tag', text: `Hidden · ${fmtShortDate(e.hiddenAt)}` }) : null),
      urlEl),
    h('button', { type: 'button', class: 'icon-btn card-edit', 'aria-label': `Edit ${e.name}`, dataset: { action: 'edit', id } }, icon('edit')),
    h('button', { type: 'button', class: 'icon-btn hide-btn', 'aria-label': `${e.hiddenAt ? 'Unhide' : 'Hide'} ${e.name}`, dataset: { action: 'toggle-hidden', id } }, icon(e.hiddenAt ? 'eye' : 'eyeOff')),
    h('span', { class: 'chev', 'aria-hidden': 'true' }, icon('chevronDown')));

  const drawer = h('div', { class: 'drawer', id: drawerId, inert: !open },
    h('div', { class: 'drawer-inner' }, ...e.accounts.map((a, i) => renderAccount(id, a, i, n, false))));
  return h('article', { class: 'card' + (open ? ' open' : '') + (e.hiddenAt ? ' is-hidden' : ''), dataset: { id } }, head, drawer);
}

/** The site's photo if it has one, otherwise its first letter. */
function siteTile(e, extraClass) {
  const cls = 'monogram' + (extraClass ? ' ' + extraClass : '');
  if (e.icon) return h('span', { class: cls + ' has-photo', 'aria-hidden': 'true' }, h('img', { src: e.icon, alt: '' }));
  return h('span', { class: cls, text: (e.name.trim()[0] || '?').toUpperCase(), 'aria-hidden': 'true' });
}

/* ---------- Collapsible cards ---------- */

function searching() {
  return !!$('search').value.trim();
}

/** Search results start collapsed; clearing the search brings back the cards you had open. */
function cardOpen(id) {
  return (searching() ? state.searchOpen : state.openCards).has(id);
}

function setCardOpen(id, open) {
  const set = searching() ? state.searchOpen : state.openCards;
  open ? set.add(id) : set.delete(id);
}

/** Collapsing re-hides that card's passwords and notes. */
function forgetShown(id) {
  for (const set of [state.revealed, state.notesOpen]) {
    for (const k of [...set]) if (k.startsWith(id + ':')) set.delete(k);
  }
}

function findCard(id) {
  return $('list').querySelector(`.card[data-id="${CSS.escape(id)}"]`);
}

function toggleCard(id) {
  const card = findCard(id);
  if (!card) return;
  const open = !card.classList.contains('open');
  setCardOpen(id, open);
  card.classList.toggle('open', open);
  card.querySelector('.card-name').setAttribute('aria-expanded', String(open));
  card.querySelector('.drawer').inert = !open;
  if (!open) {
    forgetShown(id);
    // Re-mask once the drawer has closed.
    setTimeout(() => {
      const now = findCard(id);
      if (now && !now.classList.contains('open')) now.replaceWith(renderCard(id));
    }, 250);
  }
  syncExpandAll();
}

function allVisibleOpen() {
  const ids = state.visibleIds.filter((id) => state.entries.get(id));
  return ids.length > 0 && ids.every(cardOpen);
}

function syncExpandAll() {
  const btn = $('expand-all');
  if (!btn) return;
  btn.hidden = !state.visibleIds.some((id) => state.entries.get(id));
  const all = allVisibleOpen();
  btn.replaceChildren(icon(all ? 'fold' : 'unfold'), h('span', { text: all ? 'Collapse all' : 'Expand all' }));
  btn.setAttribute('aria-pressed', String(all));
}

function onExpandAll() {
  const open = !allVisibleOpen();
  for (const id of state.visibleIds) {
    if (!state.entries.get(id)) continue;
    setCardOpen(id, open);
    if (!open) forgetShown(id);
  }
  renderList();
}

function onSearchInput() {
  state.searchOpen.clear();
  $('search-clear').hidden = !$('search').value;
  renderList();
}

function onSearchClear() {
  $('search').value = '';
  onSearchInput();
  $('search').focus();
}

/** One account row group. compact = quick-access popup (no notes or dates). */
function renderAccount(id, a, i, total, compact) {
  const key = `${id}:${i}`;
  const who = a.label || (total > 1 ? `Account ${i + 1}` : '');
  const parts = [who ? h('div', { class: 'account-label', text: who }) : null];

  if (a.type === 'sso') {
    const prov = providerName(a);
    parts.push(
      h('div', { class: 'acc-row' },
        h('span', { class: 'provider-badge' }, icon(providerIcon(a)), h('span', { text: a.provider === 'other' ? prov || 'Other' : prov })),
        h('span', { class: 'acc-value sso-line', text: `Signed in with ${prov}` })),
      h('div', { class: 'acc-row' },
        h('span', { class: 'acc-value' + (a.username ? '' : ' empty'), text: a.username || 'No linked account' }),
        a.username ? copyPill('Account', 'copy-user', id, i) : null,
        compact ? null : quickDeleteBtn(id, i, who)));
  } else {
    const shown = state.revealed.has(key);
    parts.push(
      h('div', { class: 'acc-row' },
        h('span', { class: 'acc-value' + (a.username ? '' : ' empty'), text: a.username || 'No username' }),
        a.username ? copyPill('User', 'copy-user', id, i) : null),
      h('div', { class: 'acc-row' },
        h('span', { class: 'acc-value secret' + (shown ? '' : ' masked'), text: shown ? a.password : '••••••••' }),
        h('button', { type: 'button', class: 'reveal', 'aria-label': shown ? 'Hide password' : 'Show password', dataset: { action: 'reveal', id, idx: i } }, icon(shown ? 'eyeOff' : 'eye')),
        compact ? null : quickDeleteBtn(id, i, who),
        a.password ? copyPill('Pass', 'copy-pass', id, i) : null));
    if (!compact && a.passwordUpdatedAt && fmtDate(a.passwordUpdatedAt)) {
      parts.push(h('div', { class: 'pw-date' }, icon('clock'), h('span', { text: `Password updated: ${fmtDate(a.passwordUpdatedAt)}` })));
    }
  }

  if (!compact && a.notes) {
    const open = state.notesOpen.has(key);
    parts.push(h('div', { class: 'notes-row' },
      h('button', { type: 'button', class: 'pill pill-ghost', 'aria-expanded': String(open), dataset: { action: 'toggle-notes', id, idx: i } },
        icon('notes'), h('span', { text: open ? 'Hide notes' : 'Show notes' }))));
    if (open) {
      parts.push(h('div', { class: 'notes-box' },
        h('p', { class: 'notes-text', text: a.notes }),
        h('div', { class: 'notes-actions' }, copyPill('Notes', 'copy-notes', id, i))));
    }
  }
  return h('div', { class: 'account' }, ...parts);
}

function quickDeleteBtn(id, i, who) {
  const e = state.entries.get(id);
  const what = who || (e ? e.name : 'this login');
  return h('button', { type: 'button', class: 'quick-del', 'aria-label': `Delete ${what}`, dataset: { action: 'quick-delete', id, idx: i } }, icon('trash'));
}

const COPY_LABELS = { User: 'Copy username', Pass: 'Copy password', Account: 'Copy linked account', Notes: 'Copy notes' };

function copyPill(label, action, id, idx) {
  return h('button', { type: 'button', class: 'pill', 'aria-label': COPY_LABELS[label] || label, dataset: { action, id, idx, label } },
    icon('copy'), h('span', { text: label }));
}

function flashCopied(btn) {
  const label = btn.dataset.label;
  btn.classList.add('copied');
  btn.replaceChildren(icon('check'), h('span', { text: 'Copied' }));
  clearTimeout(btn._flash);
  btn._flash = setTimeout(() => {
    btn.classList.remove('copied');
    btn.replaceChildren(icon('copy'), h('span', { text: label }));
  }, COPIED_FLASH_MS);
}

async function onListClick(e) {
  if (e.target.closest('a')) return; // the site link opens the website, it doesn't toggle
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const { action, id } = btn.dataset;
  const idx = Number(btn.dataset.idx);
  const entry = state.entries.get(id);
  const acc = entry && entry.accounts[idx];
  const key = `${id}:${idx}`;
  if (action === 'toggle-card') toggleCard(id);
  else if (action === 'toggle-hidden') setHidden(id, !(entry && entry.hiddenAt));
  else if (action === 'edit') openEditor(id);
  else if (action === 'reveal') {
    state.revealed.has(key) ? state.revealed.delete(key) : state.revealed.add(key);
    rerenderAfterToggle();
  } else if (action === 'toggle-notes') {
    state.notesOpen.has(key) ? state.notesOpen.delete(key) : state.notesOpen.add(key);
    rerenderAfterToggle();
  } else if (action === 'copy-user' && acc) {
    if (await copyText(acc.username, false)) flashCopied(btn);
  } else if (action === 'copy-pass' && acc) {
    if (await copyText(acc.password, true)) flashCopied(btn);
  } else if (action === 'copy-notes' && acc) {
    if (await copyText(acc.notes, true)) flashCopied(btn);
  } else if (action === 'quick-delete' && acc) {
    askDelete(id, idx);
  } else if (action === 'delete-broken') {
    askDelete(id, null);
  }
}

function rerenderAfterToggle() {
  if (!$('quick').hidden) renderQuick();
  else renderList();
}

async function copyText(text, sensitive) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    toast("Couldn't copy. Your browser blocked clipboard access.");
    return false;
  }
  if (sensitive) {
    clearTimeout(state.clipboardTimer);
    state.clipboardTimer = setTimeout(() => {
      // Best effort: browsers only allow this while the page has focus.
      navigator.clipboard.writeText('').catch(() => {});
    }, CLIPBOARD_CLEAR_MS);
  }
  return true;
}

/* ================================================================== */
/* Add / edit                                                          */
/* ================================================================== */

function openEditor(id, prefill) {
  const e = id ? state.entries.get(id) : null;
  state.editingId = e ? id : null;
  // _orig* remember the saved password, so the "updated" date only changes when the password does.
  state.editAccounts = e
    ? e.accounts.map((a) => ({ ...editorAccount(a), _origPassword: a.password, _origUpdatedAt: a.passwordUpdatedAt || '' }))
    : [editorAccount(blankAccount())];
  $('edit-title').textContent = e ? 'Edit login' : 'Add login';
  $('f-name').value = e ? e.name : (prefill && prefill.name) || '';
  $('f-url').value = e ? e.url : (prefill && prefill.url) || '';
  state.editIcon = e && e.icon ? e.icon : '';
  $('f-icon-error').textContent = '';
  renderIconEditor();
  $('edit-delete').hidden = !e;
  $('edit-error').textContent = '';
  renderAccountEditors();
  state.editSnapshot = editorSnapshot();
  $('quick').hidden = true;
  $('view-edit').hidden = false;
  $('view-edit').scrollTop = 0;
  // Focus the heading, not a field, so a phone doesn't open its keyboard until you tap one.
  setTimeout(() => $('edit-title').focus({ preventScroll: true }), 50);
}

/** Editor copy of an account: keeps both password and provider fields so switching type loses nothing. */
function editorAccount(a) {
  return {
    type: a.type === 'sso' ? 'sso' : 'password',
    label: a.label || '',
    username: a.username || '',
    password: a.password || '',
    notes: a.notes || '',
    provider: a.provider || 'google',
    providerName: a.providerName || '',
  };
}

function closeEditor() {
  $('view-edit').hidden = true;
  $('edit-form').reset();
  $('accounts').replaceChildren();
  state.editingId = null;
  state.editAccounts = [];
  state.editIcon = '';
  state.editSnapshot = '';
  $('f-icon-tile').replaceChildren();
  $('discard-modal').hidden = true;
}

function renderAccountEditors() {
  const many = state.editAccounts.length > 1;
  $('accounts').replaceChildren(...state.editAccounts.map((a, i) => {
    const n = i + 1;
    const sso = a.type === 'sso';
    const seg = h('div', { class: 'seg', role: 'group', 'aria-label': `Account ${n} type` },
      h('button', { type: 'button', class: sso ? '' : 'on', 'aria-pressed': String(!sso), text: 'Password', dataset: { accAction: 'type', type: 'password', idx: i } }),
      h('button', { type: 'button', class: sso ? 'on' : '', 'aria-pressed': String(sso), text: 'Sign in with…', dataset: { accAction: 'type', type: 'sso', idx: i } }));

    let body;
    if (sso) {
      const chips = h('div', { class: 'chips', role: 'group', 'aria-label': 'Provider' },
        ...Object.entries(PROVIDERS).map(([key, p]) =>
          h('button', { type: 'button', class: 'chip' + (a.provider === key ? ' on' : ''), 'aria-pressed': String(a.provider === key), dataset: { accAction: 'provider', provider: key, idx: i } },
            icon(p.icon), h('span', { text: p.name }))));
      body = [
        h('p', { class: 'sub-label', text: 'Signs in with' }),
        chips,
        a.provider === 'other'
          ? h('input', { class: 'field', placeholder: 'Provider name, like Microsoft', value: a.providerName, maxlength: '60', 'aria-label': `Provider name for account ${n}`, dataset: { field: 'providerName', idx: i } })
          : null,
        h('p', { class: 'sub-label', text: 'Linked account' }),
        h('input', { class: 'field', placeholder: `Email or username used with ${a.provider === 'other' ? 'that provider' : PROVIDERS[a.provider].name}`, value: a.username, maxlength: '300', spellcheck: 'false', autocapitalize: 'off', 'aria-label': `Linked account for account ${n}`, dataset: { field: 'username', idx: i } }),
      ];
    } else {
      const pick = state.presets.length
        ? h('div', { class: 'preset-pick' },
          h('p', { class: 'sub-label', text: 'Use reusable password' }),
          h('div', { class: 'field select-field' }, icon('key'),
            h('select', { 'aria-label': `Reusable password for account ${n}`, dataset: { presetPick: i } },
              h('option', { value: '', text: 'Custom password' }),
              ...sortedPresets().map((p) => h('option', { value: p.id, text: p.label }))),
            icon('chevronDown')))
        : null;
      const pass = h('input', { type: 'password', value: a.password, maxlength: '500', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'new-password', 'aria-label': `Password for account ${n}`, dataset: { field: 'password', idx: i } });
      const date = a._origUpdatedAt && fmtDate(a._origUpdatedAt);
      body = [
        h('input', { class: 'field', placeholder: 'Username or email', value: a.username, maxlength: '300', spellcheck: 'false', autocapitalize: 'off', 'aria-label': `Username for account ${n}`, dataset: { field: 'username', idx: i } }),
        pick,
        pick ? h('p', { class: 'sub-label', text: 'Password' }) : null,
        h('div', { class: 'field field-with-btns' }, pass,
          h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show password', dataset: { accAction: 'toggle', idx: i } }, icon('eye')),
          h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Generate password', dataset: { accAction: 'generate', idx: i } }, icon('refresh'))),
        h('div', { class: 'meter' }, h('div', { class: 'meter-fill', dataset: { meter: i } })),
        h('p', { class: 'hint', dataset: { meterText: i } }),
        pick ? h('p', { class: 'hint preset-note', dataset: { presetNote: i } }, icon('key'), h('span')) : null,
        date ? h('p', { class: 'pw-date', dataset: { pwDate: i } }, icon('clock'), h('span', { text: `Password updated: ${date}` })) : null,
      ];
    }

    return h('div', { class: 'card acc-editor' },
      h('div', { class: 'acc-editor-head' },
        h('input', { class: 'field', placeholder: many ? `Label, like Personal or Work` : 'Label (optional)', value: a.label, maxlength: '60', 'aria-label': `Label for account ${n}`, dataset: { field: 'label', idx: i } }),
        many ? h('button', { type: 'button', class: 'icon-btn', 'aria-label': `Remove account ${n}`, dataset: { accAction: 'remove', idx: i } }, icon('x')) : null),
      seg,
      ...body,
      h('p', { class: 'sub-label', text: 'Notes (optional)' }),
      h('textarea', { class: 'field', rows: '3', placeholder: 'Security questions, PIN hints, backup codes…', value: a.notes, maxlength: '2000', 'aria-label': `Notes for account ${n}`, dataset: { field: 'notes', idx: i } }));
  }));
  state.editAccounts.forEach((_, i) => { updateMeter(i); syncPresetPick(i); });
}

function onAccountsInput(e) {
  const { field, idx } = e.target.dataset;
  if (!field) return;
  const i = Number(idx);
  state.editAccounts[i][field] = e.target.value;
  if (field === 'password') {
    updateMeter(i);
    syncPresetPick(i);
    const date = $('accounts').querySelector(`[data-pw-date="${i}"]`);
    if (date) date.hidden = state.editAccounts[i].password !== state.editAccounts[i]._origPassword;
  }
}

function onAccountsClick(e) {
  const btn = e.target.closest('[data-acc-action]');
  if (!btn) return;
  const i = Number(btn.dataset.idx);
  const acc = state.editAccounts[i];
  const passInput = $('accounts').querySelector(`input[data-field="password"][data-idx="${i}"]`);
  const action = btn.dataset.accAction;
  if (action === 'remove') {
    state.editAccounts.splice(i, 1);
    renderAccountEditors();
  } else if (action === 'type') {
    if (acc.type === btn.dataset.type) return;
    acc.type = btn.dataset.type;
    renderAccountEditors();
  } else if (action === 'provider') {
    acc.provider = btn.dataset.provider;
    renderAccountEditors();
  } else if (action === 'toggle') {
    const show = passInput.type === 'password';
    passInput.type = show ? 'text' : 'password';
    setIcon(btn, show ? 'eyeOff' : 'eye');
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  } else if (action === 'generate') {
    const pw = generatePassword();
    acc.password = pw;
    passInput.value = pw;
    passInput.type = 'text';
    const toggle = btn.previousElementSibling;
    setIcon(toggle, 'eyeOff');
    toggle.setAttribute('aria-label', 'Hide password');
    updateMeter(i);
    syncPresetPick(i);
    const date = $('accounts').querySelector(`[data-pw-date="${i}"]`);
    if (date) date.hidden = true;
  }
}

function onAddAccount() {
  state.editAccounts.push(editorAccount(blankAccount()));
  renderAccountEditors();
  const cards = $('accounts').querySelectorAll('.acc-editor');
  cards[cards.length - 1].scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function normalizeUrl(raw) {
  const v = raw.trim();
  if (!v) return '';
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(v) ? v : 'https://' + v;
  try {
    const u = new URL(withScheme);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return null;
    return u.href;
  } catch {
    return null;
  }
}

async function onSave(e) {
  e.preventDefault();
  const err = $('edit-error');
  err.textContent = '';
  const name = $('f-name').value.trim();
  const url = normalizeUrl($('f-url').value);
  const now = new Date().toISOString();
  const drafts = state.editAccounts.filter((a) =>
    a.label.trim() || a.username.trim() || a.notes.trim() || (a.type === 'password' ? a.password : a.provider === 'other' && a.providerName.trim()));
  if (!name) return void (err.textContent = 'Enter a website name.');
  if (url === null) return void (err.textContent = 'Enter a valid web address, like https://github.com.');
  if (!drafts.length) return void (err.textContent = 'Add at least one account.');
  for (let i = 0; i < drafts.length; i++) {
    const a = drafts[i];
    const n = drafts.length > 1 ? `Account ${i + 1}` : 'This account';
    if (a.type === 'password' && !a.password) return void (err.textContent = `${n} needs a password. Tap the refresh icon to generate one.`);
    if (a.type === 'sso' && a.provider === 'other' && !a.providerName.trim()) return void (err.textContent = `${n} needs a provider name.`);
    if (a.type === 'sso' && !a.username.trim()) return void (err.textContent = `${n} needs the linked account, like the email you sign in with.`);
  }
  const accounts = drafts.map((a) => normalizeAccount({
    type: a.type,
    label: a.label.trim(),
    username: a.username.trim(),
    password: a.password,
    notes: a.notes.replace(/\s+$/, ''),
    provider: a.provider,
    providerName: a.providerName.trim(),
    passwordUpdatedAt: a.type === 'password' ? (a.password !== a._origPassword ? now : a._origUpdatedAt) : '',
  }));

  const isNew = !state.editingId;
  const id = state.editingId || crypto.randomUUID();
  const entry = { name, url, accounts };
  if (state.editIcon) entry.icon = state.editIcon;
  const before = state.editingId && state.entries.get(state.editingId);
  if (before && before.hiddenAt) entry.hiddenAt = before.hiddenAt;
  const btn = $('edit-save');
  setBusy(btn, true, 'Saving…');
  try {
    const { iv, ct } = await encryptEntry(id, entry);
    const res = await api('save', { id, iv, ct });
    state.rows.set(id, { id, iv, ct, updated: res.updated });
    state.entries.set(id, entry);
    if (isNew) setCardOpen(id, true);
    for (const set of [state.revealed, state.notesOpen]) {
      for (const k of [...set]) if (k.startsWith(id + ':')) set.delete(k);
    }
    closeEditor();
    renderList();
    toast('Saved');
  } catch (ex) {
    err.textContent = errorMessage(ex);
  } finally {
    setBusy(btn, false);
  }
}

/* ---------- Site photo ---------- */

function renderIconEditor() {
  const tile = $('f-icon-tile');
  const has = !!state.editIcon;
  if (has) tile.replaceChildren(h('img', { src: state.editIcon, alt: '' }));
  else tile.textContent = ($('f-name').value.trim()[0] || '?').toUpperCase();
  tile.classList.toggle('has-photo', has);
  $('f-icon-label').textContent = has ? 'Change photo' : 'Upload photo';
  $('f-icon-remove').hidden = !has;
  $('f-icon-info').textContent = has
    ? `${ICON_SIZE} × ${ICON_SIZE} · ${Math.max(1, Math.round((state.editIcon.length * 3) / 4 / 1024))} KB, encrypted with this login`
    : `Cropped square, ${ICON_SIZE} × ${ICON_SIZE}, encrypted with this login`;
}

/** Center-crops to a square and shrinks to ICON_SIZE on this device. Returns a data URL. */
async function makeIcon(file) {
  if (!file.type.startsWith('image/') || /svg/i.test(file.type) || file.size > ICON_MAX_INPUT) throw new AppError('bad_photo');
  let bmp;
  try {
    bmp = await createImageBitmap(file);
  } catch {
    throw new AppError('bad_photo');
  }
  const side = Math.min(bmp.width, bmp.height);
  if (!side) throw new AppError('bad_photo');
  const canvas = document.createElement('canvas');
  canvas.width = canvas.height = ICON_SIZE;
  const ctx = canvas.getContext('2d');
  const draw = () => {
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(bmp, (bmp.width - side) / 2, (bmp.height - side) / 2, side, side, 0, 0, ICON_SIZE, ICON_SIZE);
  };
  draw();
  let url = canvas.toDataURL('image/webp', 0.85);
  if (!url.startsWith('data:image/webp')) {
    // No WebP encoder (older Safari): JPEG has no transparency, so give it a dark backdrop.
    ctx.fillStyle = '#111827';
    ctx.fillRect(0, 0, ICON_SIZE, ICON_SIZE);
    draw();
    url = canvas.toDataURL('image/jpeg', 0.85);
  }
  if (bmp.close) bmp.close();
  if (!validIcon(url)) throw new AppError('bad_photo');
  return url;
}

async function onIconFile() {
  const input = $('f-icon-file');
  const file = input.files && input.files[0];
  input.value = '';
  $('f-icon-error').textContent = '';
  if (!file) return;
  try {
    state.editIcon = await makeIcon(file);
    renderIconEditor();
  } catch (ex) {
    $('f-icon-error').textContent = errorMessage(ex);
  }
}

function onIconRemove() {
  state.editIcon = '';
  renderIconEditor();
}

async function onDelete() {
  const id = state.editingId;
  const e = id && state.entries.get(id);
  if (!e) return;
  askDelete(id, null, true);
}

/** Deletes a site's row from the sheet and from memory. Throws if the server refuses. */
async function removeEntry(id) {
  try {
    await api('delete', { id });
  } catch (ex) {
    if (ex.code !== 'not_found') throw ex;
  }
  if (!state.dek) return;
  state.rows.delete(id);
  state.entries.delete(id);
  state.openCards.delete(id);
  state.searchOpen.delete(id);
  const store = loadHiddenStore();
  delete store.ids[id];
  delete store.pending[id];
  saveHiddenStore(store);
}

/* ---------- Password generator and strength ---------- */

const SETS = {
  lower: 'abcdefghijkmnopqrstuvwxyz',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZ',
  digits: '23456789',
  symbols: '!@#$%^&*-_=+?',
};

function randomIndex(n) {
  // Rejection sampling so every character is equally likely.
  const limit = Math.floor(256 / n) * n;
  for (;;) {
    const b = crypto.getRandomValues(new Uint8Array(1))[0];
    if (b < limit) return b % n;
  }
}

function generatePassword(length = GEN_LENGTH) {
  const all = Object.values(SETS).join('');
  for (;;) {
    let out = '';
    for (let i = 0; i < length; i++) out += all[randomIndex(all.length)];
    if (Object.values(SETS).every((set) => [...out].some((c) => set.includes(c)))) return out;
  }
}

function strength(pw) {
  if (!pw) return { bits: 0, label: '' };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  const bits = Math.round(pw.length * Math.log2(Math.max(pool, 2)));
  return { bits, label: bits < 40 ? 'Weak' : bits < 60 ? 'Fair' : bits < 80 ? 'Good' : 'Strong' };
}

function updateMeter(i) {
  const pw = state.editAccounts[i] ? state.editAccounts[i].password : '';
  paintMeter($('accounts').querySelector(`[data-meter="${i}"]`), $('accounts').querySelector(`[data-meter-text="${i}"]`), pw);
}

/* ---------- Export ---------- */

function exportBackup() {
  const data = {
    app: 'PassVolt Secure System',
    format: 2,
    exported: new Date().toISOString(),
    note: 'Encrypted backup. Only your master password can decrypt these entries.',
    kdf: { name: 'PBKDF2-SHA256', iterations: state.iterations, salt: state.salt, hkdfInfo: 'passvolt/v2/kek' },
    wrappedVaultKey: state.wkPass,
    cipher: { name: 'AES-256-GCM', aad: 'passvolt/v2/<id>' },
    entries: [...state.rows.values()],
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const a = h('a', { href: URL.createObjectURL(blob), download: `passvolt-backup-${new Date().toISOString().slice(0, 10)}.json` });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  toast('Encrypted backup downloaded');
}

/* ================================================================== */
/* Settings                                                            */
/* ================================================================== */

function openSettings() {
  showView('view-settings');
  $('settings-error').textContent = '';
  state.presetEdit = null;
  renderPresets();
  $('menu-bio').hidden = !state.bioSupported;
  syncSettingsBio();
}

function syncSettingsBio() {
  const on = !!loadDevice();
  $('settings-bio-toggle').checked = on;
  $('settings-bio-state').textContent = on ? 'On for this phone' : 'Off for this phone';
}

async function onSettingsBio() {
  const toggle = $('settings-bio-toggle');
  const err = $('settings-error');
  err.textContent = '';
  toggle.disabled = true;
  try {
    if (toggle.checked) {
      await enableBiometric();
      toast('Fingerprint unlock is on for this phone');
    } else {
      await disableBiometric();
      toast('Fingerprint unlock is off for this phone');
    }
  } catch (ex) {
    err.textContent = errorMessage(ex);
  } finally {
    toggle.disabled = false;
    syncSettingsBio();
  }
}

function appUrl() {
  return location.origin + location.pathname;
}

function openQuickSetup() {
  showView('view-quickset');
  const url = appUrl();
  $('bookmarklet').textContent = `javascript:(()=>{window.open('${url}#site='+encodeURIComponent(location.hostname),'_blank')})()`;
  $('direct-link').textContent = `${url}#site=example.com`;
}

/* ================================================================== */
/* Import from Google Passwords (.csv)                                 */
/* ================================================================== */

const IMPORT_MAX_BYTES = 5 * 1024 * 1024;
const BATCH_SIZE = 200;

/** RFC 4180 CSV: quoted fields may hold commas, quotes ("") and line breaks. */
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let quoted = false;
  if (text.charCodeAt(0) === 0xfeff) text = text.slice(1);
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') { field += '"'; i++; } else quoted = false;
      } else field += c;
    } else if (c === '"') quoted = true;
    else if (c === ',') { row.push(field); field = ''; }
    else if (c === '\n' || c === '\r') {
      if (c === '\r' && text[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.some((f) => f !== '')) rows.push(row);
      row = [];
    } else field += c;
  }
  row.push(field);
  if (row.some((f) => f !== '')) rows.push(row);
  return rows;
}

/** Turns one CSV login into { name, url, key }. key groups logins that belong to the same site. */
function importSite(name, rawUrl) {
  const u = rawUrl.trim();
  if (/^android:\/\//i.test(u)) {
    const pkg = (u.match(/@([^/]+)/) || [])[1] || '';
    const label = name || pkg || 'Android app';
    return { name: label, url: '', key: 'app:' + label.toLowerCase() };
  }
  const href = u ? normalizeUrl(u) : '';
  if (href) {
    const parsed = new URL(href);
    const host = parsed.host.replace(/^www\./, '').toLowerCase();
    return { name: name || host, url: parsed.origin + '/', key: host };
  }
  const label = name || u || 'Untitled';
  return { name: label, url: '', key: 'name:' + label.toLowerCase() };
}

function entryKey(e) {
  if (e.url) {
    const host = hostOf(e.url).toLowerCase();
    if (host) return host;
  }
  return 'name:' + e.name.toLowerCase();
}

function openImport() {
  state.importRows = [];
  $('import-file').value = '';
  $('import-file-name').textContent = 'Choose .csv file';
  $('import-file-ok').hidden = true;
  $('import-error').textContent = '';
  $('import-preview').hidden = true;
  $('import-list').replaceChildren();
  showView('view-import');
}

async function onImportFile() {
  const input = $('import-file');
  const file = input.files && input.files[0];
  const err = $('import-error');
  err.textContent = '';
  $('import-preview').hidden = true;
  state.importRows = [];
  if (!file) return;
  $('import-file-name').textContent = file.name;
  $('import-file-ok').hidden = true;
  if (file.size > IMPORT_MAX_BYTES) return void (err.textContent = 'That file is too big. A password export is usually well under 1 MB.');

  let rows;
  try {
    rows = parseCsv(await file.text());
  } catch {
    return void (err.textContent = "Couldn't read that file.");
  } finally {
    input.value = '';
  }
  const header = (rows.shift() || []).map((c) => c.trim().toLowerCase());
  const col = (...names) => header.findIndex((c) => names.includes(c));
  const ci = { name: col('name', 'title'), url: col('url', 'website', 'origin'), user: col('username', 'login', 'user'), pass: col('password'), note: col('note', 'notes') };
  if (ci.pass === -1 || (ci.user === -1 && ci.url === -1)) {
    return void (err.textContent = "This doesn't look like a Google Passwords export. It needs name, url, username and password columns.");
  }

  // What's already in the vault, so repeats start unticked.
  const existing = new Set();
  for (const e of state.entries.values()) {
    if (!e) continue;
    for (const a of e.accounts) existing.add(entryKey(e) + '\n' + a.username.toLowerCase());
  }
  const seen = new Set();
  const get = (r, i) => (i === -1 ? '' : String(r[i] || ''));
  for (const r of rows) {
    const username = get(r, ci.user).trim();
    const password = get(r, ci.pass);
    if (!username && !password) continue;
    const site = importSite(get(r, ci.name).trim(), get(r, ci.url));
    const k = site.key + '\n' + username.toLowerCase();
    const inVault = existing.has(k);
    const repeat = seen.has(k + '\n' + password);
    seen.add(k + '\n' + password);
    state.importRows.push({ ...site, username, password, note: get(r, ci.note).trim(), dup: inVault ? 'Already saved' : repeat ? 'Repeat in file' : '', checked: !inVault && !repeat });
  }
  if (!state.importRows.length) return void (err.textContent = 'No logins were found in that file.');
  $('import-file-ok').hidden = false;
  renderImport();
  $('import-preview').hidden = false;
}

function renderImport() {
  const groups = new Map();
  state.importRows.forEach((r, i) => {
    if (!groups.has(r.key)) groups.set(r.key, { name: r.key.startsWith('app:') || r.key.startsWith('name:') ? r.name : r.key, idx: [] });
    groups.get(r.key).idx.push(i);
  });
  const sorted = [...groups.values()].sort((a, b) => a.name.localeCompare(b.name, undefined, { sensitivity: 'base' }));
  const nodes = [];
  for (const g of sorted) {
    nodes.push(h('div', { class: 'import-group', text: g.idx.length > 1 ? `${g.name} · ${g.idx.length} accounts` : g.name }));
    for (const i of g.idx) {
      const r = state.importRows[i];
      nodes.push(h('label', { class: 'import-row' },
        h('input', { type: 'checkbox', checked: r.checked, dataset: { idx: i }, 'aria-label': `Import ${r.username || 'login'} for ${g.name}` }),
        h('span', { class: 'import-row-text' },
          h('span', { text: r.username || 'No username' }),
          h('span', { class: 'muted small', text: r.note ? 'Password · has a note' : 'Password' })),
        r.dup ? h('span', { class: 'tag tag-warn', text: r.dup }) : null));
    }
  }
  $('import-list').replaceChildren(...nodes);
  updateImportSummary();
}

function updateImportSummary() {
  const rows = state.importRows;
  const sel = rows.filter((r) => r.checked);
  const sites = new Set(sel.map((r) => r.key)).size;
  $('import-summary').textContent = `${sel.length} of ${rows.length} logins selected · ${sites} ${sites === 1 ? 'site' : 'sites'}`;
  $('import-toggle-all').textContent = sel.length === rows.length ? 'Clear all' : 'Select all';
  const btn = $('import-btn');
  btn.disabled = !sel.length;
  btn.textContent = sel.length ? `Encrypt and import ${sel.length}` : 'Encrypt and import';
}

function onImportListChange(e) {
  const cb = e.target.closest('input[type="checkbox"]');
  if (!cb) return;
  state.importRows[Number(cb.dataset.idx)].checked = cb.checked;
  updateImportSummary();
}

function onImportToggleAll() {
  const all = state.importRows.every((r) => r.checked);
  for (const r of state.importRows) r.checked = !all;
  for (const cb of $('import-list').querySelectorAll('input[type="checkbox"]')) cb.checked = !all;
  updateImportSummary();
}

async function onImport() {
  const err = $('import-error');
  err.textContent = '';
  const picked = state.importRows.filter((r) => r.checked);
  if (!picked.length) return;
  const now = new Date().toISOString();

  // Merge into an existing login for the same site, or start a new one.
  const byKey = new Map();
  for (const [id, e] of state.entries) if (e && !byKey.has(entryKey(e))) byKey.set(entryKey(e), id);
  const changed = new Map(); // id -> entry
  for (const r of picked) {
    let id = byKey.get(r.key);
    if (!id) {
      id = crypto.randomUUID();
      byKey.set(r.key, id);
      changed.set(id, { name: r.name, url: r.url, accounts: [] });
    } else if (!changed.has(id)) {
      const e = state.entries.get(id);
      changed.set(id, { ...e, accounts: e.accounts.map((a) => ({ ...a })) });
    }
    changed.get(id).accounts.push(normalizeAccount({ type: 'password', username: r.username, password: r.password, notes: r.note, passwordUpdatedAt: now }));
  }

  const btn = $('import-btn');
  setBusy(btn, true, 'Encrypting…');
  busyStart(`Importing ${picked.length} ${picked.length === 1 ? 'login' : 'logins'}…`);
  const items = [...changed];
  let saved = 0;
  try {
    for (let i = 0; i < items.length; i += BATCH_SIZE) {
      const chunk = items.slice(i, i + BATCH_SIZE);
      const rows = await Promise.all(chunk.map(async ([id, entry]) => ({ id, ...(await encryptEntry(id, entry)) })));
      btn.textContent = `Saving ${Math.min(i + BATCH_SIZE, items.length)} of ${items.length} sites…`;
      if (items.length > BATCH_SIZE) setLoaderLabel(`Importing… ${Math.min(i + BATCH_SIZE, items.length)} of ${items.length} sites`);
      await api('saveBatch', { entries: rows });
      const updated = new Date().toISOString();
      chunk.forEach(([id, entry], j) => {
        state.rows.set(id, { ...rows[j], updated });
        state.entries.set(id, entry);
      });
      saved += chunk.reduce((n, [id]) => n + picked.filter((r) => byKey.get(r.key) === id).length, 0);
    }
  } catch (ex) {
    busyEnd();
    setBusy(btn, false);
    err.textContent = (saved ? `${saved} logins were imported, then it stopped. ` : '') + errorMessage(ex);
    return;
  }
  busyEnd();
  setBusy(btn, false);
  state.importRows = [];
  $('import-list').replaceChildren();
  showVault();
  toast(`Imported ${picked.length} ${picked.length === 1 ? 'login' : 'logins'}`);
}

/* ================================================================== */
/* Quick access: #site=, ?site=, share target                          */
/* ================================================================== */

function siteFromText(text) {
  const t = String(text || '').trim();
  if (!t) return '';
  const m = t.match(/https?:\/\/[^\s"'<>]+/i);
  if (m) {
    try { return new URL(m[0]).hostname.replace(/^www\./, '').toLowerCase(); } catch { /* fall through */ }
  }
  const bare = t.toLowerCase().replace(/^www\./, '').replace(/[/?#].*$/, '');
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(bare) ? bare : '';
}

/** Reads a site from the address (and then removes it), so a refresh doesn't reopen the popup. */
function takeIncomingSite() {
  const hash = new URLSearchParams(location.hash.replace(/^#/, ''));
  const query = new URLSearchParams(location.search);
  const site = siteFromText(hash.get('site')) || siteFromText(query.get('site')) ||
    siteFromText(query.get('url')) || siteFromText(query.get('text')) || siteFromText(query.get('title'));
  if (hash.has('site') || ['site', 'url', 'text', 'title'].some((k) => query.has(k))) {
    history.replaceState(null, '', location.pathname);
  }
  return site;
}

function onIncomingSite() {
  const site = takeIncomingSite();
  if (!site) return;
  if (state.dek) {
    requestCloseEditor(() => {
      if (importDirty()) return; // stay on the import screen; the link can be opened again
      if ($('view-vault').hidden) showView('view-vault');
      renderList();
      showQuick(site);
    });
  } else {
    state.pendingSite = site;
    if (!$('view-lock').hidden) {
      $('lock-site').hidden = false;
      $('lock-site-text').textContent = 'Unlock to see logins for ' + site;
    }
  }
}

/** example.co.uk -> example.co.uk, mail.google.com -> google.com (close enough for matching logins). */
function baseDomain(host) {
  const parts = host.split('.');
  if (parts.length <= 2) return host;
  const n = parts.length;
  return parts[n - 1].length <= 2 && parts[n - 2].length <= 3 ? parts.slice(-3).join('.') : parts.slice(-2).join('.');
}

function matchSite(site) {
  const s = site.toLowerCase().replace(/^www\./, '');
  const base = baseDomain(s);
  const byHost = [];
  const byName = [];
  const word = base.split('.')[0];
  for (const id of sortedIds()) {
    const e = state.entries.get(id);
    if (!e) continue;
    let host = '';
    try { host = e.url ? new URL(e.url).hostname.replace(/^www\./, '').toLowerCase() : ''; } catch { /* no url */ }
    if (host && (host === s || host.endsWith('.' + s) || s.endsWith('.' + host) || baseDomain(host) === base)) byHost.push(id);
    else if (word.length >= 3 && e.name.toLowerCase().replace(/\s+/g, '').includes(word)) byName.push(id);
  }
  return byHost.length ? byHost : byName;
}

function showQuick(site) {
  state.quickSite = site;
  renderQuick();
  $('quick').hidden = false;
  setTimeout(() => $('quick-close').focus(), 50);
}

function renderQuick() {
  const site = state.quickSite;
  if (!site) return;
  const ids = matchSite(site);
  $('quick-site').textContent = site;
  const total = ids.reduce((n, id) => n + state.entries.get(id).accounts.length, 0);
  $('quick-count').textContent = total ? `${total} ${total === 1 ? 'login' : 'logins'} found` : 'No logins found';
  if (!ids.length) {
    $('quick-list').replaceChildren(
      h('p', { class: 'quick-empty', text: `Nothing saved for ${site} yet.` }),
      h('button', { type: 'button', class: 'btn btn-secondary btn-block', id: 'quick-add' }, icon('plus'), h('span', { text: `Add a login for ${site}` })));
    return;
  }
  $('quick-list').replaceChildren(...ids.flatMap((id) => {
    const e = state.entries.get(id);
    return [h('div', { class: 'quick-entry' }, siteTile(e, 'small'), h('span', { text: e.name })), ...e.accounts.map((a, i) => renderAccount(id, a, i, e.accounts.length, true))];
  }));
}

function closeQuick() {
  $('quick').hidden = true;
  state.quickSite = null;
  renderList();
}

function onQuickListClick(e) {
  if (e.target.closest('#quick-add')) {
    const site = state.quickSite;
    const word = baseDomain(site).split('.')[0];
    closeQuick();
    openEditor(null, { name: word.charAt(0).toUpperCase() + word.slice(1), url: 'https://' + site });
    return;
  }
  onListClick(e);
}

/* ================================================================== */
/* Loading overlay (puzzle tiles)                                      */
/* ================================================================== */

const LOADER_DELAY_MS = 250; // quicker work never shows the overlay
const LOADER_MIN_MS = 600;   // once shown, stay long enough for the tiles to snap
const API_LABELS = {
  status: 'Connecting…',
  setup: 'Creating your vault…',
  login: 'Unlocking your vault…',
  deviceLogin: 'Unlocking your vault…',
  list: 'Loading your logins…',
  save: 'Saving…',
  saveBatch: 'Importing…',
  delete: 'Deleting…',
  migrate: 'Upgrading your vault…',
  deviceAdd: 'Turning on fingerprint unlock…',
  deviceRemove: 'Turning off fingerprint unlock…',
  resetRequest: 'Sending your code…',
  resetVerify: 'Checking your code…',
  resetComplete: 'Saving your new password…',
};
const loader = { depth: 0, showTimer: null, hideTimer: null, shownAt: 0 };

/** Nested calls share one overlay; the outermost label wins unless setLoaderLabel changes it. */
function busyStart(label) {
  const el = $('loader');
  if (!el) return;
  if (loader.depth++ === 0) {
    clearTimeout(loader.hideTimer);
    $('loader-text').textContent = label || 'Loading…';
    if (el.hidden) {
      if (document.activeElement && document.activeElement !== document.body) document.activeElement.blur();
      el.hidden = false; // blocks input right away, still invisible
      loader.showTimer = setTimeout(() => {
        el.classList.add('show');
        loader.shownAt = Date.now();
      }, LOADER_DELAY_MS);
    }
  }
}

function busyEnd() {
  if (loader.depth === 0 || --loader.depth > 0) return;
  const el = $('loader');
  clearTimeout(loader.showTimer);
  const finish = () => {
    if (loader.depth > 0) return;
    el.classList.remove('show');
    el.hidden = true;
    tryAutoBiometric(); // it waits while the overlay is up
  };
  if (el.classList.contains('show')) {
    loader.hideTimer = setTimeout(finish, Math.max(0, LOADER_MIN_MS - (Date.now() - loader.shownAt)));
  } else finish();
}

function setLoaderLabel(label) {
  if (loader.depth) $('loader-text').textContent = label;
}

async function withBusy(label, fn) {
  busyStart(label);
  try {
    return await fn();
  } finally {
    busyEnd();
  }
}

function loaderBlocking() {
  const el = $('loader');
  return !!el && !el.hidden;
}

/* ================================================================== */
/* Back button: one guard history entry, Back acts on what's open      */
/* ================================================================== */

const nav = { exiting: false, exitTimer: null };

function onGuard() {
  return !!(history.state && history.state.pv);
}

/** Adds the guard entry. Only after a tap or key press: Chrome skips entries added without one. */
function armBack() {
  if (!onGuard() && !nav.exiting) history.pushState({ pv: 1 }, '');
}

function isOpen(id) {
  return !$(id).hidden;
}

/** Does what Back means right now. Returns false at the root view. */
function handleBack() {
  if (loaderBlocking()) return true;
  if (isOpen('exit-modal')) return void closeExitModal(), true;
  if (isOpen('discard-modal')) return void onDiscardKeep(), true;
  if (isOpen('delete-modal')) return void closeDeleteModal(), true;
  if (isOpen('view-edit')) return void requestCloseEditor(), true;
  if (isOpen('quick')) return void closeQuick(), true;
  if (isOpen('view-import')) return void requestLeaveImport(openSettings), true;
  if (isOpen('view-quickset')) return void openSettings(), true;
  if (isOpen('view-settings')) return void requestLeaveSettings(showVault), true;
  if (isOpen('view-reset1') || isOpen('view-reset2')) return void onResetBack(), true;
  return false;
}

function onPopState() {
  if (nav.exiting) {
    history.back(); // keep going until we leave PassVolt
    return;
  }
  if (handleBack()) {
    armBack();
    return;
  }
  // Root view: we're now on the base entry. Ask first; Cancel puts the guard back.
  openExitModal();
}

function openExitModal() {
  $('exit-desc').textContent = state.dek
    ? "Your vault locks and its keys are cleared from this phone's memory."
    : 'Your vault stays locked.';
  $('exit-modal').hidden = false;
  setTimeout(() => $('exit-cancel').focus(), 50);
}

function closeExitModal() {
  $('exit-modal').hidden = true;
}

function onExitCancel() {
  closeExitModal();
  armBack();
}

function onExitConfirm() {
  closeExitModal();
  if (state.dek) lockVault();
  else wipeSecrets();
  nav.exiting = true;
  history.back();
  // A page can't close an installed app itself. If nothing was behind PassVolt, we're still here:
  // the guard is gone, so the next Back closes it.
  clearTimeout(nav.exitTimer);
  nav.exitTimer = setTimeout(() => {
    nav.exiting = false;
    toast('Vault locked. Press Back again to close PassVolt.');
  }, 700);
}

/* ================================================================== */
/* Automatic fingerprint prompt                                        */
/* ================================================================== */

/** Opens the fingerprint prompt once per lock screen, when the app is in front. */
function tryAutoBiometric() {
  if (!state.autoBio) return;
  if (!isOpen('view-lock') || $('bio-unlock-wrap').hidden || state.dek) return void (state.autoBio = false);
  if (document.visibilityState !== 'visible' || !document.hasFocus() || loaderBlocking()) return; // retried on focus
  state.autoBio = false;
  setTimeout(() => {
    if (isOpen('view-lock') && !state.dek && !$('bio-unlock-btn').disabled) onBiometricUnlock({ auto: true });
  }, 300);
}

/* ================================================================== */
/* Hide tiles (password-rotation sweep)                                */
/* ================================================================== */

const hiddenSync = { timer: null, running: false, warned: false };

function fmtShortDate(iso) {
  const d = new Date(iso);
  return isNaN(d) ? '' : d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' });
}

function loadHiddenStore() {
  try {
    const v = JSON.parse(localStorage.getItem(HIDDEN_STORE));
    if (v && typeof v.ids === 'object' && typeof v.pending === 'object') return v;
  } catch { /* ignore */ }
  return { ids: {}, pending: {} };
}

function saveHiddenStore(store) {
  try { localStorage.setItem(HIDDEN_STORE, JSON.stringify(store)); } catch { /* ignore */ }
}

/** After a load: changes this phone hasn't saved yet win; everything else comes from the vault. */
function applyHiddenStore() {
  const store = loadHiddenStore();
  for (const id of Object.keys(store.pending)) {
    const e = state.entries.get(id);
    if (!e) { delete store.pending[id]; continue; }
    const want = store.ids[id] || '';
    if ((e.hiddenAt || '') !== want) {
      const next = { ...e };
      if (want) next.hiddenAt = want; else delete next.hiddenAt;
      state.entries.set(id, next);
    } else delete store.pending[id];
  }
  store.ids = {};
  for (const [id, e] of state.entries) if (e && e.hiddenAt) store.ids[id] = e.hiddenAt;
  saveHiddenStore(store);
  if (Object.keys(store.pending).length) scheduleHiddenSync(0);
}

function hiddenCount() {
  let n = 0;
  for (const e of state.entries.values()) if (e && e.hiddenAt) n++;
  return n;
}

function setHidden(id, hide) {
  const e = state.entries.get(id);
  if (!e || !!e.hiddenAt === hide) return;
  const next = { ...e };
  if (hide) next.hiddenAt = new Date().toISOString(); else delete next.hiddenAt;
  state.entries.set(id, next);
  const store = loadHiddenStore();
  if (hide) store.ids[id] = next.hiddenAt; else delete store.ids[id];
  store.pending[id] = true;
  saveHiddenStore(store);
  if (hide) {
    state.openCards.delete(id);
    forgetShown(id);
  }
  if (!hiddenCount()) state.showHidden = false;
  renderList();
  if (hide && !state.showHidden && !searching()) toast(`${e.name || 'Site'} hidden`);
  scheduleHiddenSync();
}

function onShowHidden() {
  state.showHidden = !state.showHidden;
  renderList();
}

function onUnhideAll() {
  const ids = [...state.entries].filter(([, e]) => e && e.hiddenAt).map(([id]) => id);
  const store = loadHiddenStore();
  for (const id of ids) {
    const next = { ...state.entries.get(id) };
    delete next.hiddenAt;
    state.entries.set(id, next);
    delete store.ids[id];
    store.pending[id] = true;
  }
  saveHiddenStore(store);
  state.showHidden = false;
  renderList();
  toast(`${ids.length} ${ids.length === 1 ? 'site' : 'sites'} unhidden`);
  scheduleHiddenSync();
}

function syncHiddenRow() {
  const row = $('hidden-row');
  if (!row) return;
  const n = hiddenCount();
  row.hidden = n === 0 || searching();
  if (row.hidden) return;
  const pill = $('show-hidden');
  pill.classList.toggle('on', state.showHidden);
  pill.setAttribute('aria-pressed', String(state.showHidden));
  pill.replaceChildren(icon(state.showHidden ? 'eyeOff' : 'eye'),
    h('span', { text: state.showHidden ? `Showing all · ${n} hidden` : `Show all (${n} hidden)` }));
  $('unhide-all').hidden = !state.showHidden;
}

function scheduleHiddenSync(delay = HIDDEN_SYNC_DELAY_MS) {
  clearTimeout(hiddenSync.timer);
  hiddenSync.timer = setTimeout(runHiddenSync, delay);
}

/** Saves hide/unhide changes to the encrypted logins in the background, in batches. */
async function runHiddenSync() {
  if (hiddenSync.running) return scheduleHiddenSync();
  if (!state.dek || !state.token) return;
  const store = loadHiddenStore();
  const ids = Object.keys(store.pending).filter((id) => state.entries.get(id));
  if (!ids.length) return;
  hiddenSync.running = true;
  try {
    for (let i = 0; i < ids.length; i += BATCH_SIZE) {
      const chunk = ids.slice(i, i + BATCH_SIZE);
      const sent = chunk.map((id) => ({ id, hiddenAt: state.entries.get(id).hiddenAt || '' }));
      const rows = await Promise.all(chunk.map(async (id) => ({ id, ...(await encryptEntry(id, state.entries.get(id))) })));
      await api('saveBatch', { entries: rows }, true, { quiet: true });
      const updated = new Date().toISOString();
      const now = loadHiddenStore();
      rows.forEach((r, j) => {
        if (!state.dek) return;
        state.rows.set(r.id, { ...r, updated });
        // Clear "pending" only if nothing changed while we were saving.
        const cur = state.entries.get(r.id);
        if (cur && (cur.hiddenAt || '') === sent[j].hiddenAt) delete now.pending[r.id];
      });
      saveHiddenStore(now);
    }
    hiddenSync.warned = false;
  } catch {
    if (state.dek && !hiddenSync.warned) {
      hiddenSync.warned = true;
      toast("Couldn't save hidden sites yet. This phone will retry.");
    }
  } finally {
    hiddenSync.running = false;
  }
  if (state.dek && Object.keys(loadHiddenStore().pending).some((id) => state.entries.get(id))) scheduleHiddenSync(hiddenSync.warned ? 30000 : 0);
}

/* ================================================================== */
/* Reusable passwords (Settings) and the picker in the login editor    */
/* ================================================================== */

// All presets live in one encrypted row (PRESETS_ID), sealed like a login with
// the vault key and bound to its id. A login keeps its own copy of the password,
// so editing a preset never changes logins that already use it.

const presetDel = { timer: null };

/** Returns the presets list, or null if the row can't be decrypted. */
async function decryptPresets(row) {
  try {
    const plain = await subtle.decrypt(
      { name: 'AES-GCM', iv: b64uDecode(row.iv), additionalData: te.encode('passvolt/v2/' + row.id) },
      state.dek,
      b64uDecode(row.ct)
    );
    return normalizePresets(JSON.parse(td.decode(plain)).presets);
  } catch {
    return null;
  }
}

function normalizePresets(list) {
  if (!Array.isArray(list)) return [];
  return list
    .filter((p) => p && typeof p.label === 'string' && p.label.trim() && typeof p.password === 'string' && p.password)
    .slice(0, PRESET_MAX)
    .map((p) => ({
      id: typeof p.id === 'string' && /^[A-Za-z0-9-]{1,64}$/.test(p.id) ? p.id : crypto.randomUUID(),
      label: p.label.trim().slice(0, PRESET_LABEL_MAX),
      password: p.password.slice(0, PRESET_PASS_MAX),
      updatedAt: String(p.updatedAt || ''),
    }));
}

function sortedPresets() {
  return [...state.presets].sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }));
}

/** How many saved password logins use exactly this password. */
function presetUses(pw) {
  let n = 0;
  for (const e of state.entries.values()) {
    if (e) for (const a of e.accounts) if (a.type === 'password' && a.password === pw) n++;
  }
  return n;
}

function paintMeter(fill, text, pw) {
  if (!fill || !text) return;
  const { bits, label } = strength(pw);
  fill.style.width = Math.min(100, bits) + '%';
  fill.className = 'meter-fill' + (label === 'Weak' ? ' weak' : label === 'Fair' ? ' fair' : '');
  text.textContent = pw ? `${label} · ${[...pw].length} characters` : '';
}

/* ---------- Editor picker ---------- */

/** Shows which preset the account's password matches, if any. */
function syncPresetPick(i) {
  const sel = $('accounts').querySelector(`select[data-preset-pick="${i}"]`);
  if (!sel) return;
  const acc = state.editAccounts[i];
  const p = acc && acc.password ? state.presets.find((x) => x.password === acc.password) : null;
  sel.value = p ? p.id : '';
  sel.closest('.select-field').classList.toggle('on', !!p);
  const note = $('accounts').querySelector(`[data-preset-note="${i}"]`);
  if (note) {
    note.hidden = !p;
    note.lastChild.textContent = p ? `Using ${p.label}. Type to use a custom password instead.` : '';
  }
}

function onPresetPick(e) {
  const sel = e.target.closest('select[data-preset-pick]');
  if (!sel) return;
  const i = Number(sel.dataset.presetPick);
  const acc = state.editAccounts[i];
  if (!acc) return;
  const p = state.presets.find((x) => x.id === sel.value);
  const pass = $('accounts').querySelector(`input[data-field="password"][data-idx="${i}"]`);
  acc.password = p ? p.password : '';
  pass.value = acc.password;
  updateMeter(i);
  syncPresetPick(i);
  const date = $('accounts').querySelector(`[data-pw-date="${i}"]`);
  if (date) date.hidden = acc.password !== acc._origPassword;
}

/* ---------- Settings manager ---------- */

function presetDirty() {
  const p = state.presetEdit;
  return !!p && isOpen('view-settings') && (p.label !== p.origLabel || p.password !== p.origPassword);
}

function renderPresets() {
  const list = $('preset-list');
  if (!list) return;
  clearTimeout(presetDel.timer);
  const edit = state.presetEdit;
  if (state.presetsError) {
    list.replaceChildren(h('p', { class: 'preset-empty', text: "Couldn't read your reusable passwords. Lock PassVolt and unlock it again." }));
    $('preset-add').hidden = true;
    return;
  }
  const rows = sortedPresets().map((p) => (edit && edit.id === p.id ? presetForm(edit) : presetRow(p)));
  if (edit && !edit.id) rows.push(presetForm(edit));
  if (!rows.length) rows.push(h('p', { class: 'preset-empty', text: 'Save a password you use on several sites, then pick it by name when you add a login.' }));
  list.replaceChildren(...rows);
  $('preset-add').hidden = !!edit || state.presets.length >= PRESET_MAX;
  if (edit) paintMeter($('preset-meter'), $('preset-meter-text'), edit.password);
}

function presetRow(p) {
  const n = presetUses(p.password);
  return h('div', { class: 'preset-row' },
    h('span', { class: 'preset-key' }, icon('key')),
    h('span', { class: 'preset-main' },
      h('span', { class: 'preset-label', text: p.label }),
      h('span', { class: 'preset-dots', text: '••••••••••', 'aria-label': 'Password hidden' })),
    h('span', { class: 'tag preset-uses' + (n ? '' : ' none'), text: n ? `${n} ${n === 1 ? 'login' : 'logins'}` : 'Not used yet' }),
    h('button', { type: 'button', class: 'icon-btn', 'aria-label': `Edit ${p.label}`, dataset: { presetAction: 'edit', id: p.id } }, icon('edit')));
}

function presetForm(edit) {
  return h('div', { class: 'preset-row preset-form', tabindex: '-1', role: 'group', 'aria-label': edit.id ? `Edit ${edit.origLabel}` : 'New reusable password' },
    h('label', { class: 'sub-label', for: 'preset-label', text: 'Label' }),
    h('input', { class: 'field', id: 'preset-label', value: edit.label, maxlength: String(PRESET_LABEL_MAX), placeholder: 'Personal', autocomplete: 'off', spellcheck: 'false', dataset: { presetField: 'label' } }),
    h('label', { class: 'sub-label', for: 'preset-pass', text: 'Password' }),
    h('div', { class: 'field field-with-btns' },
      h('input', { id: 'preset-pass', type: 'password', value: edit.password, maxlength: String(PRESET_PASS_MAX), autocomplete: 'new-password', spellcheck: 'false', autocapitalize: 'off', dataset: { presetField: 'password' } }),
      h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show password', dataset: { presetAction: 'toggle' } }, icon('eye')),
      h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Generate password', dataset: { presetAction: 'generate' } }, icon('refresh'))),
    h('div', { class: 'meter' }, h('div', { class: 'meter-fill', id: 'preset-meter' })),
    h('p', { class: 'hint', id: 'preset-meter-text' }),
    h('div', { class: 'preset-actions' },
      edit.id
        ? h('button', { type: 'button', class: 'btn btn-danger-outline preset-delete', 'aria-label': `Delete ${edit.origLabel}`, dataset: { presetAction: 'delete' } }, icon('trash'), h('span', { class: 'preset-delete-text' }))
        : null,
      h('button', { type: 'button', class: 'btn btn-secondary', text: 'Cancel', dataset: { presetAction: 'cancel' } }),
      h('button', { type: 'button', class: 'btn btn-primary', id: 'preset-save', text: 'Save', dataset: { presetAction: 'save' } })));
}

function onPresetAdd() {
  $('preset-error').textContent = '';
  state.presetEdit = { id: null, label: '', password: '', origLabel: '', origPassword: '' };
  renderPresets();
  focusPresetForm();
}

function openPresetForm(id) {
  const p = state.presets.find((x) => x.id === id);
  if (!p) return;
  $('preset-error').textContent = '';
  state.presetEdit = { id, label: p.label, password: p.password, origLabel: p.label, origPassword: p.password };
  renderPresets();
  focusPresetForm();
}

/** Moves focus to the form itself, not its Label field, so no keyboard opens until you tap a field. */
function focusPresetForm() {
  const form = $('preset-list').querySelector('.preset-form');
  if (!form) return;
  form.focus({ preventScroll: true });
  form.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

function closePresetForm() {
  state.presetEdit = null;
  $('preset-error').textContent = '';
  renderPresets();
}

/** Closes the preset form, asking first if it has unsaved changes. */
function requestClosePreset(then) {
  const done = () => { state.presetEdit = null; then(); };
  if (!presetDirty()) return done();
  const e = state.presetEdit;
  askDiscard(`Your changes to ${e.origLabel || e.label.trim() || 'this reusable password'} haven't been saved.`, done);
}

/** Leaves Settings; the preset form's contents are dropped from the page. */
function requestLeaveSettings(then) {
  requestClosePreset(() => {
    $('preset-error').textContent = '';
    $('preset-list').replaceChildren();
    then();
  });
}

function onPresetInput(e) {
  const f = e.target.dataset.presetField;
  if (!f || !state.presetEdit) return;
  state.presetEdit[f] = e.target.value;
  if (f === 'password') paintMeter($('preset-meter'), $('preset-meter-text'), e.target.value);
  $('preset-error').textContent = '';
}

function onPresetClick(e) {
  const btn = e.target.closest('[data-preset-action]');
  if (!btn) return;
  const action = btn.dataset.presetAction;
  if (action === 'edit') return void requestClosePreset(() => openPresetForm(btn.dataset.id));
  const edit = state.presetEdit;
  if (!edit) return;
  const pass = $('preset-pass');
  if (action === 'toggle') {
    const show = pass.type === 'password';
    pass.type = show ? 'text' : 'password';
    setIcon(btn, show ? 'eyeOff' : 'eye');
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  } else if (action === 'generate') {
    edit.password = generatePassword();
    pass.value = edit.password;
    pass.type = 'text';
    const toggle = btn.previousElementSibling;
    setIcon(toggle, 'eyeOff');
    toggle.setAttribute('aria-label', 'Hide password');
    paintMeter($('preset-meter'), $('preset-meter-text'), edit.password);
    $('preset-error').textContent = '';
  } else if (action === 'cancel') {
    closePresetForm();
  } else if (action === 'delete') {
    onPresetDelete(btn);
  } else if (action === 'save') {
    savePresetForm();
  }
}

/** Delete takes two taps: the first arms the button for 4 seconds. */
function onPresetDelete(btn) {
  const text = btn.querySelector('.preset-delete-text');
  if (!btn.classList.contains('armed')) {
    btn.classList.add('armed');
    text.textContent = 'Tap again to delete';
    clearTimeout(presetDel.timer);
    presetDel.timer = setTimeout(() => {
      btn.classList.remove('armed');
      text.textContent = '';
    }, 4000);
    return;
  }
  clearTimeout(presetDel.timer);
  const edit = state.presetEdit;
  savePresets(state.presets.filter((p) => p.id !== edit.id), `${edit.origLabel} deleted`, btn);
}

function savePresetForm() {
  const edit = state.presetEdit;
  const err = $('preset-error');
  err.textContent = '';
  const label = edit.label.trim();
  if (!label) return void (err.textContent = 'Enter a label, like Personal.');
  if (!edit.password) return void (err.textContent = 'Enter a password, or tap the refresh icon to generate one.');
  const clash = state.presets.find((p) => p.id !== edit.id && p.label.toLowerCase() === label.toLowerCase());
  if (clash) return void (err.textContent = `You already have one called ${clash.label}. Pick another label.`);
  if (!edit.id && state.presets.length >= PRESET_MAX) return void (err.textContent = `You can keep up to ${PRESET_MAX} reusable passwords.`);
  const before = edit.id && state.presets.find((p) => p.id === edit.id);
  const now = new Date().toISOString();
  const item = {
    id: edit.id || crypto.randomUUID(),
    label,
    password: edit.password,
    updatedAt: before && before.password === edit.password ? before.updatedAt || now : now,
  };
  const list = edit.id ? state.presets.map((p) => (p.id === edit.id ? item : p)) : [...state.presets, item];
  savePresets(list, edit.id ? `${label} saved` : `${label} added`, $('preset-save'));
}

async function savePresets(list, message, btn) {
  const err = $('preset-error');
  setBusy(btn, true, btn.classList.contains('preset-delete') ? 'Deleting…' : 'Saving…');
  try {
    const { iv, ct } = await encryptEntry(PRESETS_ID, { kind: 'presets', presets: list });
    const res = await api('save', { id: PRESETS_ID, iv, ct });
    if (!state.dek) return; // locked while saving
    state.rows.set(PRESETS_ID, { id: PRESETS_ID, iv, ct, updated: res.updated });
    state.presets = list;
    state.presetEdit = null;
    renderPresets();
    toast(message);
  } catch (ex) {
    err.textContent = errorMessage(ex);
    if (state.presetEdit) renderPresets(); // restores the buttons; the form keeps its contents
  } finally {
    setBusy(btn, false);
  }
}

/* ================================================================== */
/* Delete with a confirmation prompt (tile trash button and editor)    */
/* ================================================================== */

const del = { id: null, idx: null, fromEditor: false };

/** What a delete removes, in words: "dana@example.com and its password". */
function deleteSubject(a) {
  if (a.type === 'sso') return `The ${providerName(a)} sign-in${a.username ? ` for ${a.username}` : ''}`;
  return a.username ? `${a.username} and its password` : 'This login and its password';
}

/**
 * Opens the prompt. idx is an account index (tile trash button) or null (the whole site,
 * from the editor). A site with one account is always deleted whole.
 */
function askDelete(id, idx, fromEditor = false) {
  const e = state.entries.get(id);
  Object.assign(del, { id, idx, fromEditor });
  let title;
  let desc;
  if (!e) {
    title = 'Delete this unreadable login?';
    desc = "It can't be decrypted, so its contents can't be shown. It will be removed from your Google Sheet. This can't be undone.";
  } else {
    const n = e.accounts.length;
    const one = idx != null && n > 1 ? e.accounts[idx] : null;
    if (one) {
      const left = n - 1;
      title = `Delete ${one.label || `Account ${idx + 1}`} from ${e.name}?`;
      desc = `${deleteSubject(one)} will be removed from your vault and Google Sheet. ${e.name}'s other ${left === 1 ? 'account stays' : `${left} accounts stay`}. This can't be undone.`;
    } else {
      title = `Delete ${e.name}?`;
      desc = n > 1
        ? `All ${n} of its accounts will be removed from your vault and Google Sheet. This can't be undone.`
        : `${deleteSubject(e.accounts[0])} will be removed from your vault and Google Sheet. This can't be undone.`;
    }
  }
  $('delete-title').textContent = title;
  $('delete-desc').textContent = desc;
  $('delete-error').textContent = '';
  $('delete-modal').hidden = false;
  setTimeout(() => $('delete-cancel').focus(), 50);
}

function closeDeleteModal() {
  if ($('delete-confirm').disabled) return; // a delete is being saved
  $('delete-modal').hidden = true;
  $('delete-error').textContent = '';
  Object.assign(del, { id: null, idx: null, fromEditor: false });
}

/** Forgets per-account screen state (revealed passwords, open notes) for one site. */
function forgetAccountState(id) {
  for (const set of [state.revealed, state.notesOpen]) {
    for (const k of [...set]) if (k.startsWith(id + ':')) set.delete(k);
  }
}

async function onDeleteConfirm() {
  const { id, idx, fromEditor } = del;
  const e = state.entries.get(id);
  const btn = $('delete-confirm');
  $('delete-error').textContent = '';
  setBusy(btn, true, 'Deleting…');
  try {
    if (e && idx != null && e.accounts.length > 1) {
      const entry = { ...e, accounts: e.accounts.filter((_, j) => j !== idx) };
      const { iv, ct } = await encryptEntry(id, entry);
      const res = await api('save', { id, iv, ct });
      if (!state.dek) return; // locked while saving
      state.rows.set(id, { id, iv, ct, updated: res.updated });
      state.entries.set(id, entry);
    } else {
      await removeEntry(id);
      if (!state.dek) return;
    }
  } catch (ex) {
    $('delete-error').textContent = errorMessage(ex);
    return;
  } finally {
    setBusy(btn, false);
  }
  forgetAccountState(id);
  closeDeleteModal();
  if (fromEditor) closeEditor();
  if (state.quickSite) renderQuick();
  renderList();
  toast('Deleted');
}

/* ================================================================== */
/* Unsaved changes guard                                              */
/* ================================================================== */

const discard = { onDiscard: null };

function editorSnapshot() {
  return JSON.stringify({
    name: $('f-name').value,
    url: $('f-url').value,
    icon: state.editIcon,
    accounts: state.editAccounts.map(({ _origPassword, _origUpdatedAt, ...a }) => a),
  });
}

function editorDirty() {
  return isOpen('view-edit') && editorSnapshot() !== state.editSnapshot;
}

function importDirty() {
  return isOpen('view-import') && state.importRows.length > 0;
}

function askDiscard(message, onDiscard) {
  discard.onDiscard = onDiscard;
  $('discard-desc').textContent = message;
  $('discard-modal').hidden = false;
  setTimeout(() => $('discard-keep').focus(), 50);
}

function onDiscardKeep() {
  discard.onDiscard = null;
  $('discard-modal').hidden = true;
}

function onDiscardConfirm() {
  const fn = discard.onDiscard;
  discard.onDiscard = null;
  $('discard-modal').hidden = true;
  if (fn) fn();
}

/** Closes the editor, asking first if there are unsaved edits. then() runs once it's closed. */
function requestCloseEditor(then) {
  const done = () => { closeEditor(); if (then) then(); };
  if (!editorDirty()) return done();
  const name = $('f-name').value.trim() || state.entries.get(state.editingId)?.name || 'this login';
  askDiscard(`Your edits to ${name} haven't been saved.`, done);
}

/** Leaves the import screen, asking first if a file was read but not imported. */
function requestLeaveImport(then) {
  const done = () => {
    state.importRows = [];
    $('import-list').replaceChildren();
    $('import-preview').hidden = true;
    then();
  };
  if (!importDirty()) return done();
  const n = state.importRows.filter((r) => r.checked).length;
  askDiscard(`The ${n} ${n === 1 ? 'login' : 'logins'} you picked from the file haven't been imported.`, done);
}

/* ================================================================== */
/* Version check: the page and this script must come from one build    */
/* ================================================================== */

function pageBuild() {
  const m = document.querySelector('meta[name="pv-build"]');
  return m ? m.content : '';
}

async function clearAppCache() {
  try {
    if ('caches' in window) for (const k of await caches.keys()) if (k.startsWith('passvolt-')) await caches.delete(k);
    if (navigator.serviceWorker) for (const r of await navigator.serviceWorker.getRegistrations()) await r.unregister();
  } catch { /* best effort */ }
}

/** Fresh copy of the page; the query makes every cache miss. Keeps a shared site, if any. */
function reloadFresh() {
  const keep = new URLSearchParams(location.search);
  keep.set('pvu', String(Date.now()));
  location.replace(location.pathname + '?' + keep.toString() + location.hash);
}

/**
 * Returns true when the page came from another build (an old index.html cached next to a new
 * app.js, or the reverse). Repairs once by clearing PassVolt's cache and reloading; if that
 * didn't help, asks for a reload instead of leaving "Connecting to your vault…" on screen.
 */
async function healIfMismatched() {
  if (pageBuild() === BUILD) {
    try { sessionStorage.removeItem(HEAL_KEY); } catch { /* ignore */ }
    if (new URLSearchParams(location.search).has('pvu')) {
      const q = new URLSearchParams(location.search);
      q.delete('pvu');
      const qs = q.toString();
      history.replaceState(history.state, '', location.pathname + (qs ? '?' + qs : '') + location.hash);
    }
    return false;
  }
  let tried = false;
  try {
    tried = sessionStorage.getItem(HEAL_KEY) === BUILD;
    sessionStorage.setItem(HEAL_KEY, BUILD);
  } catch { /* ignore */ }
  await clearAppCache();
  if (!tried) {
    reloadFresh();
    return true;
  }
  const text = $('loading-text');
  if (text) text.hidden = true;
  const box = $('loading-error');
  const msg = $('loading-error-text');
  const btn = $('retry-btn');
  if (box && msg && btn) {
    msg.textContent = 'PassVolt was updated. Reload to continue.';
    btn.textContent = 'Reload';
    btn.addEventListener('click', reloadFresh);
    box.hidden = false;
  } else if (text) {
    text.hidden = false;
    text.textContent = 'PassVolt was updated. Close and reopen it to continue.';
  }
  return true;
}

/* ================================================================== */
/* Wire up                                                             */
/* ================================================================== */

async function init() {
  if (await healIfMismatched()) return;
  for (const el of document.querySelectorAll('[data-icon]')) setIcon(el, el.dataset.icon);

  if (!window.isSecureContext || !crypto.subtle) {
    $('loading-text').textContent = 'PassVolt needs a secure (https) connection to encrypt your vault.';
    return;
  }

  on('retry-btn', 'click', boot);
  on('setup-form', 'submit', onSetup);
  on('unlock-form', 'submit', onUnlock);
  on('bio-unlock-btn', 'click', () => onBiometricUnlock());
  on('forgot-btn', 'click', startReset);
  on('reset1-form', 'submit', onVerifyCode);
  on('otp', 'input', onOtpInput);
  on('otp', 'keydown', onOtpKey);
  on('resend-btn', 'click', sendResetCode);
  on('reset2-form', 'submit', onResetSave);
  on('reset-bio-btn', 'click', onResetBiometric);
  for (const b of document.querySelectorAll('[data-back]')) b.addEventListener('click', onResetBack);
  on('copy-recovery', 'click', async (e) => {
    const btn = e.currentTarget;
    if (await copyText($('recovery-key').textContent, true)) flashCopied(btn);
  });
  on('bio-toggle', 'change', onBioToggle);
  on('saved-check', 'change', () => ($('protect-error').textContent = ''));
  on('protect-continue', 'click', onProtectContinue);
  on('lock-btn', 'click', () => lockVault());
  on('menu-btn', 'click', openSettings);
  for (const b of document.querySelectorAll('[data-to-vault]')) b.addEventListener('click', () => requestLeaveSettings(showVault));
  for (const b of document.querySelectorAll('[data-to-settings]')) {
    b.addEventListener('click', () => (isOpen('view-import') ? requestLeaveImport(openSettings) : openSettings()));
  }
  on('menu-import', 'click', () => requestLeaveSettings(openImport));
  on('menu-quick', 'click', () => requestLeaveSettings(openQuickSetup));
  on('preset-add', 'click', onPresetAdd);
  on('preset-list', 'click', onPresetClick);
  on('preset-list', 'input', onPresetInput);
  on('accounts', 'change', onPresetPick);
  on('menu-export', 'click', exportBackup);
  on('settings-bio-toggle', 'change', onSettingsBio);
  on('import-file', 'change', onImportFile);
  on('import-list', 'change', onImportListChange);
  on('import-toggle-all', 'click', onImportToggleAll);
  on('import-btn', 'click', onImport);
  on('copy-bookmarklet', 'click', async (e) => {
    const btn = e.currentTarget;
    if (await copyText($('bookmarklet').textContent, false)) flashCopied(btn);
  });
  on('quick-list', 'click', onQuickListClick);
  on('quick-close', 'click', closeQuick);
  on('quick-open', 'click', () => {
    if (state.quickSite) window.open('https://' + state.quickSite, '_blank', 'noopener,noreferrer');
  });
  on('quick', 'click', (e) => {
    if (e.target === e.currentTarget) closeQuick();
  });
  addEventListener('hashchange', onIncomingSite);
  addEventListener('popstate', onPopState);
  for (const ev of ['pointerdown', 'keydown']) addEventListener(ev, armBack, { capture: true, passive: true });
  on('exit-cancel', 'click', onExitCancel);
  on('exit-confirm', 'click', onExitConfirm);
  addEventListener('focus', tryAutoBiometric);
  // While the overlay is up, keys can't reach the page behind it.
  addEventListener('keydown', (e) => {
    if (loaderBlocking()) { e.preventDefault(); e.stopPropagation(); }
  }, true);
  on('add-btn', 'click', () => openEditor(null));
  on('search', 'input', onSearchInput);
  on('expand-all', 'click', onExpandAll);
  on('search-clear', 'click', onSearchClear);
  on('show-hidden', 'click', onShowHidden);
  on('unhide-all', 'click', onUnhideAll);
  on('discard-keep', 'click', onDiscardKeep);
  on('delete-cancel', 'click', closeDeleteModal);
  on('delete-confirm', 'click', onDeleteConfirm);
  on('delete-modal', 'click', (e) => {
    if (e.target === e.currentTarget) closeDeleteModal();
  });
  on('discard-confirm', 'click', onDiscardConfirm);
  // Closing or reloading the page with unsaved edits: the browser asks first.
  addEventListener('beforeunload', (e) => {
    if (editorDirty() || importDirty() || presetDirty()) { e.preventDefault(); e.returnValue = ''; }
  });
  on('list', 'click', onListClick);
  on('edit-form', 'submit', onSave);
  on('edit-cancel', 'click', () => requestCloseEditor());
  on('edit-delete', 'click', onDelete);
  on('accounts', 'input', onAccountsInput);
  on('accounts', 'click', onAccountsClick);
  on('add-account', 'click', onAddAccount);
  on('f-icon-file', 'change', onIconFile);
  on('f-icon-remove', 'click', onIconRemove);
  on('f-name', 'input', () => { if (!state.editIcon) renderIconEditor(); });

  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    if (!$('exit-modal').hidden) onExitCancel();
    else if (!$('discard-modal').hidden) onDiscardKeep();
    else if (!$('delete-modal').hidden) closeDeleteModal();
    else if (!$('view-edit').hidden) requestCloseEditor();
    else if (!$('quick').hidden) closeQuick();
  });
  for (const ev of ['pointerdown', 'keydown', 'input', 'scroll', 'touchstart']) {
    addEventListener(ev, touch, { passive: true, capture: true });
  }
  setInterval(checkIdle, 15000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') {
      checkIdle();
      tryAutoBiometric();
    }
  });

  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }

  try {
    state.pendingSite = takeIncomingSite() || null;
  } catch { /* ignore a bad shared link */ }
  state.bioSupported = await detectBiometric();
  boot();
}

init();
