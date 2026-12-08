/* PassVolt Secure System (v2)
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

const API_URL = 'https://script.google.com/macros/s/AKfycbzFG3LfGKax-aQ6PfOWEUB5TTMOS9L5eoP_Dw7CpuhnjJjJAQEyXbFS8oyNNREWZ9Uj/exec';
const KDF_ITERATIONS = 600000;
const MIN_PASSWORD = 12;
const IDLE_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const COPIED_FLASH_MS = 1500;
const GEN_LENGTH = 20;
const DEVICE_STORE = 'pv-device';
const BIO_DISMISSED = 'pv-bio-dismissed';
const RECOVERY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // no I, O, 0, 1
const RECOVERY_LENGTH = 24; // 24 x 5 bits = 120 bits

const te = new TextEncoder();
const td = new TextDecoder();
const subtle = crypto.subtle;
const $ = (id) => document.getElementById(id);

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
  fingerprint: 'M12 11v3a8 8 0 0 0 1 4M8 11a4 4 0 0 1 8 0v1.5M4.5 9A8 8 0 0 1 19 7.5M5 15a12 12 0 0 1-.5-3M16 15v1a12 12 0 0 1-1 4.5M9 21a14 14 0 0 1-1-5v-2M20 11.5a14 14 0 0 1-.4 4',
};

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
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode('passvolt/v2/' + id) }, state.dek, plain);
  return { iv: b64uEncode(iv), ct: b64uEncode(ct) };
}

function normalizeEntry(obj) {
  let accounts = Array.isArray(obj.accounts) ? obj.accounts : [{ label: '', username: obj.username, password: obj.password }];
  accounts = accounts.map((a) => ({
    label: String((a && a.label) || ''),
    username: String((a && a.username) || ''),
    password: String((a && a.password) || ''),
  }));
  if (!accounts.length) accounts = [{ label: '', username: '', password: '' }];
  return { name: String(obj.name || ''), url: String(obj.url || ''), accounts };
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

async function api(action, payload = {}, allowRelogin = true) {
  const body = { action, ...payload };
  if (state.token && !('token' in payload)) body.token = state.token;
  let res;
  try {
    res = await fetch(API_URL, {
      method: 'POST',
      // text/plain keeps this a "simple" request, so no CORS preflight is needed.
      headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify(body),
      redirect: 'follow',
      cache: 'no-store',
      credentials: 'omit',
    });
  } catch {
    throw new AppError('network');
  }
  let data;
  try {
    data = await res.json();
  } catch {
    throw new AppError('bad_response');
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
    case 'bad_recovery': return "That recovery key doesn't match this vault. Check it and try again.";
    case 'bad_response': return 'The server sent an unexpected reply. Check that the Apps Script deployment is up to date and authorized.';
    default: return 'Something went wrong. Try again.';
  }
}

/* ================================================================== */
/* Views                                                               */
/* ================================================================== */

const VIEWS = ['view-loading', 'view-setup', 'view-lock', 'view-reset1', 'view-reset2', 'view-protect', 'view-vault'];

function showView(id) {
  for (const v of VIEWS) $(v).hidden = v !== id;
  $('view-edit').hidden = true;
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
  $('loading-text').hidden = false;
  try {
    const s = await api('status', {}, false);
    if (s.configured) {
      state.salt = s.salt;
      state.iterations = s.iterations || KDF_ITERATIONS;
      state.vaultVersion = s.vaultVersion || 1;
      showLock();
    } else {
      showView('view-setup');
    }
  } catch (err) {
    $('loading-text').hidden = true;
    $('loading-error-text').textContent = errorMessage(err);
    $('loading-error').hidden = false;
  }
}

function showLock(message) {
  showView('view-lock');
  $('unlock-error').textContent = message || '';
  $('bio-unlock-wrap').hidden = !(state.bioSupported && loadDevice());
  setTimeout(() => $('unlock-pass').focus(), 50);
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
  try {
    const keys = await deriveFromPassword(input.value, state.salt, state.iterations);
    state.authKey = keys.authKey;
    const res = await renewSession();
    state.vaultVersion = res.vaultVersion || 1;
    input.value = '';
    if (state.vaultVersion < 2) {
      setBusy(btn, true, 'Upgrading vault…');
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
  Object.assign(state, { dekRaw: null, dek: null, authKey: null, deviceAuth: null, token: null, wkPass: null, editingId: null, editAccounts: [], reset: null });
  state.rows.clear();
  state.entries.clear();
  state.revealed.clear();
}

function lockVault(reason) {
  const token = state.token;
  wipeSecrets();
  if (token) api('logout', { token }, false).catch(() => {});
  $('search').value = '';
  $('list').replaceChildren();
  $('accounts').replaceChildren();
  $('edit-form').reset();
  $('recovery-key').textContent = '';
  showLock(reason);
}

function touch() {
  state.lastActive = Date.now();
}

function checkIdle() {
  if (state.dek && Date.now() - state.lastActive > IDLE_LOCK_MS) lockVault('Locked after 5 minutes of inactivity.');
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

async function onBiometricUnlock() {
  const btn = $('bio-unlock-btn');
  const err = $('unlock-error');
  err.textContent = '';
  btn.disabled = true;
  try {
    const { device, dekRaw, deviceSecret } = await deviceUnwrap();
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
    err.textContent = errorMessage(ex);
  } finally {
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
    $('bio-settings-btn').hidden = !state.bioSupported;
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
    showView('view-vault');
    renderList();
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
  const decrypted = await Promise.all(res.entries.map((r) => decryptRow(r, state.dek, 2)));
  res.entries.forEach((row, i) => state.entries.set(row.id, decrypted[i]));
  touch();
  showView('view-vault');
  $('bio-settings-btn').hidden = !state.bioSupported;
  renderList();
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
  return [e.name, e.url, ...e.accounts.flatMap((a) => [a.label, a.username])].join('\n').toLowerCase();
}

function renderList() {
  const q = $('search').value.trim().toLowerCase();
  const list = $('list');
  const ids = sortedIds().filter((id) => {
    if (!q) return true;
    const e = state.entries.get(id);
    return !!e && searchText(e).includes(q);
  });
  $('count').textContent = String(state.entries.size);

  if (!state.entries.size) {
    list.replaceChildren(
      h('div', { class: 'empty-state' },
        h('h2', { text: 'Add your first login' }),
        h('p', { text: 'Tap the + button to save a website and its accounts. Everything is encrypted on this device before it is saved.' }))
    );
    return;
  }
  if (!ids.length) {
    list.replaceChildren(h('div', { class: 'empty-state' }, h('p', { text: `No logins match "${$('search').value.trim()}".` })));
    return;
  }
  list.replaceChildren(...ids.map(renderCard));
}

function renderCard(id) {
  const e = state.entries.get(id);
  if (!e) {
    return h('article', { class: 'card broken' },
      h('div', { class: 'acc-row' }, icon('alert'), h('span', { class: 'acc-value', text: "This login couldn't be decrypted." }),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Delete this login', dataset: { action: 'delete-broken', id } }, icon('trash'))));
  }

  const href = safeHref(e.url);
  const initial = (e.name.trim()[0] || '?').toUpperCase();
  const urlEl = href
    ? h('a', { class: 'card-url', href, target: '_blank', rel: 'noopener noreferrer' }, h('span', { text: hostOf(e.url) }), icon('external'))
    : h('span', { class: 'card-url none' }, h('span', { text: 'No URL' }));

  const head = h('div', { class: 'card-head' },
    h('span', { class: 'monogram', text: initial, 'aria-hidden': 'true' }),
    h('div', { class: 'card-titles' },
      h('button', { type: 'button', class: 'card-name', text: e.name || 'Untitled', dataset: { action: 'edit', id } }),
      urlEl),
    h('button', { type: 'button', class: 'icon-btn card-edit', 'aria-label': `Edit ${e.name}`, dataset: { action: 'edit', id } }, icon('edit')));

  const accounts = e.accounts.map((a, i) => {
    const key = `${id}:${i}`;
    const shown = state.revealed.has(key);
    const who = a.label || (e.accounts.length > 1 ? `Account ${i + 1}` : '');
    return h('div', { class: 'account' },
      who ? h('div', { class: 'account-label', text: who }) : null,
      h('div', { class: 'acc-row' },
        h('span', { class: 'acc-value' + (a.username ? '' : ' empty'), text: a.username || 'No username' }),
        a.username ? copyPill('User', 'copy-user', id, i) : null),
      h('div', { class: 'acc-row' },
        h('span', { class: 'acc-value secret' + (shown ? '' : ' masked'), text: shown ? a.password : '••••••••' }),
        h('button', { type: 'button', class: 'reveal', 'aria-label': shown ? 'Hide password' : 'Show password', dataset: { action: 'reveal', id, idx: i } }, icon(shown ? 'eyeOff' : 'eye')),
        a.password ? copyPill('Pass', 'copy-pass', id, i) : null));
  });

  return h('article', { class: 'card' }, head, ...accounts);
}

function copyPill(label, action, id, idx) {
  return h('button', { type: 'button', class: 'pill', 'aria-label': label === 'User' ? 'Copy username' : 'Copy password', dataset: { action, id, idx, label } },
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
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const { action, id } = btn.dataset;
  const idx = Number(btn.dataset.idx);
  const entry = state.entries.get(id);
  const acc = entry && entry.accounts[idx];
  if (action === 'edit') openEditor(id);
  else if (action === 'reveal') {
    const key = `${id}:${idx}`;
    state.revealed.has(key) ? state.revealed.delete(key) : state.revealed.add(key);
    renderList();
  } else if (action === 'copy-user' && acc) {
    if (await copyText(acc.username, false)) flashCopied(btn);
  } else if (action === 'copy-pass' && acc) {
    if (await copyText(acc.password, true)) flashCopied(btn);
  } else if (action === 'delete-broken') {
    if (confirm("Delete this unreadable login? This can't be undone.")) await removeEntry(id);
  }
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

function openEditor(id) {
  const e = id ? state.entries.get(id) : null;
  state.editingId = e ? id : null;
  state.editAccounts = e ? e.accounts.map((a) => ({ ...a })) : [{ label: '', username: '', password: '' }];
  $('edit-title').textContent = e ? 'Edit login' : 'Add login';
  $('f-name').value = e ? e.name : '';
  $('f-url').value = e ? e.url : '';
  $('edit-delete').hidden = !e;
  $('edit-error').textContent = '';
  renderAccountEditors();
  $('view-edit').hidden = false;
  $('view-edit').scrollTop = 0;
  setTimeout(() => $('f-name').focus(), 50);
}

function closeEditor() {
  $('view-edit').hidden = true;
  $('edit-form').reset();
  $('accounts').replaceChildren();
  state.editingId = null;
  state.editAccounts = [];
}

function renderAccountEditors() {
  const many = state.editAccounts.length > 1;
  $('accounts').replaceChildren(...state.editAccounts.map((a, i) => {
    const pass = h('input', { type: 'password', value: a.password, maxlength: '500', spellcheck: 'false', autocapitalize: 'off', autocomplete: 'new-password', 'aria-label': `Password for account ${i + 1}`, dataset: { field: 'password', idx: i } });
    return h('div', { class: 'card acc-editor' },
      h('div', { class: 'acc-editor-head' },
        h('input', { class: 'field', placeholder: many ? `Label, like Personal or Work` : 'Label (optional)', value: a.label, maxlength: '60', 'aria-label': `Label for account ${i + 1}`, dataset: { field: 'label', idx: i } }),
        many ? h('button', { type: 'button', class: 'icon-btn', 'aria-label': `Remove account ${i + 1}`, dataset: { accAction: 'remove', idx: i } }, icon('x')) : null),
      h('input', { class: 'field', placeholder: 'Username or email', value: a.username, maxlength: '300', spellcheck: 'false', autocapitalize: 'off', 'aria-label': `Username for account ${i + 1}`, dataset: { field: 'username', idx: i } }),
      h('div', { class: 'field field-with-btns' }, pass,
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Show password', dataset: { accAction: 'toggle', idx: i } }, icon('eye')),
        h('button', { type: 'button', class: 'icon-btn', 'aria-label': 'Generate password', dataset: { accAction: 'generate', idx: i } }, icon('refresh'))),
      h('div', { class: 'meter' }, h('div', { class: 'meter-fill', dataset: { meter: i } })),
      h('p', { class: 'hint', dataset: { meterText: i } }));
  }));
  state.editAccounts.forEach((_, i) => updateMeter(i));
}

function onAccountsInput(e) {
  const { field, idx } = e.target.dataset;
  if (!field) return;
  state.editAccounts[Number(idx)][field] = e.target.value;
  if (field === 'password') updateMeter(Number(idx));
}

function onAccountsClick(e) {
  const btn = e.target.closest('[data-acc-action]');
  if (!btn) return;
  const i = Number(btn.dataset.idx);
  const passInput = $('accounts').querySelector(`input[data-field="password"][data-idx="${i}"]`);
  if (btn.dataset.accAction === 'remove') {
    state.editAccounts.splice(i, 1);
    renderAccountEditors();
  } else if (btn.dataset.accAction === 'toggle') {
    const show = passInput.type === 'password';
    passInput.type = show ? 'text' : 'password';
    setIcon(btn, show ? 'eyeOff' : 'eye');
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  } else if (btn.dataset.accAction === 'generate') {
    const pw = generatePassword();
    state.editAccounts[i].password = pw;
    passInput.value = pw;
    passInput.type = 'text';
    const toggle = btn.previousElementSibling;
    setIcon(toggle, 'eyeOff');
    toggle.setAttribute('aria-label', 'Hide password');
    updateMeter(i);
  }
}

function onAddAccount() {
  state.editAccounts.push({ label: '', username: '', password: '' });
  renderAccountEditors();
  const inputs = $('accounts').querySelectorAll('input[data-field="username"]');
  inputs[inputs.length - 1].focus();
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
  const accounts = state.editAccounts
    .map((a) => ({ label: a.label.trim(), username: a.username.trim(), password: a.password }))
    .filter((a) => a.label || a.username || a.password);
  if (!name) return void (err.textContent = 'Enter a website name.');
  if (url === null) return void (err.textContent = 'Enter a valid web address, like https://github.com.');
  if (!accounts.length) return void (err.textContent = 'Add at least one account with a username or password.');
  const missing = accounts.findIndex((a) => !a.password);
  if (missing !== -1) return void (err.textContent = `Account ${missing + 1} needs a password. Tap the refresh icon to generate one.`);

  const id = state.editingId || crypto.randomUUID();
  const entry = { name, url, accounts };
  const btn = $('edit-save');
  setBusy(btn, true, 'Saving…');
  try {
    const { iv, ct } = await encryptEntry(id, entry);
    const res = await api('save', { id, iv, ct });
    state.rows.set(id, { id, iv, ct, updated: res.updated });
    state.entries.set(id, entry);
    for (const k of [...state.revealed]) if (k.startsWith(id + ':')) state.revealed.delete(k);
    closeEditor();
    renderList();
    toast('Saved');
  } catch (ex) {
    err.textContent = errorMessage(ex);
  } finally {
    setBusy(btn, false);
  }
}

async function onDelete() {
  const id = state.editingId;
  const e = id && state.entries.get(id);
  if (!e) return;
  const n = e.accounts.length;
  if (!confirm(`Delete ${e.name}${n > 1 ? ` and its ${n} accounts` : ''}? This can't be undone.`)) return;
  if (await removeEntry(id)) closeEditor();
}

async function removeEntry(id) {
  try {
    await api('delete', { id });
  } catch (ex) {
    if (ex.code !== 'not_found') {
      const msg = errorMessage(ex);
      if (!$('view-edit').hidden) $('edit-error').textContent = msg;
      else toast(msg);
      return false;
    }
  }
  state.rows.delete(id);
  state.entries.delete(id);
  renderList();
  toast('Deleted');
  return true;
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
  const fill = $('accounts').querySelector(`[data-meter="${i}"]`);
  const text = $('accounts').querySelector(`[data-meter-text="${i}"]`);
  if (!fill || !text) return;
  const { bits, label } = strength(pw);
  fill.style.width = Math.min(100, bits) + '%';
  fill.className = 'meter-fill' + (label === 'Weak' ? ' weak' : label === 'Fair' ? ' fair' : '');
  text.textContent = pw ? `${label} · ${[...pw].length} characters` : '';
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
/* Wire up                                                             */
/* ================================================================== */

async function init() {
  for (const el of document.querySelectorAll('[data-icon]')) setIcon(el, el.dataset.icon);

  if (!window.isSecureContext || !crypto.subtle) {
    $('loading-text').textContent = 'PassVolt needs a secure (https) connection to encrypt your vault.';
    return;
  }

  $('retry-btn').addEventListener('click', boot);
  $('setup-form').addEventListener('submit', onSetup);
  $('unlock-form').addEventListener('submit', onUnlock);
  $('bio-unlock-btn').addEventListener('click', onBiometricUnlock);
  $('forgot-btn').addEventListener('click', startReset);
  $('reset1-form').addEventListener('submit', onVerifyCode);
  $('otp').addEventListener('input', onOtpInput);
  $('otp').addEventListener('keydown', onOtpKey);
  $('resend-btn').addEventListener('click', sendResetCode);
  $('reset2-form').addEventListener('submit', onResetSave);
  $('reset-bio-btn').addEventListener('click', onResetBiometric);
  for (const b of document.querySelectorAll('[data-back]')) b.addEventListener('click', onResetBack);
  $('copy-recovery').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    if (await copyText($('recovery-key').textContent, true)) flashCopied(btn);
  });
  $('bio-toggle').addEventListener('change', onBioToggle);
  $('saved-check').addEventListener('change', () => ($('protect-error').textContent = ''));
  $('protect-continue').addEventListener('click', onProtectContinue);
  $('lock-btn').addEventListener('click', () => lockVault());
  $('bio-settings-btn').addEventListener('click', () => showProtect({}));
  $('export-btn').addEventListener('click', exportBackup);
  $('add-btn').addEventListener('click', () => openEditor(null));
  $('search').addEventListener('input', renderList);
  $('list').addEventListener('click', onListClick);
  $('edit-form').addEventListener('submit', onSave);
  $('edit-cancel').addEventListener('click', closeEditor);
  $('edit-delete').addEventListener('click', onDelete);
  $('accounts').addEventListener('input', onAccountsInput);
  $('accounts').addEventListener('click', onAccountsClick);
  $('add-account').addEventListener('click', onAddAccount);

  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !$('view-edit').hidden) closeEditor();
  });
  for (const ev of ['pointerdown', 'keydown', 'input', 'scroll', 'touchstart']) {
    addEventListener(ev, touch, { passive: true, capture: true });
  }
  setInterval(checkIdle, 15000);
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'visible') checkIdle();
  });

  if ('serviceWorker' in navigator && location.protocol === 'https:') {
    navigator.serviceWorker.register('sw.js').catch(() => {});
  }

  state.bioSupported = await detectBiometric();
  boot();
}

init();
