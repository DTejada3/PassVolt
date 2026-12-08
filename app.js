/* PassVolt Secure System
 *
 * Everything sensitive happens in this file, on your device:
 *   passphrase --PBKDF2-SHA256 (600k)--> master key --HKDF--> vault key (AES-256-GCM, never leaves the device)
 *                                                       \--HKDF--> auth key (sent to Apps Script to prove ownership)
 * Each login is encrypted as one blob, so the Google Sheet only holds ciphertext.
 */
'use strict';

const API_URL = 'https://script.google.com/macros/s/AKfycbzFG3LfGKax-aQ6PfOWEUB5TTMOS9L5eoP_Dw7CpuhnjJjJAQEyXbFS8oyNNREWZ9Uj/exec';
const KDF_ITERATIONS = 600000;
const MIN_PASSPHRASE = 12;
const IDLE_LOCK_MS = 5 * 60 * 1000;
const CLIPBOARD_CLEAR_MS = 30 * 1000;
const GEN_LENGTH = 20;

const te = new TextEncoder();
const td = new TextDecoder();
const $ = (id) => document.getElementById(id);

const state = {
  salt: null,
  iterations: KDF_ITERATIONS,
  vaultKey: null,
  authKey: null,
  token: null,
  rows: new Map(),      // id -> { id, iv, ct, updated } exactly as stored
  entries: new Map(),   // id -> decrypted { name, url, username, password } or null if unreadable
  revealed: new Set(),
  editingId: null,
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
  eye: 'M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12zM12 9a3 3 0 1 0 0 6a3 3 0 1 0 0-6z',
  eyeOff: 'M3 3l18 18M10.6 10.6a2 2 0 0 0 2.8 2.8M9.4 5.2A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6C3.9 8.3 2 12 2 12s3.5 7 10 7a9.8 9.8 0 0 0 5.4-1.6',
  plus: 'M12 5v14M5 12h14',
  x: 'M6 6l12 12M18 6L6 18',
  trash: 'M4 7h16M10 11v6M14 11v6M5 7l1 13h12l1-13M9 7V4h6v3',
  refresh: 'M20 11A8 8 0 0 0 4.6 8M4 4v4h4M4 13a8 8 0 0 0 15.4 3M20 20v-4h-4',
  user: 'M12 3a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM5 21v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2',
  key: 'M7 11a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM10 12l9-9M15 7l3 3M17 5l2 2',
  external: 'M14 4h6v6M20 4l-9 9M18 14v5H5V6h5',
  sun: 'M12 8a4 4 0 1 0 0 8a4 4 0 1 0 0-8zM12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
  moon: 'M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z',
  contrast: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 3v18M12 8h4M12 12h5M12 16h4',
  download: 'M12 4v11M7 10l5 5 5-5M5 20h14',
  clock: 'M12 3a9 9 0 1 0 0 18a9 9 0 1 0 0-18zM12 7v5l3 3',
  alert: 'M12 3l10 18H2zM12 10v4M12 17h.01',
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
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children) if (c != null) el.append(c);
  return el;
}

/* ================================================================== */
/* Encoding and crypto                                                 */
/* ================================================================== */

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

async function deriveKeys(passphrase, saltB64u, iterations) {
  const base = await crypto.subtle.importKey('raw', te.encode(passphrase.normalize('NFKC')), 'PBKDF2', false, ['deriveBits']);
  const master = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: b64uDecode(saltB64u), iterations },
    base,
    256
  );
  const hkdf = await crypto.subtle.importKey('raw', master, 'HKDF', false, ['deriveKey', 'deriveBits']);
  const zeroSalt = new Uint8Array(32);
  const vaultKey = await crypto.subtle.deriveKey(
    { name: 'HKDF', hash: 'SHA-256', salt: zeroSalt, info: te.encode('passvolt/v1/vault-key') },
    hkdf,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt']
  );
  const authBits = await crypto.subtle.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: zeroSalt, info: te.encode('passvolt/v1/auth-key') },
    hkdf,
    256
  );
  return { vaultKey, authKey: toHex(authBits) };
}

/** The entry id is bound in as additional data, so a ciphertext can't be moved to another row. */
async function encryptEntry(id, entry) {
  const iv = randomBytes(12);
  const plain = te.encode(JSON.stringify({ v: 1, ...entry }));
  const ct = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv, additionalData: te.encode('passvolt/v1/' + id) },
    state.vaultKey,
    plain
  );
  return { iv: b64uEncode(iv), ct: b64uEncode(ct) };
}

async function decryptEntry(row) {
  try {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: b64uDecode(row.iv), additionalData: te.encode('passvolt/v1/' + row.id) },
      state.vaultKey,
      b64uDecode(row.ct)
    );
    const obj = JSON.parse(td.decode(plain));
    return {
      name: String(obj.name || ''),
      url: String(obj.url || ''),
      username: String(obj.username || ''),
      password: String(obj.password || ''),
    };
  } catch {
    return null;
  }
}

/* ================================================================== */
/* Server calls                                                        */
/* ================================================================== */

class ApiError extends Error {
  constructor(code, data) {
    super(code);
    this.code = code;
    this.data = data || {};
  }
}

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
    throw new ApiError('network');
  }
  let data;
  try {
    data = await res.json();
  } catch {
    throw new ApiError('bad_response');
  }
  if (!data || data.ok !== true) {
    const code = (data && data.error) || 'bad_response';
    if (code === 'session_expired' && allowRelogin && state.authKey) {
      await startSession();
      return api(action, payload, false);
    }
    throw new ApiError(code, data);
  }
  return data;
}

async function startSession() {
  const res = await api('login', { authKey: state.authKey, token: undefined }, false);
  state.token = res.token;
}

function errorMessage(err) {
  const code = err && err.code;
  const d = (err && err.data) || {};
  switch (code) {
    case 'network': return "Couldn't reach your vault. Check your connection and try again.";
    case 'bad_credentials':
      return d.locked
        ? 'Too many wrong tries. Your vault is locked for 15 minutes.'
        : "That passphrase didn't work." + (d.attemptsLeft ? ` ${d.attemptsLeft} ${d.attemptsLeft === 1 ? 'try' : 'tries'} left before a 15-minute lock.` : '');
    case 'locked': {
      const min = Math.max(1, Math.ceil((d.retryAfterSec || 60) / 60));
      return `Too many wrong tries. Try again in ${min} min.`;
    }
    case 'bad_setup_code':
      return d.locked ? 'Too many wrong tries. Setup is locked for 15 minutes.' : "That setup code isn't right. Check it and try again.";
    case 'no_setup_code': return 'No active setup code. Run createSetupCode in the Apps Script editor to get a new one.';
    case 'already_configured': return 'This vault is already set up. Reload the page to unlock it.';
    case 'not_configured': return "This vault isn't set up yet. Reload the page to set it up.";
    case 'not_found': return 'That login was already deleted.';
    case 'bad_response': return "The server sent an unexpected reply. Check that the Apps Script deployment is up to date.";
    default: return 'Something went wrong. Try again.';
  }
}

/* ================================================================== */
/* Views                                                               */
/* ================================================================== */

const VIEWS = ['view-loading', 'view-setup', 'view-lock', 'view-vault'];

function showView(id) {
  for (const v of VIEWS) $(v).hidden = v !== id;
  $('view-edit').hidden = true;
}

function setBusy(btn, busy, label) {
  if (busy) {
    btn.dataset.label = btn.textContent;
    btn.textContent = label;
    btn.disabled = true;
  } else {
    btn.textContent = btn.dataset.label || btn.textContent;
    btn.disabled = false;
  }
}

let toastTimer = null;
function toast(msg) {
  const t = $('toast');
  t.textContent = msg;
  t.classList.add('show');
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove('show'), 2200);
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
      showView('view-lock');
      setTimeout(() => $('unlock-pass').focus(), 50);
    } else {
      showView('view-setup');
    }
  } catch (err) {
    $('loading-text').hidden = true;
    $('loading-error-text').textContent = errorMessage(err);
    $('loading-error').hidden = false;
  }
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
  if (pass.length < MIN_PASSPHRASE) return void (err.textContent = `Use at least ${MIN_PASSPHRASE} characters for your passphrase.`);
  if (pass !== pass2) return void (err.textContent = "The passphrases don't match.");

  const btn = $('setup-btn');
  setBusy(btn, true, 'Creating vault…');
  try {
    const salt = b64uEncode(randomBytes(16));
    const keys = await deriveKeys(pass, salt, KDF_ITERATIONS);
    const res = await api('setup', { setupCode: code, salt, iterations: KDF_ITERATIONS, authKey: keys.authKey }, false);
    state.salt = salt;
    state.iterations = KDF_ITERATIONS;
    state.vaultKey = keys.vaultKey;
    state.authKey = keys.authKey;
    state.token = res.token;
    $('setup-form').reset();
    await loadVault();
    toast('Vault created');
  } catch (ex) {
    err.textContent = errorMessage(ex);
  } finally {
    setBusy(btn, false);
  }
}

/* ---------- Unlock and lock ---------- */

async function onUnlock(e) {
  e.preventDefault();
  const input = $('unlock-pass');
  const err = $('unlock-error');
  err.textContent = '';
  if (!input.value) return void (err.textContent = 'Enter your master passphrase.');
  const btn = $('unlock-btn');
  setBusy(btn, true, 'Unlocking…');
  try {
    const keys = await deriveKeys(input.value, state.salt, state.iterations);
    state.vaultKey = keys.vaultKey;
    state.authKey = keys.authKey;
    await startSession();
    input.value = '';
    await loadVault();
  } catch (ex) {
    wipeSecrets();
    err.textContent = errorMessage(ex);
    input.select();
  } finally {
    setBusy(btn, false);
  }
}

function wipeSecrets() {
  state.vaultKey = null;
  state.authKey = null;
  state.token = null;
  state.rows.clear();
  state.entries.clear();
  state.revealed.clear();
  state.editingId = null;
}

function lockVault(reason) {
  if (!state.vaultKey && !state.token) return;
  const token = state.token;
  wipeSecrets();
  if (token) api('logout', { token }, false).catch(() => {});
  $('search').value = '';
  $('list').replaceChildren();
  $('edit-form').reset();
  showView('view-lock');
  if (reason) $('unlock-error').textContent = reason;
}

function touch() {
  state.lastActive = Date.now();
}

function checkIdle() {
  if (state.vaultKey && Date.now() - state.lastActive > IDLE_LOCK_MS) {
    lockVault('Locked after 5 minutes of inactivity.');
  }
}

/* ---------- Vault list ---------- */

async function loadVault() {
  const res = await api('list');
  state.rows.clear();
  state.entries.clear();
  for (const row of res.entries) state.rows.set(row.id, row);
  const decrypted = await Promise.all(res.entries.map(decryptEntry));
  res.entries.forEach((row, i) => state.entries.set(row.id, decrypted[i]));
  touch();
  showView('view-vault');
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

function renderList() {
  const q = $('search').value.trim().toLowerCase();
  const list = $('list');
  const ids = sortedIds().filter((id) => {
    if (!q) return true;
    const e = state.entries.get(id);
    if (!e) return false;
    return (e.name + '\n' + e.url + '\n' + e.username).toLowerCase().includes(q);
  });
  $('count').textContent = String(state.entries.size);

  if (!state.entries.size) {
    list.replaceChildren(
      h('div', { class: 'empty-state' },
        h('h2', { text: 'Add your first login' }),
        h('p', { text: 'Tap the + button to save a website, username, and password. It is encrypted on this device before it is saved.' }))
    );
    return;
  }
  if (!ids.length) {
    list.replaceChildren(h('div', { class: 'empty-state' }, h('p', { text: `No logins match "${$('search').value.trim()}".` })));
    return;
  }
  list.replaceChildren(...ids.map((id) => renderCard(id)));
}

function renderCard(id) {
  const e = state.entries.get(id);
  if (!e) {
    return h('article', { class: 'card broken' },
      h('div', { class: 'card-row' }, icon('alert'),
        h('span', { class: 'card-value', text: "This login couldn't be decrypted." })),
      h('div', { class: 'card-row' },
        h('span', { class: 'card-value empty', text: 'It may be damaged or saved with another passphrase.' }),
        actionBtn('trash', 'Delete this login', 'delete-broken', id)));
  }

  const href = safeHref(e.url);
  const shown = state.revealed.has(id);
  const initial = (e.name.trim()[0] || '?').toUpperCase();

  const openBtn = h('button', { type: 'button', class: 'card-open', dataset: { action: 'edit', id }, 'aria-label': `Edit ${e.name}` },
    h('span', { class: 'avatar', text: initial, 'aria-hidden': 'true' }),
    h('span', { class: 'card-titles' },
      h('div', { class: 'card-name', text: e.name || 'Untitled' }),
      h('div', { class: 'card-url', text: e.url ? hostOf(e.url) : 'No URL' })));

  const head = h('div', { class: 'card-head' }, openBtn,
    href ? h('a', { class: 'icon-btn', href, target: '_blank', rel: 'noopener noreferrer', 'aria-label': `Open ${e.name} website` }, icon('external')) : null);

  const userRow = h('div', { class: 'card-row' }, icon('user'),
    h('span', { class: 'card-value' + (e.username ? '' : ' empty'), text: e.username || 'No username' }),
    e.username ? actionBtn('copy', 'Copy username', 'copy-user', id) : null);

  const passRow = h('div', { class: 'card-row' }, icon('key'),
    h('span', { class: 'card-value secret' + (shown ? '' : ' masked'), text: shown ? e.password : '••••••••' }),
    actionBtn(shown ? 'eyeOff' : 'eye', shown ? 'Hide password' : 'Show password', 'reveal', id),
    actionBtn('copy', 'Copy password', 'copy-pass', id));

  return h('article', { class: 'card' }, head, userRow, passRow);
}

function actionBtn(iconName, label, action, id) {
  return h('button', { type: 'button', class: 'icon-btn', 'aria-label': label, dataset: { action, id } }, icon(iconName));
}

async function onListClick(e) {
  const btn = e.target.closest('[data-action]');
  if (!btn) return;
  const { action, id } = btn.dataset;
  const entry = state.entries.get(id);
  if (action === 'edit') openEditor(id);
  else if (action === 'reveal') {
    state.revealed.has(id) ? state.revealed.delete(id) : state.revealed.add(id);
    renderList();
  } else if (action === 'copy-user' && entry) copyText(entry.username, 'Username copied');
  else if (action === 'copy-pass' && entry) copyText(entry.password, 'Password copied. Clears in 30 seconds.', true);
  else if (action === 'delete-broken') {
    if (confirm("Delete this unreadable login? This can't be undone.")) await removeEntry(id);
  }
}

async function copyText(text, msg, sensitive) {
  try {
    await navigator.clipboard.writeText(text);
    toast(msg);
  } catch {
    toast("Couldn't copy. Your browser blocked clipboard access.");
    return;
  }
  if (sensitive) {
    clearTimeout(state.clipboardTimer);
    state.clipboardTimer = setTimeout(() => {
      // Best effort: browsers only allow this while the page has focus.
      navigator.clipboard.writeText('').catch(() => {});
    }, CLIPBOARD_CLEAR_MS);
  }
}

/* ---------- Add / edit ---------- */

function openEditor(id) {
  const e = id ? state.entries.get(id) : null;
  state.editingId = e ? id : null;
  $('edit-title').textContent = e ? 'Edit login' : 'Add login';
  $('f-name').value = e ? e.name : '';
  $('f-url').value = e ? e.url : '';
  $('f-user').value = e ? e.username : '';
  $('f-pass').value = e ? e.password : '';
  $('f-pass').type = 'password';
  setIcon($('f-pass-toggle'), 'eye');
  $('f-pass-toggle').setAttribute('aria-label', 'Show password');
  $('edit-delete').hidden = !e;
  $('edit-error').textContent = '';
  updateMeter();
  $('view-edit').hidden = false;
  $('view-edit').scrollTop = 0;
  setTimeout(() => (e ? $('f-pass') : $('f-name')).focus(), 50);
}

function closeEditor() {
  $('view-edit').hidden = true;
  $('edit-form').reset();
  state.editingId = null;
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
  const username = $('f-user').value.trim();
  const password = $('f-pass').value;
  if (!name) return void (err.textContent = 'Enter a website name.');
  if (url === null) return void (err.textContent = 'Enter a valid web address, like https://github.com.');
  if (!password) return void (err.textContent = 'Enter a password, or tap the refresh icon to generate one.');

  const id = state.editingId || crypto.randomUUID();
  const entry = { name, url, username, password };
  const btn = $('edit-save');
  setBusy(btn, true, 'Saving…');
  try {
    const { iv, ct } = await encryptEntry(id, entry);
    const res = await api('save', { id, iv, ct });
    state.rows.set(id, { id, iv, ct, updated: res.updated });
    state.entries.set(id, entry);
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
  if (!confirm(`Delete ${e.name}? This can't be undone.`)) return;
  const ok = await removeEntry(id);
  if (ok) closeEditor();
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
  state.revealed.delete(id);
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
  const label = bits < 40 ? 'Weak' : bits < 60 ? 'Fair' : bits < 80 ? 'Good' : 'Strong';
  return { bits, label };
}

function updateMeter() {
  const pw = $('f-pass').value;
  const { bits, label } = strength(pw);
  const fill = $('meter-fill');
  fill.style.width = Math.min(100, (bits / 100) * 100) + '%';
  fill.className = 'meter-fill' + (label === 'Weak' ? ' weak' : label === 'Fair' ? ' fair' : '');
  $('meter-text').textContent = pw ? `${label} · ${[...pw].length} characters` : '';
}

/* ---------- Export ---------- */

function exportBackup() {
  const data = {
    app: 'PassVolt Secure System',
    format: 1,
    exported: new Date().toISOString(),
    note: 'Encrypted backup. Only your master passphrase can decrypt these entries.',
    kdf: { name: 'PBKDF2-SHA256', iterations: state.iterations, salt: state.salt, hkdfInfo: 'passvolt/v1/vault-key' },
    cipher: { name: 'AES-256-GCM', aad: 'passvolt/v1/<id>' },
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

/* ---------- Theme ---------- */

const THEMES = ['system', 'dark', 'light'];
const THEME_ICONS = { system: 'contrast', dark: 'moon', light: 'sun' };
const THEME_LABELS = { system: 'Theme: match device', dark: 'Theme: dark', light: 'Theme: light' };

function applyTheme(theme) {
  if (!THEMES.includes(theme)) theme = 'system';
  document.documentElement.dataset.theme = theme;
  const btn = $('theme-btn');
  setIcon(btn, THEME_ICONS[theme]);
  btn.setAttribute('aria-label', THEME_LABELS[theme] + '. Tap to change.');
  btn.title = THEME_LABELS[theme];
  const dark = theme === 'dark' || (theme === 'system' && !matchMedia('(prefers-color-scheme: light)').matches);
  document.querySelector('meta[name="theme-color"]').setAttribute('content', dark ? '#0F1115' : '#F5F6F8');
}

function cycleTheme() {
  const cur = document.documentElement.dataset.theme;
  const next = THEMES[(THEMES.indexOf(cur) + 1) % THEMES.length];
  try { localStorage.setItem('pv-theme', next); } catch { /* storage may be blocked */ }
  applyTheme(next);
  toast(THEME_LABELS[next]);
}

/* ================================================================== */
/* Wire up                                                             */
/* ================================================================== */

function init() {
  for (const el of document.querySelectorAll('[data-icon]')) setIcon(el, el.dataset.icon);
  let saved = 'system';
  try { saved = localStorage.getItem('pv-theme') || 'system'; } catch { /* ignore */ }
  applyTheme(saved);
  matchMedia('(prefers-color-scheme: light)').addEventListener('change', () => applyTheme(document.documentElement.dataset.theme));

  if (!window.isSecureContext || !crypto.subtle) {
    $('loading-text').textContent = 'PassVolt needs a secure (https) connection to encrypt your vault.';
    return;
  }

  $('retry-btn').addEventListener('click', boot);
  $('setup-form').addEventListener('submit', onSetup);
  $('unlock-form').addEventListener('submit', onUnlock);
  $('lock-btn').addEventListener('click', () => lockVault());
  $('theme-btn').addEventListener('click', cycleTheme);
  $('export-btn').addEventListener('click', exportBackup);
  $('add-btn').addEventListener('click', () => openEditor(null));
  $('search').addEventListener('input', renderList);
  $('list').addEventListener('click', onListClick);
  $('edit-form').addEventListener('submit', onSave);
  $('edit-cancel').addEventListener('click', closeEditor);
  $('edit-delete').addEventListener('click', onDelete);
  $('f-pass').addEventListener('input', updateMeter);
  $('f-pass-toggle').addEventListener('click', () => {
    const show = $('f-pass').type === 'password';
    $('f-pass').type = show ? 'text' : 'password';
    setIcon($('f-pass-toggle'), show ? 'eyeOff' : 'eye');
    $('f-pass-toggle').setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });
  $('f-pass-gen').addEventListener('click', () => {
    $('f-pass').value = generatePassword();
    $('f-pass').type = 'text';
    setIcon($('f-pass-toggle'), 'eyeOff');
    $('f-pass-toggle').setAttribute('aria-label', 'Hide password');
    updateMeter();
  });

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

  boot();
}

init();
