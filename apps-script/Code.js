/**
 * PassVolt Secure System - Apps Script backend.
 *
 * The browser encrypts every entry before sending it, so this script and the
 * Google Sheet only ever see ciphertext. Requests are allowed only for the
 * owner: the browser derives an "auth key" from the master passphrase and this
 * script compares a salted hash of it with the one saved at setup.
 *
 * Owner-only helpers (run them from the Apps Script editor):
 *   createSetupCode()          one-time code needed to set up the vault
 *   showStatus()               vault state, sheet link, lockout state
 *   clearFailedAttemptLock()   lift the lock after too many wrong passphrases
 */

const SESSION_TTL_SEC = 30 * 60;        // sliding session length
const MAX_FAILS = 5;                    // wrong tries before lockout
const LOCKOUT_MS = 15 * 60 * 1000;      // lockout length
const SETUP_CODE_TTL_MS = 60 * 60 * 1000;
const MIN_ITERATIONS = 600000;
const MAX_ITERATIONS = 5000000;
const SHEET_NAME = 'vault';
const HEADERS = ['id', 'iv', 'ct', 'updated'];

/* ------------------------------------------------------------------ */
/* Web app entry points                                                */
/* ------------------------------------------------------------------ */

function doPost(e) {
  let out;
  try {
    const body = (e && e.postData && e.postData.contents) || '';
    if (body.length > 200000) fail_('too_large');
    let req;
    try { req = JSON.parse(body || '{}'); } catch (err) { fail_('bad_request'); }
    if (!req || typeof req !== 'object') fail_('bad_request');
    out = route_(req);
  } catch (err) {
    if (err && err.code) {
      out = Object.assign({ ok: false, error: err.code }, err.extra || {});
    } else {
      console.error(err && err.stack ? err.stack : err);
      out = { ok: false, error: 'server_error' };
    }
  }
  return json_(out);
}

function doGet() {
  return json_({ ok: true, app: 'PassVolt', note: 'This endpoint only accepts POST requests from the PassVolt app.' });
}

function route_(req) {
  switch (req.action) {
    case 'status': return status_();
    case 'setup': return setup_(req);
    case 'login': return login_(req);
    case 'logout': return logout_(req);
    case 'list': requireSession_(req); return { ok: true, entries: listEntries_() };
    case 'save': requireSession_(req); return saveEntry_(req);
    case 'delete': requireSession_(req); return deleteEntry_(req);
    default: fail_('bad_action');
  }
}

/* ------------------------------------------------------------------ */
/* Auth                                                                */
/* ------------------------------------------------------------------ */

function status_() {
  const p = props_();
  const configured = !!p.getProperty('verifier');
  const out = { ok: true, configured: configured };
  if (configured) {
    out.salt = p.getProperty('salt');
    out.iterations = Number(p.getProperty('iterations'));
  }
  return out;
}

function setup_(req) {
  const p = props_();
  checkLockout_();
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    if (p.getProperty('verifier')) fail_('already_configured');
    const code = p.getProperty('setupCode');
    const expires = Number(p.getProperty('setupCodeExpires') || 0);
    if (!code || Date.now() > expires) fail_('no_setup_code');
    const given = String(req.setupCode || '').trim().toUpperCase();
    if (!safeEqual_(given, code)) {
      lock.releaseLock();
      fail_('bad_setup_code', registerFail_());
    }

    const salt = String(req.salt || '');
    const iterations = Number(req.iterations);
    const authKey = String(req.authKey || '');
    if (!/^[A-Za-z0-9_-]{22,64}$/.test(salt)) fail_('bad_request');
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) fail_('bad_request');
    if (!/^[a-f0-9]{64}$/.test(authKey)) fail_('bad_request');

    const pepper = randomHex_();
    p.setProperties({
      salt: salt,
      iterations: String(iterations),
      pepper: pepper,
      verifier: sha256Hex_(pepper + ':' + authKey),
      fails: '0',
      lockUntil: '0'
    });
    p.deleteProperty('setupCode');
    p.deleteProperty('setupCodeExpires');
    getSheet_(); // create the sheet now so the owner can see it
  } finally {
    lock.releaseLock();
  }
  return startSession_();
}

function login_(req) {
  const p = props_();
  checkLockout_();
  const verifier = p.getProperty('verifier');
  if (!verifier) fail_('not_configured');
  const authKey = String(req.authKey || '');
  if (!/^[a-f0-9]{64}$/.test(authKey)) fail_('bad_request');
  const hash = sha256Hex_(p.getProperty('pepper') + ':' + authKey);
  if (!safeEqual_(hash, verifier)) fail_('bad_credentials', registerFail_());
  p.setProperty('fails', '0');
  return startSession_();
}

function logout_(req) {
  const token = String(req.token || '');
  if (/^[a-f0-9]{64}$/.test(token)) CacheService.getScriptCache().remove('s:' + token);
  return { ok: true };
}

function startSession_() {
  const token = randomHex_();
  CacheService.getScriptCache().put('s:' + token, '1', SESSION_TTL_SEC);
  return { ok: true, token: token, ttl: SESSION_TTL_SEC };
}

function requireSession_(req) {
  const token = String(req.token || '');
  if (!/^[a-f0-9]{64}$/.test(token)) fail_('session_expired');
  const cache = CacheService.getScriptCache();
  if (!cache.get('s:' + token)) fail_('session_expired');
  cache.put('s:' + token, '1', SESSION_TTL_SEC); // slide the expiry
}

function checkLockout_() {
  const until = Number(props_().getProperty('lockUntil') || 0);
  if (Date.now() < until) {
    fail_('locked', { retryAfterSec: Math.ceil((until - Date.now()) / 1000) });
  }
}

function registerFail_() {
  const p = props_();
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const fails = Number(p.getProperty('fails') || 0) + 1;
    if (fails >= MAX_FAILS) {
      p.setProperties({ fails: '0', lockUntil: String(Date.now() + LOCKOUT_MS) });
      return { retryAfterSec: LOCKOUT_MS / 1000, locked: true };
    }
    p.setProperty('fails', String(fails));
    return { attemptsLeft: MAX_FAILS - fails };
  } finally {
    lock.releaseLock();
  }
}

/* ------------------------------------------------------------------ */
/* Vault storage (ciphertext only)                                     */
/* ------------------------------------------------------------------ */

function listEntries_() {
  const sheet = getSheet_();
  const last = sheet.getLastRow();
  if (last < 2) return [];
  return sheet.getRange(2, 1, last - 1, HEADERS.length).getValues()
    .filter(function (r) { return r[0]; })
    .map(function (r) {
      return { id: String(r[0]), iv: String(r[1]), ct: String(r[2]), updated: String(r[3]) };
    });
}

function saveEntry_(req) {
  const id = String(req.id || '');
  const iv = String(req.iv || '');
  const ct = String(req.ct || '');
  if (!/^[A-Za-z0-9-]{8,64}$/.test(id)) fail_('bad_request');
  if (!/^[A-Za-z0-9_-]{16,24}$/.test(iv)) fail_('bad_request');
  if (!/^[A-Za-z0-9_-]{24,60000}$/.test(ct)) fail_('bad_request');

  const updated = new Date().toISOString();
  // A leading apostrophe makes Sheets keep the value as plain text.
  const row = ["'" + id, "'" + iv, "'" + ct, "'" + updated];
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const sheet = getSheet_();
    const rowNum = findRow_(sheet, id);
    if (rowNum) sheet.getRange(rowNum, 1, 1, HEADERS.length).setValues([row]);
    else sheet.appendRow(row);
  } finally {
    lock.releaseLock();
  }
  return { ok: true, id: id, updated: updated };
}

function deleteEntry_(req) {
  const id = String(req.id || '');
  if (!/^[A-Za-z0-9-]{8,64}$/.test(id)) fail_('bad_request');
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const sheet = getSheet_();
    const rowNum = findRow_(sheet, id);
    if (!rowNum) fail_('not_found');
    sheet.deleteRow(rowNum);
  } finally {
    lock.releaseLock();
  }
  return { ok: true, id: id };
}

function findRow_(sheet, id) {
  const last = sheet.getLastRow();
  if (last < 2) return 0;
  const ids = sheet.getRange(2, 1, last - 1, 1).getValues();
  for (let i = 0; i < ids.length; i++) {
    if (String(ids[i][0]) === id) return i + 2;
  }
  return 0;
}

function getSheet_() {
  const p = props_();
  const id = p.getProperty('sheetId');
  if (id) {
    const ss = SpreadsheetApp.openById(id);
    return ss.getSheetByName(SHEET_NAME) || initSheet_(ss.insertSheet(SHEET_NAME));
  }
  const ss = SpreadsheetApp.create('PassVolt Vault (encrypted)');
  const sheet = ss.getSheets()[0].setName(SHEET_NAME);
  initSheet_(sheet);
  p.setProperty('sheetId', ss.getId());
  return sheet;
}

function initSheet_(sheet) {
  sheet.getRange(1, 1, 1, HEADERS.length).setValues([HEADERS]).setFontWeight('bold');
  sheet.setFrozenRows(1);
  sheet.getRange('A:D').setNumberFormat('@');
  return sheet;
}

/* ------------------------------------------------------------------ */
/* Owner-only helpers: run from the Apps Script editor                 */
/* ------------------------------------------------------------------ */

function createSetupCode() {
  const p = props_();
  if (p.getProperty('verifier')) {
    Logger.log('The vault is already set up. A setup code is only needed the first time.');
    return;
  }
  const raw = randomHex_().slice(0, 12).toUpperCase();
  const code = raw.slice(0, 4) + '-' + raw.slice(4, 8) + '-' + raw.slice(8, 12);
  p.setProperties({ setupCode: code, setupCodeExpires: String(Date.now() + SETUP_CODE_TTL_MS) });
  getSheet_();
  Logger.log('Setup code (valid for 1 hour): ' + code);
  Logger.log('Open the PassVolt app and enter this code with your new master passphrase.');
}

function showStatus() {
  const p = props_();
  const sheetId = p.getProperty('sheetId');
  const lockUntil = Number(p.getProperty('lockUntil') || 0);
  Logger.log('Vault set up: ' + (p.getProperty('verifier') ? 'yes' : 'no'));
  Logger.log('Sheet: ' + (sheetId ? 'https://docs.google.com/spreadsheets/d/' + sheetId + '/edit' : 'not created yet'));
  Logger.log('Wrong tries since last unlock: ' + (p.getProperty('fails') || 0));
  Logger.log('Locked out until: ' + (lockUntil > Date.now() ? new Date(lockUntil).toString() : 'not locked'));
}

function clearFailedAttemptLock() {
  props_().setProperties({ fails: '0', lockUntil: '0' });
  Logger.log('Lockout cleared.');
}

/* ------------------------------------------------------------------ */
/* Utilities                                                           */
/* ------------------------------------------------------------------ */

function props_() {
  return PropertiesService.getScriptProperties();
}

function json_(obj) {
  return ContentService.createTextOutput(JSON.stringify(obj)).setMimeType(ContentService.MimeType.JSON);
}

function fail_(code, extra) {
  const err = new Error(code);
  err.code = code;
  err.extra = extra || {};
  throw err;
}

/** 64 hex chars from three v4 UUIDs (366 random bits from a secure source) hashed together. */
function randomHex_() {
  return sha256Hex_(Utilities.getUuid() + Utilities.getUuid() + Utilities.getUuid());
}

function sha256Hex_(str) {
  const bytes = Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256, str, Utilities.Charset.UTF_8);
  return bytes.map(function (b) { return ('0' + (b & 0xff).toString(16)).slice(-2); }).join('');
}

/** Compares two strings without stopping at the first difference. */
function safeEqual_(a, b) {
  a = String(a); b = String(b);
  let diff = a.length ^ b.length;
  const n = Math.max(a.length, b.length);
  for (let i = 0; i < n; i++) diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  return diff === 0;
}
