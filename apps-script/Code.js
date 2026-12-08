/**
 * PassVolt Secure System - Apps Script backend (v2).
 *
 * The browser encrypts every login with a random vault key before sending it,
 * so this script and the Google Sheet only see ciphertext. The vault key is
 * stored here only in wrapped (encrypted) form:
 *   wkPass      wrapped by a key derived from the master password
 *   wkRecovery  wrapped by the owner's recovery key (only handed out after an email code)
 * Fingerprint/face unlock keeps a third wrapped copy on the phone itself.
 *
 * Owner-only helpers (run them from the Apps Script editor):
 *   createSetupCode()             one-time code needed to set up the vault
 *   showStatus()                  vault state, sheet link, lockout state
 *   clearFailedAttemptLock()      lift the lock after too many wrong tries
 *   removeAllBiometricDevices()   turn off fingerprint unlock on every phone
 */

const SESSION_TTL_SEC = 30 * 60;
const MAX_FAILS = 5;
const LOCKOUT_MS = 15 * 60 * 1000;
const SETUP_CODE_TTL_MS = 60 * 60 * 1000;
const OTP_TTL_MS = 10 * 60 * 1000;
const OTP_MAX_ATTEMPTS = 5;
const OTP_RESEND_MS = 60 * 1000;
const OTP_MAX_PER_HOUR = 5;
const RESET_TICKET_TTL_MS = 15 * 60 * 1000;
const MAX_DEVICES = 10;
const MIN_ITERATIONS = 600000;
const MAX_ITERATIONS = 5000000;
const SHEET_NAME = 'vault';
const HEADERS = ['id', 'iv', 'ct', 'updated'];

const RE_HEX64 = /^[a-f0-9]{64}$/;
const RE_ID = /^[A-Za-z0-9-]{8,64}$/;
const RE_IV = /^[A-Za-z0-9_-]{16,24}$/;
const RE_CT = /^[A-Za-z0-9_-]{24,49000}$/; // a Sheets cell holds at most 50,000 characters
const RE_SALT = /^[A-Za-z0-9_-]{22,64}$/;
const RE_WRAPPED = /^[A-Za-z0-9_-]{40,120}$/;

/* ------------------------------------------------------------------ */
/* Web app entry points                                                */
/* ------------------------------------------------------------------ */

function doPost(e) {
  let out;
  try {
    const body = (e && e.postData && e.postData.contents) || '';
    if (body.length > 2000000) fail_('too_large');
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
    case 'deviceLogin': return deviceLogin_(req);
    case 'logout': return logout_(req);
    case 'resetRequest': return resetRequest_();
    case 'resetVerify': return resetVerify_(req);
    case 'resetComplete': return resetComplete_(req);
    case 'list': requireSession_(req); return { ok: true, entries: listEntries_() };
    case 'save': requireSession_(req); return saveEntry_(req);
    case 'saveBatch': requireSession_(req); return saveBatch_(req);
    case 'delete': requireSession_(req); return deleteEntry_(req);
    case 'migrate': requireSession_(req); return migrate_(req);
    case 'deviceAdd': requireSession_(req); return deviceAdd_(req);
    case 'deviceRemove': requireSession_(req); return deviceRemove_(req);
    default: fail_('bad_action');
  }
}

/* ------------------------------------------------------------------ */
/* Setup and sign-in                                                   */
/* ------------------------------------------------------------------ */

function status_() {
  const p = props_();
  const configured = !!p.getProperty('verifier');
  const out = { ok: true, configured: configured };
  if (configured) {
    out.salt = p.getProperty('salt');
    out.iterations = Number(p.getProperty('iterations'));
    out.vaultVersion = vaultVersion_();
  }
  return out;
}

function vaultVersion_() {
  return Number(props_().getProperty('vaultVersion') || 1);
}

function setup_(req) {
  const p = props_();
  checkLockout_();
  const given = String(req.setupCode || '').trim().toUpperCase();
  const kdf = readKdf_(req);
  const wkPass = readWrapped_(req.wkPass, false);
  const wkRecovery = readWrapped_(req.wkRecovery, true);

  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  let badCode = false;
  try {
    if (p.getProperty('verifier')) fail_('already_configured');
    const code = p.getProperty('setupCode');
    const expires = Number(p.getProperty('setupCodeExpires') || 0);
    if (!code || Date.now() > expires) fail_('no_setup_code');
    if (!safeEqual_(given, code)) {
      badCode = true;
    } else {
      const pepper = randomHex_();
      p.setProperties({
        salt: kdf.salt,
        iterations: String(kdf.iterations),
        pepper: pepper,
        verifier: sha256Hex_(pepper + ':' + kdf.authKey),
        vaultVersion: '2',
        wkPass: JSON.stringify(wkPass),
        wkRecovery: JSON.stringify(wkRecovery),
        fails: '0',
        lockUntil: '0'
      });
      p.deleteProperty('setupCode');
      p.deleteProperty('setupCodeExpires');
      getSheet_();
    }
  } finally {
    lock.releaseLock();
  }
  if (badCode) fail_('bad_setup_code', registerFail_());
  return startSession_({ vaultVersion: 2, wkPass: wkPass });
}

function login_(req) {
  const p = props_();
  checkLockout_();
  const verifier = p.getProperty('verifier');
  if (!verifier) fail_('not_configured');
  const authKey = String(req.authKey || '');
  if (!RE_HEX64.test(authKey)) fail_('bad_request');
  const hash = sha256Hex_(p.getProperty('pepper') + ':' + authKey);
  if (!safeEqual_(hash, verifier)) fail_('bad_credentials', registerFail_());
  p.setProperty('fails', '0');
  return startSession_({ vaultVersion: vaultVersion_(), wkPass: readJsonProp_('wkPass') });
}

function deviceLogin_(req) {
  checkLockout_();
  if (!props_().getProperty('verifier')) fail_('not_configured');
  const deviceId = String(req.deviceId || '');
  const secret = String(req.deviceSecret || '');
  if (!RE_ID.test(deviceId) || !RE_HEX64.test(secret)) fail_('bad_request');
  const devices = readJsonProp_('devices') || {};
  const d = devices[deviceId];
  if (!d) fail_('unknown_device');
  if (!safeEqual_(sha256Hex_(devicePepper_() + ':' + secret), d.h)) fail_('unknown_device', registerFail_());
  props_().setProperty('fails', '0');
  return startSession_({ vaultVersion: vaultVersion_(), wkPass: readJsonProp_('wkPass') });
}

function logout_(req) {
  const token = String(req.token || '');
  if (RE_HEX64.test(token)) CacheService.getScriptCache().remove('s:' + token);
  return { ok: true };
}

function startSession_(extra) {
  const token = randomHex_();
  CacheService.getScriptCache().put('s:' + token, sessionEpoch_(), SESSION_TTL_SEC);
  return Object.assign({ ok: true, token: token, ttl: SESSION_TTL_SEC }, extra || {});
}

function requireSession_(req) {
  const token = String(req.token || '');
  if (!RE_HEX64.test(token)) fail_('session_expired');
  const cache = CacheService.getScriptCache();
  if (cache.get('s:' + token) !== sessionEpoch_()) fail_('session_expired');
  cache.put('s:' + token, sessionEpoch_(), SESSION_TTL_SEC);
}

/** Changing the epoch signs out every open session (used after a password reset). */
function sessionEpoch_() {
  const p = props_();
  let epoch = p.getProperty('sessionEpoch');
  if (!epoch) {
    epoch = randomHex_().slice(0, 16);
    p.setProperty('sessionEpoch', epoch);
  }
  return epoch;
}

function checkLockout_() {
  const until = Number(props_().getProperty('lockUntil') || 0);
  if (Date.now() < until) fail_('locked', { retryAfterSec: Math.ceil((until - Date.now()) / 1000) });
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
/* Upgrade from v1 (logins encrypted straight with the password key)   */
/* ------------------------------------------------------------------ */

function migrate_(req) {
  if (vaultVersion_() >= 2) fail_('already_migrated');
  const wkPass = readWrapped_(req.wkPass, false);
  const wkRecovery = readWrapped_(req.wkRecovery, true);
  const entries = Array.isArray(req.entries) ? req.entries : fail_('bad_request');
  const rows = entries.map(function (e) {
    if (!e || !RE_ID.test(String(e.id)) || !RE_IV.test(String(e.iv)) || !RE_CT.test(String(e.ct))) fail_('bad_request');
    return [String(e.id), String(e.iv), String(e.ct)];
  });

  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const sheet = getSheet_();
    const existing = listEntries_().map(function (r) { return r.id; }).sort();
    const incoming = rows.map(function (r) { return r[0]; }).sort();
    // Every current login must be in the upgrade, so nothing can be lost.
    if (existing.join(',') !== incoming.join(',')) fail_('migrate_mismatch');
    const updated = new Date().toISOString();
    const last = sheet.getLastRow();
    if (last >= 2) sheet.deleteRows(2, last - 1);
    if (rows.length) {
      sheet.getRange(2, 1, rows.length, HEADERS.length).setValues(rows.map(function (r) {
        return ["'" + r[0], "'" + r[1], "'" + r[2], "'" + updated];
      }));
    }
    props_().setProperties({
      vaultVersion: '2',
      wkPass: JSON.stringify(wkPass),
      wkRecovery: JSON.stringify(wkRecovery)
    });
  } finally {
    lock.releaseLock();
  }
  return { ok: true, vaultVersion: 2 };
}

/* ------------------------------------------------------------------ */
/* Forgot master password: email code, then a reset ticket             */
/* ------------------------------------------------------------------ */

function resetRequest_() {
  const p = props_();
  if (!p.getProperty('verifier')) fail_('not_configured');
  if (vaultVersion_() < 2) fail_('reset_unavailable');

  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  let code;
  try {
    const now = Date.now();
    const lastSent = Number(p.getProperty('otpLastSent') || 0);
    if (now - lastSent < OTP_RESEND_MS) {
      fail_('too_soon', { retryAfterSec: Math.ceil((OTP_RESEND_MS - (now - lastSent)) / 1000) });
    }
    const log = (readJsonProp_('otpSendLog') || []).filter(function (t) { return now - t < 3600000; });
    if (log.length >= OTP_MAX_PER_HOUR) {
      fail_('too_many_codes', { retryAfterSec: Math.ceil((log[0] + 3600000 - now) / 1000) });
    }
    code = String(parseInt(randomHex_().slice(0, 12), 16) % 1000000);
    while (code.length < 6) code = '0' + code;
    log.push(now);
    p.setProperties({
      otpHash: sha256Hex_(p.getProperty('pepper') + ':otp:' + code),
      otpExpires: String(now + OTP_TTL_MS),
      otpAttempts: '0',
      otpLastSent: String(now),
      otpSendLog: JSON.stringify(log)
    });
  } finally {
    lock.releaseLock();
  }

  const email = ownerEmail_();
  MailApp.sendEmail({
    to: email,
    subject: 'PassVolt reset code: ' + code,
    body: 'Your PassVolt master password reset code is ' + code + '.\n\n' +
      'It expires in 10 minutes. You will also need your recovery key, or a phone with fingerprint unlock turned on.\n\n' +
      "If you didn't ask for this, you can ignore this email. Your vault stays locked without your recovery key."
  });
  return { ok: true, sentTo: maskEmail_(email), expiresInSec: OTP_TTL_MS / 1000, resendInSec: OTP_RESEND_MS / 1000 };
}

function resetVerify_(req) {
  const p = props_();
  const code = String(req.code || '').trim();
  if (!/^[0-9]{6}$/.test(code)) fail_('bad_request');
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  let ticket;
  try {
    const hash = p.getProperty('otpHash');
    if (!hash || Date.now() > Number(p.getProperty('otpExpires') || 0)) fail_('code_expired');
    const attempts = Number(p.getProperty('otpAttempts') || 0) + 1;
    if (!safeEqual_(sha256Hex_(p.getProperty('pepper') + ':otp:' + code), hash)) {
      if (attempts >= OTP_MAX_ATTEMPTS) {
        clearOtp_();
        fail_('code_expired', { tooManyTries: true });
      }
      p.setProperty('otpAttempts', String(attempts));
      fail_('bad_code', { attemptsLeft: OTP_MAX_ATTEMPTS - attempts });
    }
    clearOtp_();
    ticket = randomHex_();
    p.setProperties({
      resetTicket: sha256Hex_(ticket),
      resetTicketExpires: String(Date.now() + RESET_TICKET_TTL_MS)
    });
  } finally {
    lock.releaseLock();
  }
  return { ok: true, ticket: ticket, wkRecovery: readJsonProp_('wkRecovery'), expiresInSec: RESET_TICKET_TTL_MS / 1000 };
}

function resetComplete_(req) {
  const p = props_();
  const ticket = String(req.ticket || '');
  if (!RE_HEX64.test(ticket)) fail_('bad_request');
  const kdf = readKdf_(req);
  const wkPass = readWrapped_(req.wkPass, false);
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const stored = p.getProperty('resetTicket');
    if (!stored || Date.now() > Number(p.getProperty('resetTicketExpires') || 0) || !safeEqual_(sha256Hex_(ticket), stored)) {
      fail_('reset_expired');
    }
    const pepper = randomHex_();
    p.setProperties({
      salt: kdf.salt,
      iterations: String(kdf.iterations),
      pepper: pepper,
      verifier: sha256Hex_(pepper + ':' + kdf.authKey),
      wkPass: JSON.stringify(wkPass),
      sessionEpoch: randomHex_().slice(0, 16),
      fails: '0',
      lockUntil: '0'
    });
    p.deleteProperty('resetTicket');
    p.deleteProperty('resetTicketExpires');
  } finally {
    lock.releaseLock();
  }
  return startSession_({ vaultVersion: vaultVersion_(), wkPass: wkPass });
}

function clearOtp_() {
  const p = props_();
  ['otpHash', 'otpExpires', 'otpAttempts'].forEach(function (k) { p.deleteProperty(k); });
}

function ownerEmail_() {
  const email = Session.getEffectiveUser().getEmail();
  if (!email) fail_('no_owner_email');
  return email;
}

function maskEmail_(email) {
  const at = email.indexOf('@');
  if (at < 1) return '•••';
  return email.charAt(0) + '••••••' + email.slice(at);
}

/* ------------------------------------------------------------------ */
/* Fingerprint / face unlock devices                                   */
/* ------------------------------------------------------------------ */

function deviceAdd_(req) {
  const deviceId = String(req.deviceId || '');
  const secret = String(req.deviceSecret || '');
  const name = String(req.name || 'Phone').slice(0, 60);
  if (!RE_ID.test(deviceId) || !RE_HEX64.test(secret)) fail_('bad_request');
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const devices = readJsonProp_('devices') || {};
    if (!devices[deviceId] && Object.keys(devices).length >= MAX_DEVICES) fail_('too_many_devices');
    devices[deviceId] = { h: sha256Hex_(devicePepper_() + ':' + secret), name: name, added: new Date().toISOString() };
    props_().setProperty('devices', JSON.stringify(devices));
  } finally {
    lock.releaseLock();
  }
  return { ok: true };
}

function deviceRemove_(req) {
  const deviceId = String(req.deviceId || '');
  if (!RE_ID.test(deviceId)) fail_('bad_request');
  const lock = LockService.getScriptLock();
  lock.waitLock(10000);
  try {
    const devices = readJsonProp_('devices') || {};
    delete devices[deviceId];
    props_().setProperty('devices', JSON.stringify(devices));
  } finally {
    lock.releaseLock();
  }
  return { ok: true };
}

function devicePepper_() {
  const p = props_();
  let pepper = p.getProperty('devicePepper');
  if (!pepper) {
    pepper = randomHex_();
    p.setProperty('devicePepper', pepper);
  }
  return pepper;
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
  if (vaultVersion_() < 2) fail_('needs_upgrade');
  const id = String(req.id || '');
  const iv = String(req.iv || '');
  const ct = String(req.ct || '');
  if (!RE_ID.test(id) || !RE_IV.test(iv) || !RE_CT.test(ct)) fail_('bad_request');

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

/** Saves many logins in one call (used by import). New rows are appended in a single write. */
function saveBatch_(req) {
  if (vaultVersion_() < 2) fail_('needs_upgrade');
  const entries = Array.isArray(req.entries) ? req.entries : fail_('bad_request');
  if (!entries.length || entries.length > 200) fail_('bad_request');
  const rows = entries.map(function (e) {
    if (!e || !RE_ID.test(String(e.id)) || !RE_IV.test(String(e.iv)) || !RE_CT.test(String(e.ct))) fail_('bad_request');
    return { id: String(e.id), iv: String(e.iv), ct: String(e.ct) };
  });

  const updated = new Date().toISOString();
  const toRow = function (r) { return ["'" + r.id, "'" + r.iv, "'" + r.ct, "'" + updated]; };
  const lock = LockService.getScriptLock();
  lock.waitLock(20000);
  try {
    const sheet = getSheet_();
    const last = sheet.getLastRow();
    const index = {};
    if (last >= 2) {
      sheet.getRange(2, 1, last - 1, 1).getValues().forEach(function (v, i) { index[String(v[0])] = i + 2; });
    }
    const fresh = [];
    rows.forEach(function (r) {
      if (index[r.id]) sheet.getRange(index[r.id], 1, 1, HEADERS.length).setValues([toRow(r)]);
      else fresh.push(toRow(r));
    });
    if (fresh.length) sheet.getRange(Math.max(last, 1) + 1, 1, fresh.length, HEADERS.length).setValues(fresh);
  } finally {
    lock.releaseLock();
  }
  return { ok: true, saved: rows.length, updated: updated };
}

function deleteEntry_(req) {
  const id = String(req.id || '');
  if (!RE_ID.test(id)) fail_('bad_request');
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
  Logger.log('Open the PassVolt app and enter this code with your new master password.');
}

function showStatus() {
  const p = props_();
  const sheetId = p.getProperty('sheetId');
  const lockUntil = Number(p.getProperty('lockUntil') || 0);
  const devices = readJsonProp_('devices') || {};
  Logger.log('Vault set up: ' + (p.getProperty('verifier') ? 'yes (format v' + vaultVersion_() + ')' : 'no'));
  Logger.log('Recovery key set: ' + (p.getProperty('wkRecovery') ? 'yes' : 'no'));
  Logger.log('Sheet: ' + (sheetId ? 'https://docs.google.com/spreadsheets/d/' + sheetId + '/edit' : 'not created yet'));
  Logger.log('Phones with fingerprint unlock: ' + Object.keys(devices).length);
  Logger.log('Wrong tries since last unlock: ' + (p.getProperty('fails') || 0));
  Logger.log('Locked out until: ' + (lockUntil > Date.now() ? new Date(lockUntil).toString() : 'not locked'));
  Logger.log('Reset codes go to: ' + ownerEmail_());
}

function clearFailedAttemptLock() {
  props_().setProperties({ fails: '0', lockUntil: '0' });
  Logger.log('Lockout cleared.');
}

function removeAllBiometricDevices() {
  props_().setProperty('devices', '{}');
  Logger.log('Fingerprint unlock is now off on every phone. Each phone must use the master password next time.');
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

function readJsonProp_(key) {
  const raw = props_().getProperty(key);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch (e) { return null; }
}

function readKdf_(req) {
  const salt = String(req.salt || '');
  const iterations = Number(req.iterations);
  const authKey = String(req.authKey || '');
  if (!RE_SALT.test(salt)) fail_('bad_request');
  if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) fail_('bad_request');
  if (!RE_HEX64.test(authKey)) fail_('bad_request');
  return { salt: salt, iterations: iterations, authKey: authKey };
}

/** A wrapped vault key: { iv, ct } and, for the recovery copy, the recovery salt. */
function readWrapped_(w, withSalt) {
  if (!w || typeof w !== 'object') fail_('bad_request');
  const out = { iv: String(w.iv || ''), ct: String(w.ct || '') };
  if (!RE_IV.test(out.iv) || !RE_WRAPPED.test(out.ct)) fail_('bad_request');
  if (withSalt) {
    out.salt = String(w.salt || '');
    if (!RE_SALT.test(out.salt)) fail_('bad_request');
  }
  return out;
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
