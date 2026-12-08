// Local test server for PassVolt.
//
// Serves the app from the repo and runs the real apps-script/Code.js in Node,
// with small in-memory stand-ins for the Google services it uses. Nothing is
// sent to Google. Data lives in memory and is gone when the server stops.
//
//   node tools/dev-server.mjs            -> http://localhost:8787
//   GET /dev/setup-code                  -> runs createSetupCode() and returns the code
//   GET /dev/clear-lock                  -> runs clearFailedAttemptLock()
//   GET /dev/sheet                       -> shows what the "sheet" stores (ciphertext only)
//
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PORT = Number(process.env.PORT || 8787);
const LOCAL_API = `http://localhost:${PORT}/api`;

/* ---------------- Fake Apps Script services ---------------- */

const logs = [];
const props = new Map();
const cache = new Map(); // key -> { value, expires }
const spreadsheets = new Map();

function makeSheet(name) {
  let rows = [];
  const strip = (v) => (typeof v === 'string' && v.startsWith("'") ? v.slice(1) : v);
  const sheet = {
    name,
    setName(n) { sheet.name = n; return sheet; },
    setFrozenRows() { return sheet; },
    getLastRow() { return rows.length; },
    appendRow(r) { rows.push(r.map(strip)); return sheet; },
    deleteRow(n) { rows.splice(n - 1, 1); return sheet; },
    getRange(r, c, nr = 1, nc = 1) {
      if (typeof r === 'string') return { setNumberFormat() { return this; } };
      return {
        setValues(vals) {
          vals.forEach((vr, i) => {
            const row = rows[r - 1 + i] || (rows[r - 1 + i] = []);
            vr.forEach((v, j) => { row[c - 1 + j] = strip(v); });
          });
          return this;
        },
        getValues() {
          const out = [];
          for (let i = 0; i < nr; i++) {
            const row = rows[r - 1 + i] || [];
            out.push(Array.from({ length: nc }, (_, j) => row[c - 1 + j] ?? ''));
          }
          return out;
        },
        setFontWeight() { return this; },
        setNumberFormat() { return this; },
      };
    },
    _rows: () => rows,
  };
  return sheet;
}

function makeSpreadsheet(title) {
  const id = 'dev-' + crypto.randomUUID();
  const sheets = [makeSheet('Sheet1')];
  const ss = {
    getId: () => id,
    getSheets: () => sheets,
    getSheetByName: (n) => sheets.find((s) => s.name === n) || null,
    insertSheet: (n) => { const s = makeSheet(n); sheets.push(s); return s; },
    title,
  };
  spreadsheets.set(id, ss);
  return ss;
}

const sandbox = {
  console,
  Logger: { log: (m) => { logs.push(String(m)); console.log('[Logger]', m); } },
  PropertiesService: {
    getScriptProperties: () => ({
      getProperty: (k) => (props.has(k) ? props.get(k) : null),
      setProperty: (k, v) => { props.set(k, String(v)); },
      setProperties: (o) => { for (const [k, v] of Object.entries(o)) props.set(k, String(v)); },
      deleteProperty: (k) => { props.delete(k); },
    }),
  },
  CacheService: {
    getScriptCache: () => ({
      get: (k) => { const e = cache.get(k); if (!e || e.expires < Date.now()) { cache.delete(k); return null; } return e.value; },
      put: (k, v, ttl = 600) => { cache.set(k, { value: v, expires: Date.now() + ttl * 1000 }); },
      remove: (k) => { cache.delete(k); },
    }),
  },
  LockService: { getScriptLock: () => ({ waitLock() {}, releaseLock() {} }) },
  Utilities: {
    getUuid: () => crypto.randomUUID(),
    DigestAlgorithm: { SHA_256: 'sha256' },
    Charset: { UTF_8: 'utf8' },
    computeDigest: (alg, str) => Array.from(crypto.createHash(alg).update(String(str), 'utf8').digest(), (b) => (b > 127 ? b - 256 : b)),
  },
  ContentService: {
    MimeType: { JSON: 'application/json' },
    createTextOutput: (s) => ({ content: s, setMimeType() { return this; } }),
  },
  SpreadsheetApp: {
    create: (title) => makeSpreadsheet(title),
    openById: (id) => { const ss = spreadsheets.get(id); if (!ss) throw new Error('No spreadsheet ' + id); return ss; },
  },
};
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(path.join(ROOT, 'apps-script', 'Code.js'), 'utf8'), sandbox, { filename: 'Code.js' });

/* ---------------- HTTP ---------------- */

const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.json': 'application/json',
  '.webmanifest': 'application/manifest+json',
};

function serveStatic(req, res) {
  const urlPath = decodeURIComponent(new URL(req.url, 'http://x').pathname);
  let file = path.normalize(path.join(ROOT, urlPath === '/' ? 'index.html' : urlPath));
  if (!file.startsWith(ROOT) || file.includes(`${path.sep}.`) || file.includes(`${path.sep}tools${path.sep}`)) {
    res.writeHead(404).end('Not found');
    return;
  }
  fs.readFile(file, (err, buf) => {
    if (err) { res.writeHead(404).end('Not found'); return; }
    let body = buf;
    const name = path.basename(file);
    // Point the app at this local server instead of Google.
    if (name === 'app.js') body = buf.toString('utf8').replace(/const API_URL = '[^']*';/, `const API_URL = '${LOCAL_API}';`);
    if (name === 'index.html') body = buf.toString('utf8').replace('connect-src ', `connect-src ${LOCAL_API} `);
    res.writeHead(200, { 'Content-Type': TYPES[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-store' });
    res.end(body);
  });
}

const server = http.createServer((req, res) => {
  const { pathname } = new URL(req.url, 'http://x');
  if (pathname === '/api' && req.method === 'POST') {
    let body = '';
    req.on('data', (c) => { body += c; });
    req.on('end', () => {
      const out = sandbox.doPost({ postData: { contents: body } });
      res.writeHead(200, { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' });
      res.end(out.content);
    });
    return;
  }
  if (pathname === '/dev/setup-code') {
    logs.length = 0;
    sandbox.createSetupCode();
    const line = logs.find((l) => l.startsWith('Setup code')) || logs.join('\n');
    res.writeHead(200, { 'Content-Type': 'text/plain' }).end(line);
    return;
  }
  if (pathname === '/dev/clear-lock') {
    sandbox.clearFailedAttemptLock();
    res.writeHead(200, { 'Content-Type': 'text/plain' }).end('Lockout cleared');
    return;
  }
  if (pathname === '/dev/sheet') {
    const id = props.get('sheetId');
    const rows = id ? spreadsheets.get(id).getSheetByName('vault')._rows() : [];
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(rows, null, 2));
    return;
  }
  serveStatic(req, res);
});

server.listen(PORT, () => console.log(`PassVolt dev server on http://localhost:${PORT}`));
