// =====================================================================
// server.js — Anime Worker v47 — UNIT 1 (Production-Ready)
// Fixes: scan name resolution, multi-account rotation, empty library queue
// =====================================================================

import express from 'express';
import fetch from 'node-fetch';
import crypto from 'crypto';
import fs from 'fs';
import vm from 'vm';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import {
  UA, SRC_HEADERS, SOURCE_HOSTS, isSourceHost, fetchT,
  getEncKey as sharedGetEncKey,
  encryptKey as sharedEncryptKey,
  decryptKey as sharedDecryptKey,
  encryptKeysInPlace as sharedEncryptKeysInPlace,
  decryptKeysForUse as sharedDecryptKeysForUse,
  writeJsonAtomic, applyBrandRules, secToVtt, injectVttWatermark, generateWatermarkVtt
} from './lib/shared.js';
import { getDomains } from './lib/domains.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const D = getDomains();

const LIB_PATH = join(__dirname, 'library.json');
const SP_PATH = join(__dirname, 'SP.json');
const ARCHIVE_DIR = join(__dirname, 'archives');
const UI_STATE_PATH = join(__dirname, 'ui-state.json');
const SETTINGS_PATH = join(__dirname, 'settings.json');
const SCAN_CACHE_PATH = join(__dirname, 'scan-cache.json');
const LOG_PATH = join(__dirname, 'worker.log');

if (!fs.existsSync(ARCHIVE_DIR)) fs.mkdirSync(ARCHIVE_DIR, { recursive: true });

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '50mb' }));

app.use((req, res, next) => {
  if (req.path.match(/\.(json|tmp|log)$/i) || req.path.startsWith('/archives/')) {
    return res.status(403).send('Forbidden');
  }
  next();
});
app.use(express.static(__dirname));

// HEALTH CHECK
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'unit1',
    port: process.env.PORT || 3000,
    libraryAnime: Object.keys(library?.anime || {}).length,
    spAnime: Object.keys(spData?.anime || {}).length,
    activeAccounts: getActiveAccounts?.().length || 0,
    uptime: process.uptime(),
    timestamp: new Date().toISOString()
  });
});

const PORT = process.env.PORT || 3000;
const API = `https://api.${D.MAIN}`;
const H = D.WWW;
const KEY_ENC_SECRET = process.env.KEY_ENC_SECRET || '';
const SYNC_WEBHOOK = process.env.SYNC_WEBHOOK || `https://api.${D.MAIN}/webhooks/unit2`;
const SYNC_SECRET = process.env.SYNC_SECRET || '';

const hostRetryCount = new Map(); // host -> consecutive 429 count
const hostCooldownEnd = new Map(); // host -> timestamp when cooldown ends
const COOLDOWN_MS = 30000; // 30 seconds
const MAX_CONSECUTIVE_429 = 5;

// =====================================================================
// LOGGING SYSTEM
// =====================================================================
const logBuffer = [];
let logFlushTimer = null;

function writeLog(level, category, msg, data = null) {
  const timestamp = new Date().toISOString();
  let entry = `[${timestamp}] ${level} [${category}] ${msg}`;
  
  // Add extra details if data is provided
  if (data) {
    if (typeof data === 'string') {
      entry += ` | ${data}`;
    } else if (typeof data === 'object') {
      const details = [];
      if (data.host) details.push(`host: ${data.host}`);
      if (data.url) details.push(`url: ${data.url}`);
      if (data.status) details.push(`status: ${data.status}`);
      if (data.attempt) details.push(`attempt: ${data.attempt}/${data.maxRetries}`);
      if (data.delay) details.push(`delay: ${data.delay}ms`);
      if (data.error) details.push(`error: ${data.error}`);
      if (data.response) details.push(`response: ${JSON.stringify(data.response).substring(0, 200)}`);
      entry += ` | ${details.join(', ')}`;
    }
  }
  
  logBuffer.push(entry);
  if (logBuffer.length > 500) logBuffer.shift();
  if (!logFlushTimer) {
    logFlushTimer = setTimeout(() => {
      try {
        const existing = fs.existsSync(LOG_PATH) ? fs.readFileSync(LOG_PATH, 'utf8') : '';
        fs.writeFileSync(LOG_PATH, existing + logBuffer.join('\n') + '\n');
        logBuffer.length = 0;
      } catch (e) {}
      logFlushTimer = null;
    }, 3000);
  }
}

// =====================================================================
// AUTH GUARD
// =====================================================================
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'duck1175';
const ADMIN_PASSWORD_HASH = crypto.createHash('sha256').update(ADMIN_PASSWORD).digest('hex');
const SESSION_MAX_AGE = 24 * 60 * 60 * 1000;
const activeSessions = new Map();
const loginAttempts = new Map();

setInterval(() => {
  const now = Date.now();
  for (const [token, session] of activeSessions.entries()) {
    if (now - session.createdAt > SESSION_MAX_AGE) activeSessions.delete(token);
  }
  for (const [ip, record] of loginAttempts.entries()) {
    if (now - record.lastAttempt > 5 * 60 * 1000) loginAttempts.delete(ip);
  }
}, 10 * 60 * 1000);

function hashPassword(pwd) { return crypto.createHash('sha256').update(pwd).digest('hex'); }
function createSessionToken() { return crypto.randomBytes(32).toString('hex'); }

// Wrapperها بر اساس ماژول مشترک (کاهش تکرار کد)
function getEncKey() { return sharedGetEncKey(KEY_ENC_SECRET); }
function encryptKey(hex) { return sharedEncryptKey(hex, KEY_ENC_SECRET); }
function decryptKey(encBase64) { return sharedDecryptKey(encBase64, KEY_ENC_SECRET); }
function encryptKeysInPlace(keys) { return sharedEncryptKeysInPlace(keys, KEY_ENC_SECRET); }
function decryptKeysForUse(keys) { return sharedDecryptKeysForUse(keys, KEY_ENC_SECRET); }

function parseAuthCookies(req) {
  const cookies = {};
  const header = req.headers.cookie;
  if (!header) return cookies;
  header.split(';').forEach(c => {
    const [name, ...rest] = c.trim().split('=');
    if (name) cookies[name] = decodeURIComponent(rest.join('='));
  });
  return cookies;
}

function isValidSession(token) {
  if (!token || !activeSessions.has(token)) return false;
  const session = activeSessions.get(token);
  if (Date.now() - session.createdAt > SESSION_MAX_AGE) { activeSessions.delete(token); return false; }
  session.lastSeen = Date.now();
  return true;
}

function isRateLimited(ip) {
  const now = Date.now();
  const record = loginAttempts.get(ip);
  if (!record) return false;
  if (record.count >= 5 && now - record.lastAttempt < 5 * 60 * 1000) return true;
  if (now - record.lastAttempt > 5 * 60 * 1000) { loginAttempts.delete(ip); return false; }
  return false;
}

function recordLoginAttempt(ip) {
  const record = loginAttempts.get(ip) || { count: 0, lastAttempt: 0 };
  record.count++; record.lastAttempt = Date.now();
  loginAttempts.set(ip, record);
}

app.post('/api/auth/login', (req, res) => {
  const ip = req.ip || req.connection?.remoteAddress || 'unknown';
  if (isRateLimited(ip)) return res.status(429).json({ ok: false, error: 'Too many attempts. Try in 5 min.' });
  const { password } = req.body;
  if (!password) return res.status(400).json({ ok: false, error: 'Password required' });
  if (hashPassword(password) !== ADMIN_PASSWORD_HASH) {
    recordLoginAttempt(ip);
    writeLog('WARN', 'AUTH', `Failed login attempt from ${ip}`);
    return res.status(401).json({ ok: false, error: 'Invalid password' });
  }
  const token = createSessionToken();
  activeSessions.set(token, { createdAt: Date.now(), lastSeen: Date.now() });
  const secureFlag = process.env.NODE_ENV === 'production' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `session_token=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_MAX_AGE / 1000}${secureFlag}`);
  writeLog('SUCCESS', 'AUTH', `Login successful from ${ip}`);
  res.json({ ok: true, message: 'Login successful', token });
});

app.get('/api/auth/logout', (req, res) => {
  const cookies = parseAuthCookies(req);
  const token = cookies.session_token || req.headers['x-session-token'];
  if (token && activeSessions.has(token)) activeSessions.delete(token);
  res.setHeader('Set-Cookie', 'session_token=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
  res.json({ ok: true, message: 'Logged out' });
});

app.get('/api/auth/check', (req, res) => {
  const cookies = parseAuthCookies(req);
  const token = cookies.session_token || req.headers['x-session-token'] || req.headers['authorization']?.replace('Bearer ', '');
  res.json({ ok: true, authenticated: isValidSession(token) });
});

const PUBLIC_PATHS = ['/api/auth/login', '/api/auth/check', '/api/health', '/login.html', '/api/internal/'];

function authMiddleware(req, res, next) {
  if (PUBLIC_PATHS.some(p => req.path.startsWith(p))) return next();
  const cookies = parseAuthCookies(req);
  const token = cookies.session_token || req.headers['x-session-token'] || req.headers['authorization']?.replace('Bearer ', '');
  if (!isValidSession(token)) {
    if (req.path === '/') return res.redirect('/login.html');
    if (req.path.startsWith('/api/')) return res.status(401).json({ ok: false, error: 'Unauthorized' });
  }
  next();
}
app.use(authMiddleware);

// =====================================================================
// MULTI-ACCOUNT SESSIONS — [FIX] 4 accounts, rotation, no collision
// =====================================================================
const MAX_ACCOUNTS = 4;
const sessions = new Map();
let roundRobinIndex = 0;
let accountPickSeq = 0;
// [FIX] per-account lock to prevent collision
const accountLocks = new Map();

function getSession(index = 0) {
  if (index >= MAX_ACCOUNTS) index = index % MAX_ACCOUNTS;
  if (!sessions.has(index)) {
    sessions.set(index, {
      index, cookies: {}, bearerToken: null, loggedIn: false,
      user: null, xsrfToken: null, deviceId: crypto.randomUUID(),
      lastUsed: 0, requestCount: 0
    });
  }
  return sessions.get(index);
}

function isAccountLocked(index) {
  return (accountLocks.get(index) || 0) > 0;
}

async function withAccountLock(index, fn) {
  accountLocks.set(index, (accountLocks.get(index) || 0) + 1);
  try { return await fn(); }
  finally { accountLocks.set(index, Math.max(0, (accountLocks.get(index) || 1) - 1)); }
}

// [FIX] Initialize all 4 account slots
for (let i = 0; i < MAX_ACCOUNTS; i++) getSession(i);

function getActiveAccounts() {
  return Array.from(sessions.entries())
    .filter(([_, s]) => s.loggedIn)
    .map(([i]) => i)
    .sort((a, b) => a - b);
}

// [FIX] Round-robin with lock — no two concurrent requests on same account
function pickLeastUsedAccount(candidates, preferUnlocked = true) {
  const list = Array.isArray(candidates) && candidates.length ? candidates.slice() : [0];
  const pool = (preferUnlocked && list.length > 1) ? (list.filter(i => !isAccountLocked(i)).length ? list.filter(i => !isAccountLocked(i)) : list) : list;
  let best = pool[0];
  let bestScore = Infinity;
  for (const idx of pool) {
    const s = getSession(idx);
    const score = (Number(s.lastUsed) || 0) * 100000 + (Number(s.requestCount) || 0);
    if (score < bestScore) { bestScore = score; best = idx; }
  }
  const bs = getSession(best);
  accountPickSeq = (accountPickSeq + 1) % 100000;
  bs.lastUsed = Date.now() + (accountPickSeq * 0.001);
  bs.requestCount = (Number(bs.requestCount) || 0) + 1;
  return best;
}

function getNextAccount() {
  const active = getActiveAccounts();
  if (!active.length) return 0;
  return pickLeastUsedAccount(active, true);
}

// [FIX] Dedicated account for specific task type
let accountRoles = {};
for (let i = 0; i < MAX_ACCOUNTS; i++) {
  accountRoles[i] = { scan: true, batch: true, metadata: true, repair: true };
}

function getAccountForTask(taskType) {
  const active = getActiveAccounts();
  if (!active.length) return 0;
  if (active.length === 1) return active[0];
  const candidates = active.filter(idx => accountRoles[idx]?.[taskType]);
  if (!candidates.length) return getNextAccount();
  return pickLeastUsedAccount(candidates, true);
}

app.get('/api/account-roles', (req, res) => {
  const roles = {};
  for (let i = 0; i < MAX_ACCOUNTS; i++) {
    roles[i] = accountRoles[i] || { scan: true, batch: true, metadata: true, repair: true };
  }
  res.json({ ok: true, roles });
});

app.post('/api/account-roles', (req, res) => {
  const { roles } = req.body || {};
  if (!roles || typeof roles !== 'object') return res.json({ ok: false, error: 'Invalid roles' });
  for (const [idx, r] of Object.entries(roles)) {
    const i = Number(idx);
    if (i >= 0 && i < MAX_ACCOUNTS && r && typeof r === 'object') {
      accountRoles[i] = {
        scan: r.scan !== false,
        batch: r.batch !== false,
        metadata: r.metadata !== false,
        repair: r.repair !== false
      };
    }
  }
  writeLog('INFO', 'ACCOUNTS', `Roles updated: ${JSON.stringify(accountRoles)}`);
  res.json({ ok: true, roles: accountRoles });
});

app.get('/api/accounts', (req, res) => {
  const accounts = [];
  for (let i = 0; i < MAX_ACCOUNTS; i++) {
    const s = getSession(i);
    accounts.push({
      index: i,
      loggedIn: s.loggedIn,
      user: s.user,
      hasToken: !!s.bearerToken,
      xsrf: !!s.xsrfToken,
      requestCount: s.requestCount,
      lastUsed: s.lastUsed ? new Date(s.lastUsed).toLocaleTimeString('fa-IR') : '-'
    });
  }
  res.json({ ok: true, accounts, activeCount: getActiveAccounts().length, maxAccounts: MAX_ACCOUNTS });
});

app.post('/api/accounts/add', (req, res) => {
  // [FIX] No more adding beyond 4 — they're pre-initialized
  res.json({ ok: true, message: 'اکانت‌ها از قبل آماده‌اند — فقط لاگین کنید' });
});

app.post('/api/accounts/remove', (req, res) => {
  const { index } = req.body || {};
  if (index === undefined || index >= MAX_ACCOUNTS) return res.json({ ok: false, error: 'اکانت پیدا نشد' });
  const s = getSession(index);
  s.loggedIn = false; s.bearerToken = null; s.cookies = {}; s.xsrfToken = null; s.user = null;
  res.json({ ok: true, message: `اکانت ${index} لاگ‌اوت شد` });
});

// =====================================================================
// NETWORK — fetchWithRetry with logging + AbortSignal
// =====================================================================
function jitter(ms) { return ms + Math.random() * ms * 0.5; }

async function fetchWithRetry(url, options = {}, maxRetries = 3) {
  const urlObj = new URL(url);
  const host = urlObj.hostname;

  writeLog('DEBUG', 'NETWORK', `Starting fetch with retry`, { host, maxRetries, url: url.substring(0, 200) });

  // Check cooldown
  if (hostCooldownEnd.has(host)) {
    const cooldownEndTime = hostCooldownEnd.get(host);
    if (Date.now() < cooldownEndTime) {
      const waitMs = cooldownEndTime - Date.now();
      writeLog('WARN', 'NETWORK', `Cooldown active for ${host}, waiting ${waitMs}ms`, { host, waitMs });
      await new Promise(r => setTimeout(r, waitMs));
    }
    // Cooldown elapsed — reset counters
    hostCooldownEnd.delete(host);
    hostRetryCount.delete(host);
  }

  let consecutive429 = hostRetryCount.get(host) || 0;
  let lastRes = null;

  for (let i = 0; i < maxRetries; i++) {
    try {
      const res = await fetch(url, { ...options, signal: AbortSignal.timeout(15000) });

      if (res.status === 429) {
        // Handle 429
        consecutive429 = (hostRetryCount.get(host) || 0) + 1;
        hostRetryCount.set(host, consecutive429);

        // Check cooldown threshold
        if (consecutive429 >= MAX_CONSECUTIVE_429) {
          const cooldownEndTime = Date.now() + COOLDOWN_MS;
          hostCooldownEnd.set(host, cooldownEndTime);
          writeLog('WARN', 'NETWORK', `Cooldown started for ${host} due to ${consecutive429} consecutive 429 responses`, { host, consecutive429, cooldownMs: COOLDOWN_MS });
        }

        // Determine delay
        let delayMs = 0;
        const retryAfter = res.headers.get('Retry-After');
        if (retryAfter) {
          const seconds = parseInt(retryAfter, 10);
          if (!isNaN(seconds)) {
            delayMs = seconds * 1000;
          }
        }
        if (delayMs <= 0) {
          // exponential backoff
          delayMs = Math.pow(2, i) * 1000 + jitter(500);
        }

        writeLog('WARN', 'NETWORK', `429 from ${host}, attempt ${i+1}/${maxRetries}, delay ${delayMs}ms`, { host, attempt: i+1, maxRetries, delay: delayMs, retryAfter });

        await new Promise(r => setTimeout(r, delayMs));
        // After waiting, continue to next iteration (i will increment)
        continue;
      }

      // For other statuses (including 500), treat as retryable
      if (res.status >= 500) {
        lastRes = res;
        writeLog('WARN', 'NETWORK', `Retry ${i+1}/${maxRetries} — ${res.status} — ${url.substring(0, 80)}`, { host, attempt: i+1, maxRetries, status: res.status, url: url.substring(0, 200) });
        await new Promise(r => setTimeout(r, Math.pow(2, i) * 1000 + jitter(500)));
        continue;
      }

      // Success
      writeLog('DEBUG', 'NETWORK', `Fetch success`, { host, status: res.status, url: url.substring(0, 200) });
      return res;
    } catch (e) {
      writeLog('WARN', 'NETWORK', `Fetch error ${i+1}/${maxRetries}: ${e.message}`, { host, attempt: i+1, maxRetries, error: e.message, url: url.substring(0, 200) });
      if (i === maxRetries - 1) throw e;
      await new Promise(r => setTimeout(r, jitter(1000)));
    }
  }

  // If we exhausted retries and still have a lastRes, return it
  if (lastRes) {
    writeLog('WARN', 'NETWORK', `Exhausted retries, returning last response`, { host, status: lastRes.status, url: url.substring(0, 200) });
    return lastRes;
  }
  throw new Error(`fetchWithRetry: ${url} failed after ${maxRetries} retries`);
}

// =====================================================================
// COOKIES / HEADERS
// =====================================================================
function parseCookies(header) {
  const cookies = {};
  if (!header) return cookies;
  const arr = Array.isArray(header) ? header : [header];
  for (const c of arr) {
    const parts = c.split(';')[0].split('=');
    if (parts.length >= 2) {
      const name = parts[0].trim();
      const value = parts.slice(1).join('=').trim();
      if (value && value !== 'deleted' && value !== 'null' && value !== '') cookies[name] = value;
    }
  }
  return cookies;
}

function buildCookieString(accountIndex = 0) {
  const s = getSession(accountIndex);
  return Object.entries(s.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
}

function mergeCookies(header, accountIndex = 0) {
  const s = getSession(accountIndex);
  const fresh = parseCookies(header);
  for (const [k, v] of Object.entries(fresh)) {
    if (v === 'deleted' || v === 'null' || v === '') delete s.cookies[k];
    else s.cookies[k] = v;
  }
  if (s.cookies['XSRF-TOKEN']) {
    try { s.xsrfToken = decodeURIComponent(s.cookies['XSRF-TOKEN']); }
    catch (e) { s.xsrfToken = s.cookies['XSRF-TOKEN']; }
  }
}

function apiHeaders(accountIndex = 0, extra = {}) {
  const s = getSession(accountIndex);
  const h = {
    'User-Agent': UA,
    'Accept-Language': 'en-US,en;q=0.9,fa-IR;q=0.8',
    'Origin': `https://${H}`, 'Referer': `https://${H}/`,
    'Accept': 'application/json, text/plain, */*',
    'X-Requested-With': 'XMLHttpRequest',
    'X-Device-ID': s.deviceId,
    'sec-ch-ua': '"Not=A?Brand";v="99", "Chromium";v="151", "Google Chrome";v="151"',
    'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"Windows"',
    'sec-fetch-dest': 'empty', 'sec-fetch-mode': 'cors', 'sec-fetch-site': 'same-site',
    ...extra
  };
  const cs = buildCookieString(accountIndex);
  if (cs) h['Cookie'] = cs;
  if (s.bearerToken) h['Authorization'] = s.bearerToken;
  if (s.xsrfToken) h['X-XSRF-TOKEN'] = s.xsrfToken;
  return h;
}

async function initSession(accountIndex = 0) {
  const s = getSession(accountIndex);
  try {
    const r = await fetchWithRetry(`${API}/sanctum/csrf-cookie`, {
      headers: { 'User-Agent': UA, 'Accept': 'application/json', 'Origin': `https://${H}`, 'Referer': `https://${H}/` }
    });
    mergeCookies(r.headers.raw()['set-cookie'], accountIndex);
  } catch (e) { writeLog('WARN', 'AUTH', `initSession failed for account ${accountIndex}: ${e.message}`); }
  return !!s.xsrfToken;
}

// =====================================================================
// CONCURRENCY
// =====================================================================
async function asyncPool(poolLimit, array, iteratorFn) {
  const limit = Math.max(1, Number(poolLimit) || 1);
  const executing = new Set();
  for (const item of array) {
    const p = (async () => {
      try { return await iteratorFn(item); }
      catch (e) { return { error: e.message || String(e) }; }
    })();
    executing.add(p);
    const cleanup = () => executing.delete(p);
    p.then(cleanup, cleanup);
    if (executing.size >= limit) await Promise.race(executing);
  }
  await Promise.all(executing);
}

class TaskQueue {
  constructor() { this.items = []; this.waiters = []; this.closed = false; }
  async pop() {
    while (!this.items.length && !this.closed) await new Promise(r => this.waiters.push(r));
    if (!this.items.length && this.closed) return null;
    return this.items.shift();
  }
  push(item) {
    this.items.push(item);
    const waiters = this.waiters.slice();
    this.waiters = [];
    waiters.forEach(r => r());
  }
  close() {
    this.closed = true;
    const waiters = this.waiters.slice();
    this.waiters = [];
    waiters.forEach(r => r());
  }
  get length() { return this.items.length; }
  get empty() { return !this.items.length && !this.waiters.length; }
}

// =====================================================================
// GLOBAL STATES
// =====================================================================
let scanState = { status: 'idle', message: '', programs: new Map() };
let autoBatchState = { status: 'idle', message: '', currentAnime: '', currentEp: '', processed: 0, total: 0, results: [], currentIndex: 0, skipped: 0, concurrency: 4, activeAccounts: 0, verified: 0, retries: 0 };
let repairState = { status: 'idle', message: '', total: 0, processed: 0, fixed: 0, stillBroken: 0, currentAnime: '', currentEp: '', results: [] };
let recoverEpState = { status: 'idle', message: '', total: 0, processed: 0, recovered: 0, failed: 0, current: '' };
let recoverSubState = { status: 'idle', message: '', total: 0, processed: 0, fixed: 0, failed: 0, current: '' };
let homepageScanState = { status: 'idle', message: '', total: 0, processed: 0, added: 0, updated: 0, current: '', sections: {} };
let autoDiscoverState = { enabled: false, intervalMinutes: 30, lastRun: null, nextRun: null, totalDiscovered: 0, currentStatus: 'idle', log: [] };
let queueState = { status: 'idle', message: '', total: 0, processed: 0, success: 0, failed: 0, skipped: 0, keys: 0, verified: 0, currentAnime: '', currentEp: '', startedAt: null, endedAt: null, arcsTotal: 0, arcsProcessed: 0, failedArcs: 0 };
let archiveAutoState = { enabled: false, intervalMinutes: 1440, lastRun: null, nextRun: null };
let archiveAutoTimer = null;
let metaState = { status: 'idle', message: '', total: 0, processed: 0, success: 0, failed: 0, current: '' };
let discoveryTimer = null;

// =====================================================================
// LIBRARY
// =====================================================================
function loadLibrary() {
  try {
    if (fs.existsSync(LIB_PATH)) return JSON.parse(fs.readFileSync(LIB_PATH, 'utf8'));
  } catch (e) {}
  return { anime: {} };
}

function saveLibrary(l) {
  writeJsonAtomic(LIB_PATH, l);
}

let library = loadLibrary();
let vodKeyIndex = new Map();

function rebuildVodIndex() {
  vodKeyIndex.clear();
  for (const anime of Object.values(library.anime || {})) {
    for (const arc of Object.values(anime.arcs || {})) {
      for (const ep of Object.values(arc.episodes || {})) {
        if (ep.vod && Array.isArray(ep.keys) && ep.keys.length) {
          const decrypted = decryptKeysForUse(ep.keys);
          vodKeyIndex.set(ep.vod, decrypted.slice()
            .sort((a, b) => (a.index || 0) - (b.index || 0))
            .map(k => k.hex).filter(Boolean));
        }
      }
    }
  }
}
rebuildVodIndex();

let saveTimeout = null;
function saveLibraryDebounced(l) {
  if (saveTimeout) clearTimeout(saveTimeout);
  saveTimeout = setTimeout(() => {
    saveLibrary(l);
    rebuildVodIndex();
  }, 1000);
}

function flushLibrary() {
  if (saveTimeout) {
    clearTimeout(saveTimeout);
    saveTimeout = null;
  }
  saveLibrary(library);
  rebuildVodIndex();
}

function saveLibraryIncremental(r) {
  const id = r.arcPublicId || 'unknown';
  if (!library.anime[id]) {
    library.anime[id] = { title: pickBetterProgramTitle('', r.programTitle || r.arcTitle || '', r.arcPublicId, r.arcSlug) || 'نامشخص', publicId: r.arcPublicId, arcs: {} };
  }
  const an = library.anime[id];
  an.title = pickBetterProgramTitle(an.title, r.programTitle || r.arcTitle || '', r.arcPublicId, r.arcSlug);
  if (!an.publicId && r.arcPublicId) an.publicId = r.arcPublicId;
  const ak = r.arcSlug || 'default';
  if (!an.arcs[ak]) {
    an.arcs[ak] = { seasonNumber: r.seasonNumber || 1, title: r.arcTitle, year: r.arcYear || null, episodes: {}, episodesCount: r.episodesCount || null };
  }
  const ao = an.arcs[ak];
  if (r.episodesCount && (!ao.episodesCount || r.episodesCount > ao.episodesCount)) ao.episodesCount = r.episodesCount;
  const ek = String(r.number);
  const ex = ao.episodes[ek];
  const rawKeys = r.keys || [];
  const encKeys = encryptKeysInPlace(rawKeys);
  const ep = {
    number: r.number, title: r.title, vod: r.vod, m3u8: r.m3u8,
    poster: r.poster, url: r.url, keys: encKeys,
    keysCount: encKeys.length,
    subtitleFa: r.subtitleFa || '', subtitleEn: r.subtitleEn || '',
    updatedAt: new Date().toISOString(),
    status: encKeys.length >= 2 ? 'complete' : (encKeys.length === 1 ? 'partial' : 'none'),
    verified: r.verified || false, retryCount: r.retryCount || 0
  };
  if (!ex || ep.keysCount >= ex.keysCount) {
    ao.episodes[ek] = ep;
    if (ep.vod && Array.isArray(ep.keys) && ep.keys.length) {
      vodKeyIndex.set(ep.vod, ep.keys.slice()
        .sort((a, b) => (a.index || 0) - (b.index || 0))
        .map(k => k.hex).filter(Boolean));
    }
  }
  saveLibraryDebounced(library);
}

function libraryStats() {
  let a = 0, ar = 0, ep = 0, k = 0, s = 0, c = 0, v = 0;
  for (const x of Object.values(library.anime)) {
    a++;
    for (const y of Object.values(x.arcs)) {
      ar++;
      for (const z of Object.values(y.episodes)) {
        ep++;
        k += (z.keys || []).length;
        if (z.subtitleFa) s++;
        if (z.subtitleEn) s++;
        if ((z.keys || []).length >= 2) c++;
        if (z.verified) v++;
      }
    }
  }
  return { anime: a, arcs: ar, episodes: ep, keys: k, subs: s, complete: c, verified: v };
}

// =====================================================================
// METADATA SYSTEM (SP.json)
// =====================================================================
function loadSP() {
  try {
    if (fs.existsSync(SP_PATH)) return JSON.parse(fs.readFileSync(SP_PATH, 'utf8'));
  } catch (e) {}
  return { version: 1, updatedAt: null, anime: {} };
}

function saveSP(sp) { writeJsonAtomic(SP_PATH, sp); }
let spData = loadSP();

function resetMetadata(animeId) {
  if (animeId) {
    if (spData.anime[animeId]) {
      delete spData.anime[animeId];
      saveSP(spData);
      writeLog('INFO', 'METADATA', `Reset metadata for ${animeId}`);
    }
  } else {
    spData.anime = {};
    spData.updatedAt = new Date().toISOString();
    saveSP(spData);
    writeLog('INFO', 'METADATA', `Full metadata reset — all entries cleared`);
  }
}

function extractDescription(program) {
  if (!program) return '';
  return program.translation?.description || program.description || program.summary || program.overview || program.synopsis || '';
}

function extractCategories(program) {
  if (!program) return [];
  const cats = [];
  if (Array.isArray(program.genres)) {
    program.genres.forEach(g => { const name = typeof g === 'string' ? g : (g?.title || g?.name || g?.slug); if (name && !cats.includes(name)) cats.push(name); });
  }
  if (Array.isArray(program.categories)) {
    program.categories.forEach(c => { const name = typeof c === 'string' ? c : (c?.title || c?.name || c?.slug); if (name && !cats.includes(name)) cats.push(name); });
  }
  if (Array.isArray(program.tags)) {
    program.tags.forEach(t => { const name = typeof t === 'string' ? t : (t?.title || t?.name || t?.slug); if (name && !cats.includes(name)) cats.push(name); });
  }
  if (Array.isArray(program.localized_tags)) {
    program.localized_tags.forEach(t => { const name = t?.translation || t?.name || t?.slug; if (name && !cats.includes(name)) cats.push(name); });
  }
  if (Array.isArray(program.genres_json)) {
    program.genres_json.forEach(g => { if (g && !cats.includes(g)) cats.push(g); });
  }
  if (program.genre && !cats.includes(program.genre)) cats.push(program.genre);
  return cats;
}

function extractPoster(program) {
  if (!program) return '';
  return normPoster(program.poster_url || program.cover_image || program.cover || program.thumbnail || program.image || program.banner_image || '');
}

async function fetchAnimeMetadata(publicId, arcSlug, accountIndex) {
  writeLog('DEBUG', 'METADATA', `Fetching: ${publicId} / ${arcSlug}`);
  try {
    const r = await fetchWithRetry(`${API}/api/watch/programs/${publicId}/arcs/${arcSlug}/page`, { headers: apiHeaders(accountIndex) });
    if (!r || !r.ok) {
      writeLog('WARN', 'METADATA', `API failed for ${publicId}/${arcSlug}: ${r?.status || 'no response'}`);
      return null;
    }
    const data = await r.json();
    const program = data.program || data;
    const meta = {
      description: extractDescription(program),
      categories: extractCategories(program),
      status: program.status || program.airing_status || '',
      year: program.year || program.start_year || program.season_year || null,
      rating: program.rating || program.score || null,
      poster: extractPoster(program)
    };
    return meta;
  } catch (e) {
    writeLog('ERROR', 'METADATA', `Failed for ${publicId}/${arcSlug}: ${e.message}`);
    return null;
  }
}

async function fetchEpisodeSpoiler(publicId, arcSlug, epNumber, accountIndex) {
  try {
    const r = await fetchWithRetry(`${API}/api/watch/programs/${publicId}/arcs/${arcSlug}/episodes/${epNumber}`, { headers: apiHeaders(accountIndex) });
    if (!r || !r.ok) return null;
    const data = await r.json();
    const ep = data.data || data.episode || data;
    return { title: ep.title || '', spoiler: ep.description || ep.summary || ep.overview || ep.spoiler || '' };
  } catch (e) { return null; }
}

async function startMetadataFetch() {
  const active = getActiveAccounts();
  if (!active.length) {
    metaState = { status: 'error', message: 'حداقل یک اکانت لاگین لازم است', total: 0, processed: 0, success: 0, failed: 0, current: '' };
    return;
  }
  const animeIds = Object.keys(library.anime || {});
  metaState = { status: 'running', message: `در حال دریافت متادیتا برای ${animeIds.length} انیمه...`, total: animeIds.length, processed: 0, success: 0, failed: 0, current: '' };
  writeLog('INFO', 'METADATA', `Starting fetch — ${animeIds.length} anime`);
  for (const animeId of animeIds) {
    if (metaState.status !== 'running') break;
    const anime = library.anime[animeId];
    metaState.current = anime.title || animeId;
    const acc = getAccountForTask('metadata');
    const firstArcKey = Object.keys(anime.arcs || {})[0];
    if (!firstArcKey) { metaState.processed++; metaState.failed++; continue; }
    const meta = await fetchAnimeMetadata(animeId, firstArcKey, acc);
    if (meta) {
      if (!spData.anime[animeId]) spData.anime[animeId] = { id: animeId, title: anime.title, episodes: {} };
      spData.anime[animeId].title = anime.title || spData.anime[animeId].title;
      spData.anime[animeId].description = meta.description;
      spData.anime[animeId].categories = meta.categories;
      spData.anime[animeId].status = meta.status;
      spData.anime[animeId].year = meta.year;
      spData.anime[animeId].rating = meta.rating;
      if (meta.poster && !anime.poster) anime.poster = meta.poster;
      for (const [arcKey, arcData] of Object.entries(anime.arcs || {})) {
        for (const [epKey, ep] of Object.entries(arcData.episodes || {})) {
          if (metaState.status !== 'running') break;
          const epId = `${arcKey}:${ep.number || epKey}`;
          if (spData.anime[animeId].episodes[epId]?.spoiler) continue;
          const spoiler = await fetchEpisodeSpoiler(animeId, arcKey, ep.number || epKey, getAccountForTask('metadata'));
          if (spoiler) spData.anime[animeId].episodes[epId] = { title: spoiler.title, spoiler: spoiler.spoiler };
          await new Promise(r => setTimeout(r, jitter(100)));
        }
      }
      metaState.success++;
      writeLog('SUCCESS', 'METADATA', `OK: ${anime.title || animeId} — ${meta.categories.length} cats, ${meta.description ? meta.description.substring(0, 50) + '...' : 'no desc'}`);
    } else { metaState.failed++; writeLog('WARN', 'METADATA', `Failed: ${animeId}`); }
    metaState.processed++;
    if (metaState.processed % 5 === 0) { saveSP(spData); flushLibrary(); }
    await new Promise(r => setTimeout(r, jitter(200)));
  }
  spData.updatedAt = new Date().toISOString();
  saveSP(spData);
  flushLibrary();
  sendWebhook('metadata.complete', { success: metaState.success, failed: metaState.failed, total: metaState.total });
  if (metaState.status === 'running') {
    metaState.status = 'done';
    metaState.message = `✅ متادیتا کامل شد: ${metaState.success} موفق، ${metaState.failed} ناموفق`;
    metaState.current = '';
    writeLog('SUCCESS', 'METADATA', `Fetch complete — ${metaState.success} ok, ${metaState.failed} failed`);
  }
}

app.post('/api/metadata/fetch', (req, res) => {
  if (metaState.status === 'running') return res.json({ ok: false, error: 'در حال اجراست' });
  startMetadataFetch();
  res.json({ ok: true, message: 'دریافت متادیتا شروع شد' });
});
app.post('/api/metadata/stop', (req, res) => { metaState.status = 'stopped'; res.json({ ok: true }); });
app.get('/api/metadata/status', (req, res) => { res.json({ ok: true, ...metaState, spCount: Object.keys(spData.anime || {}).length }); });

app.post('/api/metadata/reset', (req, res) => {
  resetMetadata(null);
  res.json({ ok: true, message: 'متادیتا کامل ریست شد' });
});

app.post('/api/metadata/reset/:animeId', (req, res) => {
  resetMetadata(req.params.animeId);
  res.json({ ok: true, message: `متادیتای ${req.params.animeId} ریست شد` });
});

app.get('/api/metadata/sp', (req, res) => { res.json({ ok: true, sp: spData }); });
app.get('/api/metadata/:animeId', (req, res) => {
  const meta = spData.anime?.[req.params.animeId];
  if (!meta) return res.status(404).json({ ok: false, error: 'Not found' });
  res.json({ ok: true, meta });
});

// =====================================================================
// INTERNAL API — for Unit 2
// =====================================================================
app.get('/api/internal/library', (req, res) => {
  res.json({ ok: true, library, stats: libraryStats(), sp: spData });
});

app.get('/api/internal/poster/:vod', (req, res) => {
  const { vod } = req.params;
  for (const anime of Object.values(library.anime || {})) {
    for (const arc of Object.values(anime.arcs || {})) {
      for (const ep of Object.values(arc.episodes || {})) {
        if (ep.vod === vod && ep.poster) return res.json({ ok: true, poster: ep.poster });
      }
    }
  }
  res.json({ ok: true, poster: '' });
});

app.get('/api/internal/sp', (req, res) => { res.json({ ok: true, sp: spData }); });
let lastWebhookStatus = { success: null, timestamp: null, error: null };

async function sendWebhook(event, data = {}) {
  if (!SYNC_WEBHOOK || !SYNC_SECRET) return;
  const payload = {
    event,
    timestamp: new Date().toISOString(),
    source: 'unit1',
    version: 'v47',
    data
  };
  const headers = {
    'Content-Type': 'application/json',
    'X-Unit1-Secret': SYNC_SECRET,
    'X-Unit1-Version': 'v47'
  };
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await fetchWithRetry(SYNC_WEBHOOK, {
        method: 'POST',
        headers,
        body: JSON.stringify(payload)
      }, 10000);
      if (r.ok) {
        lastWebhookStatus = { success: true, timestamp: new Date().toISOString(), error: null };
        return;
      }
      lastWebhookStatus = { success: false, timestamp: new Date().toISOString(), error: `HTTP ${r.status}` };
    } catch (e) {
      lastWebhookStatus = { success: false, timestamp: new Date().toISOString(), error: e.message };
    }
    if (attempt < 3) await new Promise(r => setTimeout(r, Math.pow(2, attempt) * 1000));
  }
}

app.get('/api/sync/status', (req, res) => {
  res.json({ ok: true, ...lastWebhookStatus, webhook: SYNC_WEBHOOK });
});

// =====================================================================
// LIBRARY ENDPOINTS
// =====================================================================
app.get('/api/library', (req, res) => { res.json({ ok: true, library, stats: libraryStats() }); });

app.post('/api/library/delete-episode', (req, res) => {
  const { animeId, arcKey, epKey } = req.body || {};
  const a = library.anime?.[animeId]?.arcs?.[arcKey];
  if (a && a.episodes[epKey]) {
    const ep = a.episodes[epKey];
    if (ep.vod) vodKeyIndex.delete(ep.vod);
    delete a.episodes[epKey];
    saveLibrary(library);
    rebuildVodIndex();
    writeLog('INFO', 'LIBRARY', `Deleted episode: ${animeId}/${arcKey}/${epKey}`);
  }
  res.json({ ok: true, stats: libraryStats() });
});

app.post('/api/library/delete-anime', (req, res) => {
  const { animeId } = req.body || {};
  if (library.anime[animeId]) {
    delete library.anime[animeId];
    saveLibrary(library);
    rebuildVodIndex();
    writeLog('INFO', 'LIBRARY', `Deleted anime: ${animeId}`);
  }
  res.json({ ok: true, stats: libraryStats() });
});

app.post('/api/library/clear', (req, res) => {
  library = { anime: {} };
  vodKeyIndex.clear();
  saveLibrary(library);
  writeLog('WARN', 'LIBRARY', `Library cleared by user`);
  res.json({ ok: true, message: 'کتابخانه پاک شد', stats: libraryStats() });
});

app.get('/api/library/export', (req, res) => {
  res.setHeader('Content-Disposition', 'attachment; filename="anime-library.json"');
  res.json(library);
});

app.post('/api/library/import', (req, res) => {
  const { data, mode = 'merge' } = req.body || {};
  if (!data || !data.anime) return res.json({ ok: false, error: 'فرمت نامعتبر' });
  let imported = { anime: 0, arcs: 0, episodes: 0, keys: 0 };
  for (const [animeId, animeData] of Object.entries(data.anime)) {
    if (mode === 'replace' && library.anime[animeId]) delete library.anime[animeId];
    if (!library.anime[animeId]) {
      library.anime[animeId] = { title: animeData.title || 'نامشخص', publicId: animeData.publicId || animeId, arcs: {} };
      imported.anime++;
    }
    const an = library.anime[animeId];
    for (const [arcKey, arcData] of Object.entries(animeData.arcs || {})) {
      if (!an.arcs[arcKey]) {
        an.arcs[arcKey] = { seasonNumber: arcData.seasonNumber || 1, title: arcData.title || arcKey, year: arcData.year || null, episodes: {}, episodesCount: arcData.episodesCount || null };
        imported.arcs++;
      }
      const ao = an.arcs[arcKey];
      if (arcData.episodesCount && (!ao.episodesCount || arcData.episodesCount > ao.episodesCount)) ao.episodesCount = arcData.episodesCount;
      for (const [epKey, epData] of Object.entries(arcData.episodes || {})) {
        const existing = ao.episodes[epKey];
        const newKeysCount = (epData.keys || []).length;
        const oldKeysCount = existing ? (existing.keys || []).length : 0;
        if (!existing || newKeysCount >= oldKeysCount) {
          ao.episodes[epKey] = {
            number: epData.number || parseInt(epKey), title: epData.title || `قسمت ${epKey}`,
            vod: epData.vod || '', m3u8: epData.m3u8 || '', poster: epData.poster || '', url: epData.url || '',
            keys: epData.keys || [], keysCount: newKeysCount,
            subtitleFa: epData.subtitleFa || '', subtitleEn: epData.subtitleEn || '',
            updatedAt: epData.updatedAt || new Date().toISOString(),
            status: epData.status || (newKeysCount >= 2 ? 'complete' : (newKeysCount === 1 ? 'partial' : 'none')),
            verified: epData.verified || false, retryCount: epData.retryCount || 0
          };
          imported.episodes++;
          imported.keys += newKeysCount;
        }
      }
    }
  }
  saveLibrary(library);
  rebuildVodIndex();
  writeLog('SUCCESS', 'LIBRARY', `Imported (${mode}) — ${imported.anime} anime, ${imported.episodes} eps`);
  res.json({ ok: true, imported, stats: libraryStats(), message: `✅ وارد شد: ${imported.anime} انیمه، ${imported.arcs} فصل، ${imported.episodes} قسمت، ${imported.keys} کلید` });
});

app.post('/api/library/save', (req, res) => {
  const { results } = req.body || {};
  if (!Array.isArray(results)) return res.json({ ok: false, error: 'Invalid data' });
  for (const r of results) saveLibraryIncremental(r);
  res.json({ ok: true, stats: libraryStats() });
});

// =====================================================================
// LOGIN / STATUS
// =====================================================================
app.post('/api/login', async (req, res) => {
  const { phone_or_email, password, accountIndex = 0 } = req.body || {};
  if (!phone_or_email || !password) return res.json({ ok: false, error: 'لازمه', accountIndex });
  if (accountIndex >= MAX_ACCOUNTS) return res.json({ ok: false, error: `اکانت ${accountIndex} وجود ندارد (حداکثر ${MAX_ACCOUNTS})`, accountIndex });
  const s = getSession(accountIndex);
  s.bearerToken = null; s.cookies = {}; s.xsrfToken = null; s.loggedIn = false;
  await initSession(accountIndex);
  try {
    const r = await fetchWithRetry(`${API}/api/auth/login`, {
      method: 'POST',
      headers: apiHeaders(accountIndex, { 'Content-Type': 'application/json' }),
      body: JSON.stringify({ phone_or_email, password })
    });
    mergeCookies(r.headers.raw()['set-cookie'], accountIndex);
    const text = await r.text();
    if (!r.ok) {
      let err = text.substring(0, 300);
      try { const d = JSON.parse(text); err = Object.values(d.errors || {}).flat().join(' | ') || d.message || err; } catch (e) {}
      writeLog('ERROR', 'AUTH', `Login failed for account ${accountIndex}: ${err}`);
      return res.json({ ok: false, error: `${r.status}: ${err}`, accountIndex });
    }
    let data = null;
    try { data = JSON.parse(text); } catch (e) {}
    let accessToken = null;
    if (data?.token) accessToken = typeof data.token === 'string' ? data.token : (data.token.access_token || data.token.token);
    if (!accessToken && data?.access_token) accessToken = data.access_token;
    if (!accessToken && data?.data?.token?.access_token) accessToken = data.data.token.access_token;
    if (accessToken) s.bearerToken = `Bearer ${accessToken}`;
    const user = data?.user || data?.data?.user || {};
    s.user = user.name || user.email || phone_or_email;
    s.loggedIn = true;
    writeLog('SUCCESS', 'AUTH', `Account ${accountIndex} logged in: ${s.user}`);
    res.json({ ok: true, user: s.user, hasToken: !!s.bearerToken, xsrf: !!s.xsrfToken, accountIndex });
  } catch (e) { writeLog('ERROR', 'AUTH', `Login error: ${e.message}`); res.json({ ok: false, error: e.message, accountIndex }); }
});

app.post('/api/logout-account', (req, res) => {
  const { accountIndex = 0 } = req.body || {};
  const s = getSession(accountIndex);
  s.loggedIn = false; s.bearerToken = null; s.cookies = {}; s.xsrfToken = null; s.user = null;
  res.json({ ok: true, accountIndex });
});

app.get('/api/status', (req, res) => {
  const accounts = [];
  for (let i = 0; i < MAX_ACCOUNTS; i++) {
    const s = getSession(i);
    accounts.push({
      index: i, loggedIn: s.loggedIn, user: s.user,
      hasToken: !!s.bearerToken, xsrf: !!s.xsrfToken,
      requestCount: s.requestCount,
      lastUsed: s.lastUsed ? new Date(s.lastUsed).toLocaleTimeString('fa-IR') : '-'
    });
  }
  res.json({ ok: true, accounts, activeCount: getActiveAccounts().length, maxAccounts: MAX_ACCOUNTS });
});

// =====================================================================
// PARSERS
// =====================================================================
function parseWatchUrl(url) {
  try {
    const u = new URL(url);
    const parts = u.pathname.split('/').filter(Boolean);
    if (parts[0] === 'watch' && parts.length >= 3) {
      return { publicId: parts[1], arcSlug: parts[2], episodeNumber: parts[3] ? parseInt(parts[3]) : null };
    }
  } catch (e) {}
  return null;
}

function extractVodId(data) {
  if (!data) return '';
  if (typeof data === 'string') { const m = data.match(/\/stream\/([a-f0-9-]+)/i); return m ? m[1] : ''; }
  if (typeof data !== 'object') return '';
  const fields = ['episode_poster_url', 'poster_url', 'poster', 'thumbnail', 'thumbnail_url', 'image'];
  for (const f of fields) {
    if (data[f] && typeof data[f] === 'string') { const m = data[f].match(/\/stream\/([a-f0-9-]+)/i); if (m) return m[1]; }
  }
  for (const val of Object.values(data)) {
    if (typeof val === 'string' && val.includes('/stream/')) { const m = val.match(/\/stream\/([a-f0-9-]+)/i); if (m) return m[1]; }
  }
  return '';
}

function extractPlaylist(fullEp, vod) {
  return fullEp.playlist_direct || fullEp.hls_url || fullEp.video_url || fullEp.masterVideoUrl || fullEp.sourceVideoUrl || fullEp.videoUrl || (vod ? `https://vod.anime-ninja.com/stream/${vod}/master.m3u8` : '');
}

function normPoster(u) {
  if (!u) return '';
  if (u.startsWith('//')) return 'https:' + u;
  return u.startsWith('http') ? u : `https://${H}${u}`;
}

function extractNuxt(html) {
  const markers = ['window.NUXT=', 'window.__NUXT__='];
  for (const marker of markers) {
    try {
      const s = html.indexOf(marker);
      if (s < 0) continue;
      const from = s + marker.length;
      const end = html.indexOf('</script>', from);
      if (end < 0) continue;
      const code = html.slice(from, end);
      const sandbox = { window: {} };
      const data = vm.runInNewContext(code, sandbox, { timeout: 8000 });
      const result = data?.data?.[0] || sandbox?.window?.NUXT?.data?.[0] || sandbox?.window?.__NUXT__?.data?.[0] || null;
      if (result) return result;
    } catch (e) {}
  }
  return null;
}

function isWeakProgramTitle(title, pid, slug) {
  const t = String(title || '').trim();
  if (!t) return true;
  if (pid && t === String(pid)) return true;
  if (slug && t === String(slug)) return true;
  if (slug && t.toLowerCase() === String(slug).toLowerCase().replace(/-/g, ' ')) return true;
  if (/^نامشخص$/i.test(t)) return true;
  if (/^[a-zA-Z0-9_-]{1,24}$/.test(t) && !/\s/.test(t)) return true;
  return false;
}

function pickBetterProgramTitle(current, candidate, pid, slug) {
  const c = String(candidate || '').trim();
  if (!c) return String(current || '').trim();
  const cur = String(current || '').trim();
  if (!cur || isWeakProgramTitle(cur, pid, slug)) return c;
  if (isWeakProgramTitle(c, pid, slug)) return cur;
  if (!/[\u0600-\u06FF]/.test(cur) && /[\u0600-\u06FF]/.test(c)) return c;
  if (cur.length < 3 && c.length >= 3) return c;
  return cur;
}

function buildHomepagePrograms(payload, html) {
  const out = new Map();
  const add = (item, section) => {
    const pid = item.public_id || item.program_public_id;
    const slug = item.en_slug || item.slug;
    if (!pid || !slug) return;
    const candidateTitle = String(item.title || item.name || item.fa_title || item.fa_name || '').trim();
    let rec = out.get(pid);
    if (!rec) {
      rec = { publicId: pid, slug, title: candidateTitle || slug, poster: normPoster(item.poster_url || item.cover_image), isVip: !!(item.is_vip || item.has_vip_episode), episodeNumber: item.episode_number || null, sections: [] };
      out.set(pid, rec);
    }
    rec.title = pickBetterProgramTitle(rec.title, candidateTitle, pid, slug);
    if (!rec.slug && slug) rec.slug = slug;
    if (item.is_vip || item.has_vip_episode) rec.isVip = true;
    if (item.episode_number) rec.episodeNumber = item.episode_number;
    if (!rec.poster) rec.poster = normPoster(item.poster_url || item.cover_image);
    if (!rec.sections.includes(section)) rec.sections.push(section);
  };
  if (payload) {
    (payload.trending_programs || []).forEach(i => add(i, 'trending'));
    const his = payload.home_index_sections || {};
    ((his.recent && his.recent.items) || []).forEach(i => add(i, 'new'));
    ((his.fresh && his.fresh.items) || []).forEach(i => add(i, 'fresh'));
    ((his.trending && his.trending.items) || []).forEach(i => add(i, 'popular'));
    ((his.reincarnation && his.reincarnation.items) || []).forEach(i => add(i, 'reincarnation'));
    ((his.school && his.school.items) || []).forEach(i => add(i, 'school'));
  }
  try {
    const marker = html.search(/انیمه‌های وی‌آی‌پی|وی‌آی‌پی/);
    if (marker >= 0) {
      const start = marker;
      const stop = html.indexOf('تناسخ', start);
      const slice = html.slice(start, stop > start ? stop : start + 200000);
      const re = /<a[^>]+href="\/watch\/([a-zA-Z0-9]+)\/([a-zA-Z0-9-]+)"[^>]*>[\s\S]*?<\/a>/gi;
      let m;
      while ((m = re.exec(slice)) !== null) {
        const pid = m[1]; const slug = m[2]; const block = m[0];
        const titleM = block.match(/<small[^>]*>([^<]+)<\/small>/i) || block.match(/title=["']([^"']+)["']/i) || block.match(/alt=["']([^"']+)["']/i);
        const posterM = block.match(/(?:background-image:\s*url\(["']?|src=["'])([^"')]+?)["')]/i);
        const title = titleM ? String(titleM[1]).trim() : '';
        const poster = posterM ? normPoster(posterM[1]) : '';
        let rec = out.get(pid);
        if (!rec) { rec = { publicId: pid, slug, title: title || slug, poster, isVip: true, episodeNumber: null, sections: [] }; out.set(pid, rec); }
        rec.title = pickBetterProgramTitle(rec.title, title, pid, slug);
        rec.isVip = true;
        if (!rec.poster) rec.poster = poster;
        if (!rec.sections.includes('vip')) rec.sections.push('vip');
      }
    }
  } catch (e) {}
  return out;
}

// =====================================================================
// KEY SYSTEM
// =====================================================================
async function simulateProgress(arc, episode, targetSeconds, accountIndex) {
  const duration = 1440;
  const body = { episode_number: episode.number, position: targetSeconds, duration };
  const endpoints = [
    `${API}/api/program-last-watches/sync`,
    `${API}/api/program-last-watches`,
    `${API}/api/program-last-watches/current/${arc.publicId}/${arc.slug}`
  ];
  for (const ep of endpoints) {
    for (const method of ['PUT', 'POST']) {
      try {
        const r = await fetchWithRetry(ep, {
          method,
          headers: apiHeaders(accountIndex, { 'Content-Type': 'application/json' }),
          body: JSON.stringify(body)
        });
        if (r && r.ok) return true;
      } catch (e) {}
    }
  }
  return false;
}

async function getVodKeyTokens(vodId, accountIndex) {
  try {
    const r = await fetchWithRetry(`${API}/api/vod/${vodId}/key-tokens`, { headers: apiHeaders(accountIndex) });
    if (!r || !r.ok) return [];
    const data = await r.json();
    let raw = data.keys || data.data?.keys || data.tokens || [];
    if (!Array.isArray(raw) && typeof raw === 'object') raw = Object.values(raw);
    const list = [];
    if (Array.isArray(raw)) {
      raw.forEach((t, i) => {
        const val = typeof t === 'string' ? t : (t?.token || t?.key);
        if (val) list.push({ index: i, token: val });
      });
    }
    return list;
  } catch (e) { writeLog('ERROR', 'KEY', `getVodKeyTokens failed for ${vodId}: ${e.message}`); return []; }
}

async function tokenToKey(token, accountIndex) {
  try {
    const r = await fetchWithRetry(`${API}/api/vod-key?t=${encodeURIComponent(token)}`, { headers: apiHeaders(accountIndex, { 'Accept': 'application/octet-stream' }) });
    if (!r || !r.ok) return null;
    const buf = Buffer.from(await r.arrayBuffer());
    if (buf.length === 16) return buf;
    if (buf.length === 32 && /^[a-f0-9]{32}$/i.test(buf.toString())) return Buffer.from(buf.toString(), 'hex');
    return null;
  } catch (e) { return null; }
}

async function verifyKeys(vodId, expectedKeys, accountIndex) {
  try {
    const tokens = await getVodKeyTokens(vodId, accountIndex);
    if (tokens.length < expectedKeys.length) return { verified: false, actual: tokens.length, expected: expectedKeys.length };
    const k = await tokenToKey(tokens[0].token, accountIndex);
    if (!k || k.toString('hex') !== expectedKeys[0].hex) return { verified: false, mismatch: true };
    return { verified: true, actual: expectedKeys.length, expected: expectedKeys.length };
  } catch (e) { return { verified: false, error: e.message }; }
}

async function fetchEpisodeKeys(episode, arc, accountIndex, maxRetries = 3) {
  if (!episode.vod) { writeLog('ERROR', 'KEY', `No VOD for episode ${episode.number} of ${arc.publicId}`); return null; }
  writeLog('DEBUG', 'KEY', `Fetching keys for VOD ${episode.vod} (ep ${episode.number}) — ACC${accountIndex}`);
  let retryCount = 0;
  let finalKeys = [];
  let verified = false;
  while (retryCount < maxRetries && !verified) {
    let tokens = await getVodKeyTokens(episode.vod, accountIndex);
    const keys = [];
    for (const t of tokens) {
      const k = await tokenToKey(t.token, accountIndex);
      if (k) keys.push({ index: t.index, hex: k.toString('hex'), token: t.token });
    }
    await simulateProgress(arc, episode, 90, accountIndex);
    await new Promise(r => setTimeout(r, jitter(800)));
    const tokens2 = await getVodKeyTokens(episode.vod, accountIndex);
    if (tokens2.length > tokens.length) {
      for (const t of tokens2) {
        if (!keys.find(k => k.index === t.index)) {
          const k = await tokenToKey(t.token, accountIndex);
          if (k) keys.push({ index: t.index, hex: k.toString('hex'), token: t.token });
        }
      }
    }
    if (!keys.length) {
      retryCount++;
      writeLog('WARN', 'KEY', `No keys extracted (retry ${retryCount}) for ${episode.vod} — ACC${accountIndex}`);
      if (retryCount < maxRetries) { await new Promise(r => setTimeout(r, jitter(2000))); continue; }
      return null;
    }
    const verification = await verifyKeys(episode.vod, keys, accountIndex);
    if (verification.verified) { verified = true; finalKeys = keys; }
    else {
      retryCount++;
      writeLog('WARN', 'KEY', `Verify failed (retry ${retryCount}) for ${episode.vod} — ACC${accountIndex}`);
      if (retryCount < maxRetries) await new Promise(r => setTimeout(r, jitter(2000)));
    }
  }
  if (!finalKeys.length) { writeLog('ERROR', 'KEY', `All retries failed for ${episode.vod}`); return null; }
  writeLog('SUCCESS', 'KEY', `Got ${finalKeys.length} keys for VOD ${episode.vod} (verified: ${verified}) — ACC${accountIndex}`);
  return { keys: finalKeys, endpoint: `${API}/api/vod/${episode.vod}/key-tokens`, verified, retryCount };
}

// =====================================================================
// EPISODES HELPER — [FIX] async + accountIndex + search fallback
// =====================================================================
async function getArcEpisodesForBatch(pid, slug, accountIndex) {
  try {
    // [FIX] Try /episodes/ endpoint first for full episode list
    const episodesEndpoint = `${API}/api/watch/programs/${pid}/arcs/${slug}/episodes`;
    const er = await fetchWithRetry(episodesEndpoint, { headers: apiHeaders(accountIndex) });
    if (er && er.ok) {
      const ed = await er.json();
      const eps = Array.isArray(ed) ? ed : (ed.episodes || ed.data || ed.items || []);
      if (eps.length) {
        writeLog('INFO', 'EPISODES', `Got ${eps.length} episodes from /episodes endpoint for ${pid}/${slug} — ACC${accountIndex}`);
        const episodesCount = ed.episodes_count || ed.total || eps.length;
        return { episodes: await enrichEpisodes(eps, pid, slug, accountIndex), episodesCount };
      }
    }

    // Fallback: /page endpoint
    const pageEndpoint = `${API}/api/watch/programs/${pid}/arcs/${slug}/page`;
    const r = await fetchWithRetry(pageEndpoint, { headers: apiHeaders(accountIndex) });
    if (!r || !r.ok) {
      writeLog('WARN', 'EPISODES', `Failed for ${pid}/${slug}: ${r?.status || 'no response'} — ACC${accountIndex}`);
      // [FIX] If 404, try search to find correct slug
      if (r?.status === 404 || !r) {
        writeLog('DEBUG', 'EPISODES', `Trying search for ${slug} — ACC${accountIndex}`);
        const searchR = await fetchWithRetry(`${API}/api/search?q=${encodeURIComponent(slug)}&per_page=1`, { headers: apiHeaders(accountIndex) });
        if (searchR && searchR.ok) {
          const sd = await searchR.json();
          const items = sd.data || [];
          if (items.length) {
            const item = items[0].program || items[0].anime || items[0].data || items[0];
            const returnedSlug = item.en_slug || item.slug || '';
            const returnedPid = item.public_id || item.program_public_id || pid;
            if (returnedSlug && returnedSlug !== slug) {
              writeLog('INFO', 'EPISODES', `Found different slug: ${returnedSlug} (pid: ${returnedPid})`);
              const r2 = await fetchWithRetry(`${API}/api/watch/programs/${returnedPid}/arcs/${returnedSlug}/page`, { headers: apiHeaders(accountIndex) });
              if (r2 && r2.ok) {
                return await parseEpisodesFromPage(await r2.json(), returnedPid, returnedSlug, accountIndex);
              }
            } else if (returnedPid && returnedPid !== pid) {
              writeLog('INFO', 'EPISODES', `Found different pid: ${returnedPid}`);
              const r2 = await fetchWithRetry(`${API}/api/watch/programs/${returnedPid}/arcs/${slug}/page`, { headers: apiHeaders(accountIndex) });
              if (r2 && r2.ok) {
                return await parseEpisodesFromPage(await r2.json(), returnedPid, slug, accountIndex);
              }
            }
          }
        }
      }
      return { episodes: [], episodesCount: 0 };
    }
    return await parseEpisodesFromPage(await r.json(), pid, slug, accountIndex);
  } catch (e) {
    writeLog('ERROR', 'EPISODES', `getArcEpisodesForBatch error: ${e.message}`);
    return { episodes: [], episodesCount: 0 };
  }
}

async function enrichEpisodes(eps, pid, slug, accountIndex) {
  const out = [];
  const seen = new Set();
  for (const b of eps) {
    const n = b.episode_number || b.number || 0;
    if (!n || seen.has(n)) continue;
    seen.add(n);
    const vod = extractVodId(b);
    out.push({
      number: n,
      title: b.title || `قسمت ${n}`,
      vod,
      episodeId: b.id || '',
      url: `https://${H}/watch/${pid}/${slug}/${n}`,
      m3u8: extractPlaylist(b, vod),
      poster: b.episode_poster_url || b.poster_url || '',
      subtitleFa: b.episode_subtitle_direct_url || b.subtitle_direct_url || '',
      subtitleEn: b.episode_en_subtitle_direct_url || b.en_subtitle_direct_url || ''
    });
  }
  out.sort((a, b) => a.number - b.number);
  return out;
}

async function parseEpisodesFromPage(pd, pid, slug, accountIndex) {
  const program = pd.program || pd;
  const arc = pd.arc || program.arc || program;
  const basic = pd.episodes || arc.episodes || program.episodes || [];
  const episodesCount = arc.episodes_count || program.episodes_count || basic.length || 0;
  const episodes = [];
  const seen = new Set();
  if (Array.isArray(basic)) {
    for (const b of basic) {
      const n = b.episode_number || b.number || 0;
      if (!n || seen.has(n)) continue;
      seen.add(n);
      try {
        const r2 = await fetchWithRetry(`${API}/api/watch/programs/${pid}/arcs/${slug}/episodes/${n}`, { headers: apiHeaders(accountIndex) });
        let f = b;
        if (r2 && r2.ok) { const d = await r2.json(); f = d.data || d.episode || d; }
        const vod = extractVodId(f) || extractVodId(b);
        episodes.push({
          number: n, title: f.title || b.title || `قسمت ${n}`, vod,
          episodeId: f.id || b.id || '', url: `https://${H}/watch/${pid}/${slug}/${n}`,
          m3u8: extractPlaylist(f, vod) || extractPlaylist(b, vod),
          poster: f.episode_poster_url || b.episode_poster_url || '',
          subtitleFa: f.episode_subtitle_direct_url || b.episode_subtitle_direct_url || '',
          subtitleEn: f.episode_en_subtitle_direct_url || b.episode_en_subtitle_direct_url || ''
        });
        await new Promise(r => setTimeout(r, jitter(30)));
      } catch (e) {}
    }
  }
  episodes.sort((a, b) => a.number - b.number);
  return { episodes, episodesCount, program, arc };
}

// =====================================================================
// EPISODES ENDPOINT
// =====================================================================
app.post('/api/arc/episodes', async (req, res) => {
  // [FIX] Use getAccountForTask instead of getNextAccount
  const accountIndex = getAccountForTask('scan');
  const s = getSession(accountIndex);
  if (!s.loggedIn) return res.json({ ok: false, error: `لاگین اکانت ${accountIndex} لازم است` });
  const parsed = parseWatchUrl(req.body?.url);
  if (!parsed) return res.json({ ok: false, error: 'URL معتبر نیست' });
  if (!s.xsrfToken) await initSession(accountIndex);
  const pageEndpoint = `${API}/api/watch/programs/${parsed.publicId}/arcs/${parsed.arcSlug}/page`;
  let pageData = null;
  try {
    const r = await fetchWithRetry(pageEndpoint, { headers: apiHeaders(accountIndex) });
    if (!r) return res.json({ ok: false, error: 'Network error' });
    if (r.status === 401 || r.status === 419) {
      await initSession(accountIndex);
      const r2 = await fetchWithRetry(pageEndpoint, { headers: apiHeaders(accountIndex) });
      if (r2 && r2.ok) pageData = await r2.json();
    } else if (r.ok) {
      pageData = await r.json();
    }
  } catch (e) { return res.json({ ok: false, error: e.message }); }
  if (!pageData) return res.json({ ok: false, error: 'No data' });
  const program = pageData.program || pageData;
  const arc = pageData.arc || program.arc || program;
  const basicEpisodes = pageData.episodes || arc.episodes || program.episodes || [];
  const arcTitle = arc.title || program.title || parsed.arcSlug;
  const results = [];
  const seenEps = new Set();
  if (Array.isArray(basicEpisodes)) {
    for (const basicEp of basicEpisodes) {
      const epNum = basicEp.episode_number || basicEp.number || (results.length + 1);
      if (!epNum || seenEps.has(epNum)) continue;
      seenEps.add(epNum);
      try {
        const epUrl = `${API}/api/watch/programs/${parsed.publicId}/arcs/${parsed.arcSlug}/episodes/${epNum}`;
        const r = await fetchWithRetry(epUrl, { headers: apiHeaders(accountIndex) });
        let fullEp = basicEp;
        if (r && r.ok) { const d = await r.json(); fullEp = d.data || d.episode || d; }
        const vod = extractVodId(fullEp) || extractVodId(basicEp);
        results.push({
          number: epNum, title: fullEp.title || basicEp.title || `قسمت ${epNum}`, vod,
          episodeId: fullEp.id || basicEp.id || '',
          url: `https://${H}/watch/${parsed.publicId}/${parsed.arcSlug}/${epNum}`,
          m3u8: extractPlaylist(fullEp, vod) || extractPlaylist(basicEp, vod),
          poster: fullEp.episode_poster_url || basicEp.episode_poster_url || '',
          subtitleFa: fullEp.episode_subtitle_direct_url || basicEp.episode_subtitle_direct_url || '',
          subtitleEn: fullEp.episode_en_subtitle_direct_url || basicEp.episode_en_subtitle_direct_url || ''
        });
        await new Promise(r => setTimeout(r, jitter(50)));
      } catch (e) {}
    }
  }
  results.sort((a, b) => a.number - b.number);
  if (!results.length) return res.json({ ok: false, error: 'قسمتی پیدا نشد' });
  let allArcs = [];
  // [FIX] reuse already-fetched pageData for arcs — avoid a redundant 3rd page request
  const buildArcs = (arcsList, progTitle) => (Array.isArray(arcsList) && arcsList.length)
    ? arcsList.slice().sort((a, b) => (a.year || 0) - (b.year || 0)).map((a, i) => ({
        index: i, seasonNumber: i + 1, title: a.title || a.name || `فصل ${i + 1}`,
        slug: a.slug || a.en_slug || '', publicId: a.public_id || a.publicId || parsed.publicId,
        year: a.year || null, episodesCount: a.episodes_count || 0, status: a.status || null,
        isCurrent: (a.slug || a.en_slug) === parsed.arcSlug, programTitle: progTitle || ''
      }))
    : [];
  allArcs = buildArcs(pageData.arcs || program.arcs || [], program.title || program.name || '');
  if (!allArcs.length) {
    try {
      const r = await fetchWithRetry(pageEndpoint, { headers: apiHeaders(accountIndex) });
      if (r && r.ok) {
        const d = await r.json();
        const pr = d.program || d;
        allArcs = buildArcs(d.arcs || pr.arcs || [], pr.title || pr.name || '');
      }
    } catch (e) {}
  }
  if (!allArcs.length) {
    allArcs = [{ index: 0, seasonNumber: 1, title: arcTitle, slug: parsed.arcSlug, publicId: parsed.publicId, year: null, episodesCount: results.length, status: null, isCurrent: true, programTitle: program.title || arcTitle }];
  }
  res.json({ ok: true, arc: { title: arcTitle, slug: parsed.arcSlug, publicId: parsed.publicId, status: arc.status }, arcs: allArcs, hasMultipleArcs: allArcs.length > 1, episodes: results, total: results.length, accountIndex });
});

// =====================================================================
// BATCH ENDPOINTS
// =====================================================================
app.post('/api/batch-keys', async (req, res) => {
  const first = getAccountForTask('batch');
  if (!getSession(first).loggedIn) return res.json({ ok: false, error: 'حداقل یک اکانت لاگین لازم است' });
  const { episodes, arc } = req.body || {};
  if (!Array.isArray(episodes)) return res.json({ ok: false, error: 'episodes required' });
  const results = [];
  for (let i = 0; i < episodes.length; i++) {
    const ep = episodes[i];
    const accountIndex = getAccountForTask('batch');
    const s = getSession(accountIndex);
    if (!s.xsrfToken) await initSession(accountIndex);
    const kr = await fetchEpisodeKeys(ep, arc, accountIndex);
    results.push({
      number: ep.number, title: ep.title, vod: ep.vod, m3u8: ep.m3u8, poster: ep.poster, url: ep.url,
      subtitleFa: ep.subtitleFa || '', subtitleEn: ep.subtitleEn || '',
      keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '',
      status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0
    });
    await new Promise(r => setTimeout(r, jitter(200)));
  }
  const success = results.filter(r => r.status === 'ok').length;
  const totalKeys = results.reduce((a, r) => a + r.keysCount, 0);
  const with2 = results.filter(r => r.keysCount >= 2).length;
  const verified = results.filter(r => r.verified).length;
  res.json({ ok: true, arc, total: episodes.length, success, totalKeys, with2Keys: with2, verified, results });
});

app.post('/api/batch-keys-all', async (req, res) => {
  const active = getActiveAccounts();
  if (!active.length) return res.json({ ok: false, error: 'حداقل یک اکانت لاگین لازم است' });
  if (autoBatchState.status === 'running') return res.json({ ok: false, error: 'Auto batch در حال اجراست' });
  const { arcs } = req.body || {};
  if (!Array.isArray(arcs) || !arcs.length) return res.json({ ok: false, error: 'No arcs' });
  const allResults = [];
  const arcsSummary = [];
  let totalEpisodes = 0, totalKeys = 0, with2Keys = 0, verified = 0;
  for (const arc of arcs) {
    if (!arc.slug) continue;
    const accountIndex = getAccountForTask('batch');
    const s = getSession(accountIndex);
    if (!s.xsrfToken) await initSession(accountIndex);
    autoBatchState.currentAnime = `${arc.programTitle || arc.title} - S${arc.seasonNumber} [ACC${accountIndex}]`;
    const arcData = await getArcEpisodesForBatch(arc.publicId, arc.slug, accountIndex);
    const eps = arcData.episodes;
    const arcEpCount = arcData.episodesCount || arc.episodesCount || eps.length;
    const arcResults = [];
    for (const ep of eps) {
      autoBatchState.currentEp = `Episode ${ep.number}`;
      const kr = await fetchEpisodeKeys(ep, arc, getAccountForTask('batch'));
      const result = {
        arcPublicId: arc.publicId, arcSlug: arc.slug, arcTitle: arc.title,
        seasonNumber: arc.seasonNumber, arcYear: arc.year,
        programTitle: arc.programTitle || arc.title, episodesCount: arcEpCount, ...ep,
        keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '',
        status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0
      };
      arcResults.push(result);
      saveLibraryIncremental(result);
      totalEpisodes++; totalKeys += result.keysCount;
      if (result.keysCount >= 2) with2Keys++;
      if (result.verified) verified++;
      await new Promise(r => setTimeout(r, jitter(150)));
    }
    allResults.push(...arcResults);
    arcsSummary.push({ season: arc.seasonNumber, title: arc.title, episodes: eps.length, keys: arcResults.reduce((a, r) => a + r.keysCount, 0) });
  }
  flushLibrary();
  sendWebhook('batch.complete', { arcsSummary, totalArcs: arcs.length, totalEpisodes, totalKeys, with2Keys, verified });
  res.json({ ok: true, arcsSummary, totalArcs: arcs.length, totalEpisodes, totalKeys, with2Keys, verified, results: allResults });
});

app.post('/api/refetch-keys', async (req, res) => {
  const accountIndex = getAccountForTask('batch');
  const s = getSession(accountIndex);
  if (!s.loggedIn) return res.json({ ok: false, error: 'لاگین اکانت لازم است' });
  const { episode, arc } = req.body || {};
  if (!episode || !arc) return res.json({ ok: false, error: 'اطلاعات ناقص' });
  if (!s.xsrfToken) await initSession(accountIndex);
  const kr = await fetchEpisodeKeys(episode, arc, accountIndex);
  res.json({ ok: !!kr, keys: kr?.keys || [], keysCount: kr?.keys.length || 0, verified: kr?.verified || false, retryCount: kr?.retryCount || 0 });
});

app.post('/api/verify-episode', async (req, res) => {
  const { vod, expectedKeys, accountIndex } = req.body || {};
  if (!vod) return res.json({ ok: false, error: 'VOD required' });
  const acc = accountIndex !== undefined ? accountIndex : getAccountForTask('batch');
  const verification = await verifyKeys(vod, expectedKeys || [], acc);
  res.json({ ok: true, ...verification });
});

app.get('/api/debug-keys', async (req, res) => {
  const vod = req.query.vod;
  if (!vod) return res.json({ ok: false, error: 'vod required' });
  const accountIndex = getAccountForTask('batch');
  try {
    const tokens = await getVodKeyTokens(vod, accountIndex);
    const results = [];
    for (const t of tokens) {
      const key = await tokenToKey(t.token, accountIndex);
      results.push({ index: t.index, token: t.token ? t.token.substring(0, 20) + '...' : null, hex: key ? key.toString('hex') : 'FAILED', valid: !!key });
    }
    res.json({ ok: true, vod, totalKeys: tokens.length, keys: results, message: tokens.length > 2 ? `⚠️ این ویدیو ${tokens.length} کلید داره!` : '✓ تعداد کلیدها نرماله' });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// =====================================================================
// SCAN STATE PERSISTENCE
// =====================================================================
function readJsonSafe(p, fallback) {
  try { return fs.existsSync(p) ? JSON.parse(fs.readFileSync(p, 'utf8')) : fallback; } catch (e) { return fallback; }
}

function saveScanCache() {
  try {
    const items = Array.from(scanState.programs.values()).slice(-30000);
    writeJsonAtomic(SCAN_CACHE_PATH, items);
  } catch (e) {}
}

function loadScanCache() {
  try {
    const arr = readJsonSafe(SCAN_CACHE_PATH, []);
    if (Array.isArray(arr) && arr.length) {
      scanState.programs.clear();
      for (const p of arr) { if (p && p.publicId) scanState.programs.set(p.publicId, p); }
      if (scanState.status === 'idle') scanState.message = `کش اسکن: ${arr.length} برنامه بارگذاری شد`;
      writeLog('SUCCESS', 'SCAN', `Cache loaded — ${arr.length} programs`);
    } else {
      writeLog('INFO', 'SCAN', 'No cache file — initialized empty');
    }
  } catch (e) {
    writeLog('ERROR', 'SCAN', `Cache load failed: ${e.message} — initialized empty`);
  }
}
loadScanCache();
setInterval(() => { if (scanState.programs.size > 0) saveScanCache(); }, 60000);

// =====================================================================
// SCAN ENDPOINTS
// =====================================================================
const SCAN_PROGRAM_ROUTES = ['/api/scan-programs', '/api/scan/results', '/api/scan-results', '/api/scanResults', '/api/scan/result'];

function getScanProgramsPayload(req) {
  const query = req.query || {};
  const body = req.body || {};
  let arr = Array.from(scanState.programs.values());
  const q = String(query.q || body.q || '').trim().toLowerCase();
  if (q) {
    arr = arr.filter(p => String(p.title || '').toLowerCase().includes(q) || String(p.publicId || '').toLowerCase().includes(q) || String(p.slug || '').toLowerCase().includes(q));
  }
  const section = String(query.section || body.section || '').trim();
  if (section && section !== 'all') {
    arr = arr.filter(p => { if (section === 'vip') return !!p.isVip || (p.sections || []).includes('vip'); return (p.sections || []).includes(section); });
  }
  arr.sort((a, b) => String(a.title || '').localeCompare(String(b.title || ''), 'en'));
  const total = arr.length;
  let limit = Number(query.limit || body.limit);
  if (!Number.isFinite(limit) || limit <= 0) limit = total;
  limit = Math.min(limit, 50000);
  let offset = Number(query.offset || body.offset);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const items = arr.slice(offset, offset + limit).map(p => ({
    ...p, publicId: p.publicId || '', title: p.title || p.publicId || 'نامشخص',
    slug: p.slug || (Array.isArray(p.allSlugs) ? p.allSlugs[0] : ''), poster: p.poster || '',
    isVip: !!p.isVip, sections: Array.isArray(p.sections) ? p.sections : [],
    allSlugs: Array.isArray(p.allSlugs) ? p.allSlugs : [], arcs: Array.isArray(p.arcs) ? p.arcs : []
  }));
  return { ok: true, total, offset, limit, count: items.length, programs: items, items, results: items, data: items };
}

function scanProgramsHandler(req, res) {
  try { res.json(getScanProgramsPayload(req)); } catch (e) {
    res.status(500).json({ ok: false, error: e.message, total: 0, count: 0, programs: [], items: [], results: [], data: [] });
  }
}
app.get(SCAN_PROGRAM_ROUTES, scanProgramsHandler);
app.post(SCAN_PROGRAM_ROUTES, scanProgramsHandler);

app.get(['/api/scan/status', '/api/scan-status'], (req, res) => {
  res.json({ ok: true, status: scanState.status, message: scanState.message, total: scanState.programs.size, count: scanState.programs.size, progress: scanState.progress || null, homepage: homepageScanState });
});

app.post(['/api/scan-stop', '/api/scan/stop'], (req, res) => {
  if (scanState.status === 'running') { scanState.status = 'stopped'; scanState.message = '⏹ اسکن توسط کاربر متوقف شد.'; }
  if (homepageScanState.status === 'running') { homepageScanState.status = 'stopped'; homepageScanState.message = '⏹ اسکن صفحه اصلی متوقف شد.'; }
  res.json({ ok: true });
});

app.post('/api/scan-sitemap', async (req, res) => {
  if (scanState.status === 'running') return res.json({ ok: false, error: 'Scan already running' });
  startFullScan_Sitemap();
  res.json({ ok: true, message: 'Sitemap scan started' });
});

// =====================================================================
// CATALOG SCAN — /category/all-anime via public search API (content_type=anime)
// =====================================================================
app.post('/api/scan-catalog', async (req, res) => {
  if (scanState.status === 'running') return res.json({ ok: false, error: 'اسکن دیگری در حال اجراست' });
  const { airingOnly = false, autoFetch = false, perPage = 20, maxPages = 1000, concurrency = 0 } = req.body || {};
  runCatalogScan({ perPage, maxPages, airingOnly, autoFetch, concurrency });
  res.json({ ok: true, message: autoFetch ? 'اسکن کاتالوگ + دریافت خودکار کلید شروع شد' : 'اسکن کاتالوگ همه انیمه‌ها شروع شد' });
});

async function runCatalogScan({ perPage = 20, maxPages = 1000, airingOnly = false, autoFetch = false, concurrency = 0 } = {}) {
  scanState.status = 'running';
  scanState.count = 0;
  scanState.progress = { page: 0, count: 0 };
  scanState.message = airingOnly ? '📡 کاتالوگ — فقط در حال پخش...' : '📚 کاتالوگ همه انیمه‌ها...';
  writeLog('INFO', 'SCAN', `Catalog scan start (per_page=${perPage}, airingOnly=${airingOnly}, autoFetch=${autoFetch})`);
  const acc = getActiveAccounts().length ? getAccountForTask('scan') : 0;
  const PP = Math.min(Math.max(Number(perPage) || 20, 1), 24);
  let page = 1, added = 0, updated = 0, emptyStreak = 0, scanned = 0, lastPage = 0;
  while (scanState.status === 'running' && page <= maxPages) {
    let data;
    try {
      const r = await fetchWithRetry(`${API}/api/search?content_type=anime&page=${page}&per_page=${PP}`, { headers: apiHeaders(acc, { 'Accept': 'application/json' }) });
      if (!r || !r.ok) { writeLog('WARN', 'SCAN', `Catalog page ${page} failed: ${r?.status}`); break; }
      data = await r.json();
    } catch (e) { writeLog('ERROR', 'SCAN', `Catalog page ${page} error: ${e.message}`); break; }
    const items = Array.isArray(data.data) ? data.data : [];
    if (!items.length) {
      emptyStreak++;
      if (emptyStreak >= 2 || data?.meta?.has_more === false) break;
      page++; await new Promise(rr => setTimeout(rr, jitter(300))); continue;
    }
    emptyStreak = 0;
    scanned += items.length;
    lastPage = page;
    for (const it of items) {
      if (airingOnly && it.status !== 'RELEASING') continue;
      const pid = it.public_id || it.id;
      const slug = it.en_slug || it.slug || '';
      if (!pid) continue;
      const sections = ['catalog'];
      if (it.status === 'RELEASING') sections.push('releasing');
      else if (it.status === 'FINISHED') sections.push('finished');
      if ((it.trending || 0) >= 100) sections.push('trending');
      if ((it.popularity || 0) >= 50000) sections.push('popular');
      const rec = {
        publicId: pid, slug, title: it.title || it.original_title || pid,
        poster: normPoster(it.cover_image || it.poster_url || ''),
        isVip: false, allSlugs: slug ? [slug] : [], arcs: [],
        status: it.status || null, popularity: it.popularity || 0, trending: it.trending || 0,
        episodesCount: it.episodes ?? null, format: it.format || null, sections
      };
      const ex = scanState.programs.get(pid);
      if (!ex) { scanState.programs.set(pid, rec); added++; }
      else {
        if (!ex.sections) ex.sections = ['catalog'];
        if (!ex.title || ex.title === ex.publicId) ex.title = rec.title;
        if (!ex.poster) ex.poster = rec.poster;
        if (!ex.slug && rec.slug) { ex.slug = rec.slug; ex.allSlugs = rec.allSlugs; }
        if (rec.popularity > (ex.popularity || 0)) ex.popularity = rec.popularity;
        if (rec.trending > (ex.trending || 0)) ex.trending = rec.trending;
        if (!ex.status) ex.status = rec.status;
        if (rec.episodesCount && !ex.episodesCount) ex.episodesCount = rec.episodesCount;
        for (const s of sections) if (!ex.sections.includes(s)) ex.sections.push(s);
        updated++;
      }
    }
    scanState.count = scanState.programs.size;
    scanState.progress = { page, count: scanState.programs.size };
    scanState.message = `📚 کاتالوگ: صفحه ${page} | مجموع ${scanState.programs.size} انیمه (جدید ${added})`;
    if (data?.meta?.has_more === false) break;
    page++;
    await new Promise(rr => setTimeout(rr, jitter(400)));
  }
  scanState.progress = { page: lastPage, count: scanState.programs.size, done: true };
  if (scanState.status === 'running') {
    scanState.status = 'done';
    scanState.message = `✅ اسکن کاتالوگ کامل شد — ${added} جدید، ${updated} بروزرسانی (مجموع: ${scanState.programs.size})`;
    saveScanCache();
    writeLog('SUCCESS', 'SCAN', `Catalog scan done — ${added} added, ${updated} updated, total ${scanState.programs.size}`);
    sendWebhook('scan.catalog.complete', { added, updated, total: scanState.programs.size, airingOnly });
  } else if (scanState.status === 'stopped') {
    scanState.message = `⏹ اسکن کاتالوگ متوقف شد. مجموع: ${scanState.programs.size}`;
    saveScanCache();
  }
  if (autoFetch && scanState.status === 'done') {
    await chainCatalogAutoFetch({ concurrency: Number(concurrency) || 0 });
  }
}

// =====================================================================
// CATEGORY HTML SCAN — watch.anime-ninja.org/category/all-anime (infinite scroll)
// =====================================================================
app.post('/api/scan-category', async (req, res) => {
  if (scanState.status === 'running') return res.json({ ok: false, error: 'اسکن دیگری در حال اجراست' });
  const { maxPages = 100, delayMs = 800 } = req.body || {};
  runCategoryScan({ maxPages, delayMs });
  res.json({ ok: true, message: 'اسکن دسته‌بندی همه انیمه‌ها (صفحه وب) شروع شد' });
});

async function runCategoryScan({ maxPages = 100, delayMs = 800 } = {}) {
  scanState.status = 'running';
  scanState.count = 0;
  scanState.progress = { page: 0, count: 0 };
  scanState.message = '🌐 اسکن صفحه دسته‌بندی همه انیمه‌ها...';
  writeLog('INFO', 'SCAN', `Category HTML scan start (maxPages=${maxPages}, delayMs=${delayMs})`);

  const BASE = 'https://watch.anime-ninja.org/category/all-anime';
  let page = 1, added = 0, emptyStreak = 0, scanned = 0;

  while (scanState.status === 'running' && page <= maxPages) {
    const url = page === 1 ? BASE : `${BASE}?page=${page}`;
    let html;
    try {
      const r = await fetchT(url, { headers: { 'Accept': 'text/html', 'User-Agent': UA } }, 20000);
      if (!r || !r.ok) { writeLog('WARN', 'SCAN', `Category page ${page} failed: ${r?.status}`); break; }
      html = await r.text();
    } catch (e) { writeLog('ERROR', 'SCAN', `Category page ${page} error: ${e.message}`); break; }

    // Extract anime cards from HTML using regex (no cheerio/jsdom available)
    const cardRegex = /<a[^>]+href=["']([^"']*\/watch\/([^"']+))["'][^>]*>([\s\S]*?)<\/a>/gi;
    const items = [];
    let m;
    while ((m = cardRegex.exec(html)) !== null) {
      const href = m[1];
      const slug = m[2];
      const inner = m[3];
      const titleMatch = inner.match(/<h[1-6][^>]*>([\s\S]*?)<\/h[1-6]>|title=["']([^"']+)["']|alt=["']([^"']+)["']/i);
      const title = titleMatch ? (titleMatch[1] || titleMatch[2] || titleMatch[3] || slug) : slug;
      const cleanTitle = title.replace(/<[^>]+>/g, '').replace(/\s+/g, ' ').trim() || slug;
      const posterMatch = inner.match(/src=["']([^"']+)["']/);
      const poster = posterMatch ? posterMatch[1] : '';
      items.push({ slug, title: cleanTitle, poster, href });
    }

    if (!items.length) {
      emptyStreak++;
      if (emptyStreak >= 2) break;
      page++; await new Promise(rr => setTimeout(rr, delayMs)); continue;
    }
    emptyStreak = 0;
    scanned += items.length;

    for (const it of items) {
      const pid = `cat-${it.slug}`;
      const sections = ['category', 'all-anime'];
      const rec = {
        publicId: pid, slug: it.slug, title: it.title, poster: normPoster(it.poster || ''),
        isVip: false, allSlugs: [it.slug], arcs: [], status: null, popularity: 0, trending: 0,
        episodesCount: null, format: null, sections
      };
      const ex = scanState.programs.get(pid);
      if (!ex) { scanState.programs.set(pid, rec); added++; }
      else {
        if (!ex.sections) ex.sections = ['category'];
        if (!ex.title || ex.title === ex.publicId) ex.title = rec.title;
        if (!ex.poster && rec.poster) ex.poster = rec.poster;
        if (!ex.slug) { ex.slug = rec.slug; ex.allSlugs = rec.allSlugs; }
        for (const s of sections) if (!ex.sections.includes(s)) ex.sections.push(s);
        updated = (updated || 0) + 1;
      }
    }

    scanState.count = scanState.programs.size;
    scanState.progress = { page, count: scanState.programs.size };
    scanState.message = `🌐 دسته‌بندی: صفحه ${page} | مجموع ${scanState.programs.size} انیمه (جدید ${added})`;

    const hasNext = /next|page=(\d+)|ر_after|load-more|show-more/i.test(html);
    if (!hasNext) break;
    page++;
    await new Promise(rr => setTimeout(rr, delayMs));
  }

  scanState.progress = { page: Math.max(1, page - 1), count: scanState.programs.size, done: true };
  if (scanState.status === 'running') {
    scanState.status = 'done';
    scanState.message = `✅ اسکن دسته‌بندی کامل شد — ${added} جدید،${updated || 0} بروزرسانی (مجموع: ${scanState.programs.size})`;
    saveScanCache();
    writeLog('SUCCESS', 'SCAN', `Category scan done — ${added} added, ${updated || 0} updated, total ${scanState.programs.size}`);
    sendWebhook('scan.category.complete', { added, updated: updated || 0, total: scanState.programs.size });
  } else if (scanState.status === 'stopped') {
    scanState.message = `⏹ اسکن دسته‌بندی متوقف شد. مجموع: ${scanState.programs.size}`;
    saveScanCache();
  }
}

// Scan → automatic key fetch (no manual button). Chains auto-batch discovery + processing over the whole scanned cache.
async function chainCatalogAutoFetch({ concurrency = 0 } = {}) {
  const active = getActiveAccounts();
  if (!active.length) {
    autoBatchState.status = 'error';
    autoBatchState.message = 'دریافت خودکار ناموفق — حداقل یک اکانت لاگین لازم است (برای گرفتن کلید)';
    writeLog('WARN', 'SCAN', 'Chained auto-fetch skipped: no logged-in account');
    return;
  }
  if (!scanState.programs.size) { autoBatchState.status = 'error'; autoBatchState.message = 'کاتالوگ خالی است'; return; }
  if (concurrency) autoBatchState.concurrency = Math.max(1, Math.min(20, concurrency));
  writeLog('INFO', 'SCAN', `Chained auto-fetch over ${scanState.programs.size} programs`);
  await discoverAutoBatchArcs(false);
  if (autoBatchState.status !== 'ready') return;
  await processAutoBatchTasks({ concurrency: concurrency || undefined, fetchKeys: true, save: true });
  writeLog('SUCCESS', 'SCAN', `Chained auto-fetch done — verified ${autoBatchState.verified}, processed ${autoBatchState.processed}`);
}

// [NEW] Clear scan cache
app.post('/api/scan/clear', (req, res) => {
  scanState.programs.clear();
  scanState.message = 'کش اسکن پاک شد';
  saveScanCache();
  writeLog('WARN', 'SCAN', `Scan cache cleared by user`);
  res.json({ ok: true, message: 'کش اسکن پاک شد' });
});

app.get('/api/sitemap-info', async (req, res) => {
  try {
    const sitemapUrl = await discoverSitemapUrl();
    const allUrls = await fetchAllSitemapUrls(sitemapUrl);
    const uniquePids = new Set();
    for (const url of allUrls) { const m = url.match(/\/watch\/([a-zA-Z0-9]+)\//); if (m) uniquePids.add(m[1]); }
    res.json({ ok: true, sitemapUrl, totalUrls: allUrls.length, uniquePrograms: uniquePids.size, sampleUrls: allUrls.slice(0, 10) });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// =====================================================================
// SITEMAP SCAN — [FIX] resolve names via API
// =====================================================================
const SITEMAP_URL = `https://${D.WWW}/a7f3d9c2e8b6415f-arcs.xml`;
const ROBOTS_URL = `https://${D.WWW}/robots.txt`;

async function discoverSitemapUrl() {
  const tryUrls = [ROBOTS_URL, `https://${D.WWW}/sitemap.xml`, `https://${D.WWW}/sitemap_index.xml`, `https://${D.WWW}/a7f3d9c2e8b6415f.xml`];
  for (const url of tryUrls) {
    try {
      const res = await fetch(url, { headers: { 'User-Agent': UA } });
      if (!res.ok) continue;
      const body = await res.text();
      if (url === ROBOTS_URL) { const smMatch = body.match(/Sitemap:\s*(\S+)/i); if (smMatch) return smMatch[1]; continue; }
      if (body.includes('<sitemapindex') || body.includes('sitemapindex')) {
        const locs = [...body.matchAll(/<loc>\s*(.*?)\s*<\/loc>/gi)].map(m => m[1]);
        const arcSm = locs.find(l => l.includes('arcs'));
        if (arcSm) return arcSm;
        if (locs.length) return locs[0];
      }
      if (body.includes('/watch/')) return url;
    } catch (e) {}
  }
  return SITEMAP_URL;
}

async function fetchAllSitemapUrls(sitemapUrl) {
  const allUrls = [];
  const visited = new Set();
  async function fetchSitemap(url) {
    if (visited.has(url)) return;
    visited.add(url);
    let res;
    try { res = await fetch(url, { headers: { 'User-Agent': UA } }); if (!res.ok) return; } catch (e) { return; }
    const body = await res.text();
    if (body.includes('<sitemapindex') || (body.includes('</sitemap>') && body.includes('<sitemap>'))) {
      const subUrls = [...body.matchAll(/<loc>\s*(.*?)\s*<\/loc>/gi)].map(m => m[1]);
      for (const sub of subUrls) await fetchSitemap(sub);
      return;
    }
    const locs = [...body.matchAll(/<loc>\s*(.*?)\s*<\/loc>/gi)].map(m => m[1]);
    for (const loc of locs) { if (loc.includes('/watch/') || loc.includes('/program/')) allUrls.push(loc); }
  }
  await fetchSitemap(sitemapUrl);
  return allUrls;
}

// [FIX] New function: resolve program name when sitemap only has ID
async function resolveProgramInfo(publicId, slug, accountIndex) {
  const normalizeCandidate = (item) => {
    const t = item?.program || item?.anime || item?.data || item || {};
    return {
      publicId: t.public_id || t.program_public_id || t.id || '',
      slug: t.en_slug || t.slug || '',
      title: String(t.title || t.name || t.fa_title || t.fa_name || '').trim(),
      poster: normPoster(t.poster_url || t.cover_image || t.thumbnail || '')
    };
  };
  const matchesCandidate = (c) => {
    if (!c) return false;
    if (publicId && c.publicId && String(c.publicId) === String(publicId)) return true;
    if (slug && c.slug && String(c.slug).toLowerCase() === String(slug).toLowerCase()) return true;
    return false;
  };

  // Try 1: Direct API call with pid + slug
  if (slug) {
    try {
      const r = await fetchWithRetry(`${API}/api/watch/programs/${publicId}/arcs/${slug}/page`, { headers: apiHeaders(accountIndex) });
      if (r && r.ok) {
        const data = await r.json();
        const program = data.program || data;
        const arc = data.arc || program.arc || {};
        const c = normalizeCandidate(program);
        const title = pickBetterProgramTitle('', c.title || arc.title || program.title || program.name || '', publicId, slug);
        const poster = c.poster || normPoster(program.poster_url || program.cover_image || arc.poster_url || '');
        if (title || poster) {
          writeLog('DEBUG', 'SCAN', `Resolved ${publicId} via direct API: ${title || slug}`);
          return { title: title || slug, poster, arcs: data.arcs || program.arcs || [] };
        }
      }
    } catch (e) {}
  }

  // Try 2: Search by slug (validate match)
  if (slug) {
    try {
      const r = await fetchWithRetry(`${API}/api/search?q=${encodeURIComponent(slug)}&per_page=5`, { headers: apiHeaders(accountIndex) });
      if (r && r.ok) {
        const data = await r.json();
        const items = Array.isArray(data?.data) ? data.data : (Array.isArray(data) ? data : []);
        const candidates = items.map(normalizeCandidate).filter(c => c.title || c.poster);
        const match = candidates.find(matchesCandidate) || (candidates.length === 1 ? candidates[0] : null);
        if (match && (match.title || match.poster)) {
          const title = pickBetterProgramTitle('', match.title, publicId, slug);
          writeLog('DEBUG', 'SCAN', `Resolved ${publicId} via search: ${title || slug}`);
          return { title: title || slug, poster: match.poster || '', arcs: [] };
        }
      }
    } catch (e) {}
  }

  // Try 3: Search by publicId (validate match)
  try {
    const r = await fetchWithRetry(`${API}/api/search?q=${encodeURIComponent(publicId)}&per_page=5`, { headers: apiHeaders(accountIndex) });
    if (r && r.ok) {
      const data = await r.json();
      const items = Array.isArray(data?.data) ? data.data : (Array.isArray(data) ? data : []);
      const candidates = items.map(normalizeCandidate).filter(c => c.title || c.poster);
      const match = candidates.find(matchesCandidate) || (candidates.length === 1 ? candidates[0] : null);
      if (match && (match.title || match.poster)) {
        const title = pickBetterProgramTitle('', match.title, publicId, slug);
        writeLog('DEBUG', 'SCAN', `Resolved ${publicId} via pid search: ${title || slug}`);
        return { title: title || slug, poster: match.poster || '', arcs: [] };
      }
    }
  } catch (e) {}

  // Fallback: Convert slug to readable title
  if (slug) {
    const title = slug.split('-').filter(Boolean).map(w => w.charAt(0).toUpperCase() + w.slice(1)).join(' ');
    writeLog('DEBUG', 'SCAN', `Fallback title for ${publicId}: ${title}`);
    return { title: title || String(publicId), poster: '', arcs: [] };
  }

  return { title: String(publicId), poster: '', arcs: [] };
}

async function startFullScan_Sitemap() {
  scanState.status = 'running';
  scanState.programs.clear();
  scanState.message = '🔍 کشف sitemap...';
  writeLog('INFO', 'SCAN', 'Starting sitemap scan');
  const active = getActiveAccounts();
  if (!active.length) { scanState.status = 'error'; scanState.message = 'حداقل یک اکانت لاگین لازم است'; return; }
  const sitemapUrl = await discoverSitemapUrl();
  scanState.message = `🔍 دریافت sitemap از ${sitemapUrl}...`;
  const allUrls = await fetchAllSitemapUrls(sitemapUrl);
  if (!allUrls.length) { scanState.status = 'error'; scanState.message = '❌ هیچ URLای از sitemap دریافت نشد'; return; }
  writeLog('INFO', 'SCAN', `Sitemap: ${allUrls.length} URLs`);
  const programMap = new Map();
  for (const url of allUrls) {
    try {
      const u = new URL(url);
      const parts = u.pathname.split('/').filter(Boolean);
      if (parts[0] === 'watch' && parts.length >= 2) {
        const publicId = parts[1];
        const slug = parts.length >= 3 ? parts[2] : null;
        if (!programMap.has(publicId)) programMap.set(publicId, { publicId, slugs: new Set(), firstSlug: slug || '', urls: [] });
        const entry = programMap.get(publicId);
        if (slug) entry.slugs.add(slug);
        entry.urls.push(url);
      } else if (parts[0] === 'program' && parts.length >= 2) {
        const slug = parts[1];
        const programData = await getProgramInfoFromApi(slug, getAccountForTask('scan'));
        if (programData && programData.publicId) {
          if (!programMap.has(programData.publicId)) programMap.set(programData.publicId, { publicId: programData.publicId, slugs: new Set(), firstSlug: slug, title: programData.title, poster: programData.poster, urls: [] });
          const entry = programMap.get(programData.publicId);
          entry.slugs.add(slug);
          entry.urls.push(url);
        }
      }
    } catch (e) {}
  }
  scanState.message = `🎯 ${programMap.size} انیمه منحصربه‌فرد از sitemap`;
  writeLog('INFO', 'SCAN', `${programMap.size} unique programs from sitemap`);
  const programs = Array.from(programMap.values());
  const batchSize = 50;
  let fetched = 0;
  let resolvedCount = 0;
  for (let i = 0; i < programs.length; i += batchSize) {
    if (scanState.status !== 'running') break;
    const batch = programs.slice(i, i + batchSize);
    await asyncPool(5, batch, async (prog) => {
      if (scanState.status !== 'running') return;
      const acc = getAccountForTask('scan');
      try {
        const slug = prog.firstSlug || Array.from(prog.slugs)[0];
        // [FIX] Use new resolveProgramInfo function
        const info = await resolveProgramInfo(prog.publicId, slug, acc);
        if (info.title) prog.title = info.title;
        if (info.poster) prog.poster = info.poster;
        if (info.arcs && info.arcs.length) {
          prog.arcs = info.arcs.map((a, idx) => ({ seasonNumber: idx + 1, title: a.title || a.name || slug, slug: a.slug || a.en_slug || slug, year: a.year || null, episodesCount: a.episodes_count || 0 }));
        }
        if (info.title && info.title !== prog.publicId) resolvedCount++;
        fetched++;
        if (fetched % 100 === 0) {
          scanState.message = `📥 دریافت اطلاعات: ${fetched}/${programs.length} | ${resolvedCount} نام‌گذاری شده`;
          writeLog('INFO', 'SCAN', `Progress: ${fetched}/${programs.length} — ${resolvedCount} resolved`);
        }
      } catch (e) { writeLog('WARN', 'SCAN', `Info fetch failed for ${prog.publicId}: ${e.message}`); }
    });
  }
  let added = 0;
  for (const prog of programMap.values()) {
    const slug = prog.firstSlug || Array.from(prog.slugs)[0] || '';
    if (!scanState.programs.has(prog.publicId)) {
      scanState.programs.set(prog.publicId, {
        publicId: prog.publicId,
        title: pickBetterProgramTitle('', prog.title, prog.publicId, slug) || prog.publicId,
        slug,
        poster: prog.poster || '',
        isVip: false,
        allSlugs: Array.from(prog.slugs),
        arcs: prog.arcs || [],
        sections: ['sitemap']
      });
      added++;
    } else {
      const ex = scanState.programs.get(prog.publicId);
      ex.title = pickBetterProgramTitle(ex.title, prog.title, prog.publicId, slug || ex.slug);
      if (!ex.slug && slug) ex.slug = slug;
      if (prog.poster && !ex.poster) ex.poster = prog.poster;
      ex.sections = [...new Set([...(ex.sections || []), 'sitemap'])];
      if (Array.isArray(prog.arcs) && prog.arcs.length && (!Array.isArray(ex.arcs) || !ex.arcs.length)) ex.arcs = prog.arcs;
      if (Array.isArray(prog.allSlugs)) ex.allSlugs = [...new Set([...(ex.allSlugs || []), ...prog.allSlugs])];
    }
  }
  if (scanState.status === 'running') {
    scanState.status = 'done';
    scanState.message = `✅ اسکن کامل شد! ${added} انیمه از sitemap (مجموع: ${scanState.programs.size})`;
    saveScanCache();
    writeLog('SUCCESS', 'SCAN', `Sitemap scan done — ${added} added, ${resolvedCount} resolved, total: ${scanState.programs.size}`);
    sendWebhook('scan.sitemap.complete', { added, resolvedCount, total: scanState.programs.size });
  } else if (scanState.status === 'stopped') scanState.message = `⏹ اسکن متوقف شد. ${added} انیمه اضافه شد.`;
}

async function getProgramInfoFromApi(slug, accountIndex) {
  try {
    const r = await fetchWithRetry(`${API}/api/search?q=${encodeURIComponent(slug)}&per_page=1`, { headers: apiHeaders(accountIndex) });
    if (r && r.ok) {
      const data = await r.json();
      const items = data.data || [];
      if (items.length) {
        const item = items[0];
        const t = item.program || item.anime || item.data || item;
        const pid = t.public_id || t.program_public_id || t.id;
        if (pid) {
          const returnedSlug = t.en_slug || t.slug || '';
          if (returnedSlug && returnedSlug !== slug) return null;
          return { publicId: pid, title: t.title || t.name || slug, poster: normPoster(t.poster_url || t.cover_image || '') };
        }
      }
    }
  } catch (e) {}
  return null;
}

async function getProgramInfoFromProgramPage(publicId, slug, accountIndex) {
  const info = await resolveProgramInfo(publicId, slug, accountIndex);
  return { title: info.title, poster: info.poster };
}

// =====================================================================
// HOMEPAGE SCAN
// =====================================================================
async function runHomepageScan(section) {
  homepageScanState = { status: 'running', message: 'دریافت صفحه اصلی...', total: 0, processed: 0, added: 0, updated: 0, current: '', sections: {} };
  const acc = getAccountForTask('scan');
  try {
    const res = await fetchWithRetry(`https://${H}/`, { headers: apiHeaders(acc) });
    if (!res || !res.ok) throw new Error(`HTTP ${res?.status}`);
    const html = await res.text();
    const payload = extractNuxt(html);
    const programs = buildHomepagePrograms(payload, html);
    const summary = {};
    for (const p of programs.values()) { for (const s of p.sections) summary[s] = (summary[s] || 0) + 1; }
    homepageScanState.sections = summary;
    let items = Array.from(programs.values());
    if (section && section !== 'all') {
      items = items.filter(p => section === 'vip' ? (p.isVip || p.sections.includes('vip')) : p.sections.includes(section));
    }
    homepageScanState.total = items.length;
    for (const p of items) {
      if (homepageScanState.status !== 'running') break;
      homepageScanState.current = p.title;
      const ex = scanState.programs.get(p.publicId);
      if (ex) {
        ex.sections = [...new Set([...(ex.sections || []), ...(p.sections || [])])];
        if (p.isVip) ex.isVip = true;
        if (p.poster && !ex.poster) ex.poster = p.poster;
        if (p.episodeNumber) ex.episodeNumber = p.episodeNumber;
        if (p.slug && !ex.slug) ex.slug = p.slug;
        ex.title = pickBetterProgramTitle(ex.title, p.title, p.publicId, p.slug || ex.slug);
        homepageScanState.updated++;
      } else {
        p.title = pickBetterProgramTitle(p.title, p.title, p.publicId, p.slug);
        scanState.programs.set(p.publicId, p);
        homepageScanState.added++;
      }
      homepageScanState.processed++;
    }
    if (homepageScanState.status === 'running') {
      homepageScanState.status = 'done';
      homepageScanState.message = `✅ ${homepageScanState.total} آیتم | ➕ ${homepageScanState.added} جدید | 🔄 ${homepageScanState.updated} موجود`;
      homepageScanState.current = '';
      writeLog('SUCCESS', 'SCAN', `Homepage scan done — ${homepageScanState.total} items, ${homepageScanState.added} new`);
      sendWebhook('scan.homepage.complete', { total: homepageScanState.total, added: homepageScanState.added, updated: homepageScanState.updated });
    }
  } catch (e) {
    homepageScanState.status = 'error';
    homepageScanState.message = `Error: ${e.message}`;
    writeLog('ERROR', 'SCAN', `Homepage scan failed: ${e.message}`);
  }
}

app.post('/api/homepage-scan-start', (req, res) => {
  if (homepageScanState.status === 'running') return res.json({ ok: false, error: 'Already running' });
  runHomepageScan(req.body?.section || 'all');
  res.json({ ok: true });
});
app.post('/api/homepage-scan-stop', (req, res) => { homepageScanState.status = 'stopped'; res.json({ ok: true }); });
app.get('/api/homepage-scan-status', (req, res) => { res.json(homepageScanState); });

app.get('/api/program-poster', async (req, res) => {
  const { publicId, slug } = req.query;
  if (!publicId || !slug) return res.json({ ok: false, poster: '', title: '' });
  const acc = getAccountForTask('scan');
  try {
    const r = await fetchWithRetry(`${API}/api/watch/programs/${publicId}/arcs/${slug}/page`, { headers: apiHeaders(acc) });
    if (!r || !r.ok) return res.json({ ok: false, poster: '', title: '' });
    const pd = await r.json();
    const program = pd.program || pd;
    const arc = pd.arc || program.arc || program;
    res.json({ ok: true, poster: normPoster(program.poster_url || program.cover_image || arc.poster_url || ''), title: program.title || program.name || arc.title || '' });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

// =====================================================================
// AUTO BATCH
// =====================================================================

async function discoverAutoBatchArcs(resume) {
  if (!scanState.programs.size) { autoBatchState.status = 'error'; autoBatchState.message = 'Scan first!'; return; }
  const active = getActiveAccounts();
  if (!active.length) { autoBatchState.status = 'error'; autoBatchState.message = 'Login required'; return; }
  const programs = Array.from(scanState.programs.values());
  if (resume && (autoBatchState.currentIndex >= programs.length || autoBatchState.currentIndex < 0)) resume = false;
  autoBatchState.status = 'discovering';
  autoBatchState.total = programs.length;
  autoBatchState.activeAccounts = active.length;
  if (!resume) { autoBatchState.results = []; autoBatchState.processed = 0; autoBatchState.skipped = 0; autoBatchState.currentIndex = 0; }
  const pending = programs.slice(autoBatchState.currentIndex);
  let atomicIdx = autoBatchState.currentIndex;
  const discoverAnime = async (prog) => {
    const i = atomicIdx++;
    if (autoBatchState.status !== 'discovering') return;
    const acc = getAccountForTask('batch');
    autoBatchState.currentAnime = `(${i + 1}/${programs.length}) ${prog.title} [ACC${acc}]`;
    try {
      let arcSlug = prog.slug;
      if (!arcSlug && prog.path) { const p = prog.path.split('/').filter(Boolean); if (p.length >= 3 && p[0] === 'watch') arcSlug = p[2]; }
      if (!arcSlug) return;
      const r = await fetchWithRetry(`${API}/api/watch/programs/${prog.publicId}/arcs/${arcSlug}/page`, { headers: apiHeaders(acc) });
      if (!r || !r.ok) return;
      const pd = await r.json();
      const pr = pd.program || pd;
      const arcs = pd.arcs || pr.arcs || [];
      let allArcs = [];
      if (Array.isArray(arcs) && arcs.length) {
        allArcs = arcs.sort((a, b) => (a.year || 0) - (b.year || 0)).map((a, idx) => ({
          seasonNumber: idx + 1, title: a.title || a.name || `S${idx + 1}`, slug: a.slug || a.en_slug || '',
          publicId: a.public_id || a.publicId || prog.publicId, year: a.year || null,
          programTitle: pr.title || prog.title, episodesCount: a.episodes_count || 0
        }));
      } else {
        allArcs = [{ seasonNumber: 1, title: prog.title, slug: arcSlug, publicId: prog.publicId, year: null, programTitle: prog.title, episodesCount: 0 }];
      }
      for (const arcInfo of allArcs) {
        if (autoBatchState.status !== 'discovering') break;
        autoBatchState.currentAnime = `(${i + 1}/${programs.length}) ${prog.title} - S${arcInfo.seasonNumber} [ACC${acc}]`;
        const arcData = await getArcEpisodesForBatch(arcInfo.publicId, arcInfo.slug, acc);
        const eps = arcData.episodes || [];
        if (arcData.episodesCount > arcInfo.episodesCount) arcInfo.episodesCount = arcData.episodesCount;
        for (const ep of eps) {
          autoBatchState.results.push({
            arcPublicId: arcInfo.publicId, arcSlug: arcInfo.slug, arcTitle: arcInfo.title,
            seasonNumber: arcInfo.seasonNumber, arcYear: arcInfo.year,
            programTitle: arcInfo.programTitle, episodesCount: arcInfo.episodesCount || 0, ...ep,
            keys: [], keysCount: 0, endpoint: '', status: 'discovered', verified: false, retryCount: 0
          });
        }
      }
      autoBatchState.currentIndex = Math.max(autoBatchState.currentIndex, i + 1);
    } catch (e) {
      autoBatchState.currentIndex = Math.max(autoBatchState.currentIndex, i + 1);
    }
  };
  await asyncPool(autoBatchState.concurrency, pending, discoverAnime);
  autoBatchState.processed = autoBatchState.results.length;
  if (autoBatchState.status === 'discovering') {
    autoBatchState.status = 'ready';
    autoBatchState.message = `Discovery done — ${autoBatchState.results.length} episodes ready for processing`;
    writeLog('SUCCESS', 'BATCH', `Auto batch discovery done — ${autoBatchState.results.length} episodes`);
    sendWebhook('batch.auto.discovery.complete', { episodes: autoBatchState.results.length, programs: programs.length });
  }
}

async function processAutoBatchTasks(options = {}) {
  if (autoBatchState.status !== 'ready') { writeLog('WARN', 'BATCH', 'No discovered tasks to process'); return; }
  const tasks = autoBatchState.results.filter(r => r.status === 'discovered');
  if (!tasks.length) { autoBatchState.status = 'done'; autoBatchState.message = 'هیچ قسمتی برای پردازش نیست'; return; }
  autoBatchState.status = 'running';
  autoBatchState.message = `در حال پردازش ${tasks.length} قسمت...`;
  writeLog('INFO', 'BATCH', `Processing start — ${tasks.length} tasks`);
  const concurrency = Math.max(1, Math.min(20, Number(options.concurrency) || autoBatchState.concurrency || 3));
  const skipComplete = options.skipComplete !== false;
  const fetchKeys = options.fetchKeys !== false;
  const saveToLibrary = options.save !== false;
  let processed = 0, verified = 0, retries = 0;
  try {
    await asyncPool(concurrency, tasks, async (task) => {
      if (autoBatchState.status !== 'running') return;
      const { arcPublicId, arcSlug, arcTitle, seasonNumber, arcYear, programTitle, episodesCount } = task;
      const arcInfo = { publicId: arcPublicId, slug: arcSlug, title: arcTitle, seasonNumber, year: arcYear, programTitle, episodesCount };
      const ep = {
        number: task.number, title: task.title, vod: task.vod,
        m3u8: task.m3u8 || '', poster: task.poster || '', url: task.url || '',
        subtitleFa: task.subtitleFa || '', subtitleEn: task.subtitleEn || ''
      };
      const acc = getAccountForTask('batch');
      autoBatchState.currentAnime = `${programTitle} S${seasonNumber} [ACC${acc}]`;
      autoBatchState.currentEp = `Episode ${ep.number}`;
      try {
        const libEp = library.anime[arcPublicId]?.arcs[arcSlug]?.episodes[String(ep.number)];
        if (skipComplete && libEp && libEp.status === 'complete' && libEp.verified) { autoBatchState.skipped++; processed++; return; }
        let kr = null;
        if (fetchKeys) kr = await fetchEpisodeKeys(ep, arcInfo, acc);
        const result = {
          arcPublicId, arcSlug, arcTitle, seasonNumber, arcYear, programTitle, episodesCount, ...ep,
          keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '',
          status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0
        };
        if (saveToLibrary) saveLibraryIncremental(result);
        processed++;
        if (kr) { if (result.verified) verified++; if (result.retryCount > 0) retries++; }
        autoBatchState.verified = verified;
        autoBatchState.retries = retries;
      } catch (e) { autoBatchState.skipped++; processed++; }
    });
    flushLibrary();
    if (autoBatchState.status === 'running') {
      autoBatchState.status = 'done';
      autoBatchState.message = `Auto batch complete. Verified: ${autoBatchState.verified} | Retries: ${autoBatchState.retries}`;
      autoBatchState.currentAnime = '';
      autoBatchState.currentEp = '';
      writeLog('SUCCESS', 'BATCH', `Auto batch done — ${processed} processed, ${verified} verified`);
      sendWebhook('batch.auto.complete', { processed, verified, retries, skipped: autoBatchState.skipped });
    }
  } catch (e) {
    autoBatchState.status = 'error';
    autoBatchState.message = e.message;
    writeLog('ERROR', 'BATCH', `Processing error: ${e.message}`);
  }
}

app.post('/api/auto-batch-start', (req, res) => {
  if (autoBatchState.status === 'running' || autoBatchState.status === 'discovering') return res.json({ ok: false, error: 'Running' });
  if (!scanState.programs.size) return res.json({ ok: false, error: 'Scan first' });
  discoverAutoBatchArcs(false);
  res.json({ ok: true, message: 'Auto batch discovery started' });
});

app.post('/api/auto-batch-process', (req, res) => {
  if (autoBatchState.status === 'running' || autoBatchState.status === 'discovering') return res.json({ ok: false, error: 'Running' });
  if (autoBatchState.status !== 'ready') return res.json({ ok: false, error: 'Discover arcs first' });
  const options = req.body?.options || {};
  processAutoBatchTasks(options);
  res.json({ ok: true, message: 'Auto batch processing started' });
});

app.post('/api/auto-batch-resume', (req, res) => {
  if (autoBatchState.status === 'running' || autoBatchState.status === 'discovering') return res.json({ ok: false, error: 'Running' });
  if (!scanState.programs.size) return res.json({ ok: false, error: 'Scan first' });
  if (autoBatchState.currentIndex >= scanState.programs.size) return res.json({ ok: false, error: 'Finished, start from beginning' });
  discoverAutoBatchArcs(true);
  res.json({ ok: true, message: 'Auto batch discovery resumed' });
});

app.post('/api/auto-batch-stop', (req, res) => { autoBatchState.status = 'stopped'; res.json({ ok: true }); });
app.post('/api/set-concurrency', (req, res) => {
  const { concurrency } = req.body || {};
  if (concurrency >= 1 && concurrency <= 20) { autoBatchState.concurrency = concurrency; res.json({ ok: true, concurrency }); }
  else res.json({ ok: false, error: 'Invalid' });
});
app.get('/api/auto-batch-status', (req, res) => {
  res.json({
    status: autoBatchState.status, message: autoBatchState.message,
    currentAnime: autoBatchState.currentAnime, currentEp: autoBatchState.currentEp,
    processed: autoBatchState.processed, total: autoBatchState.total,
    resultsCount: autoBatchState.results.length,
    totalKeys: autoBatchState.results.reduce((s, r) => s + r.keysCount, 0),
    skipped: autoBatchState.skipped, currentIndex: autoBatchState.currentIndex,
    concurrency: autoBatchState.concurrency, activeAccounts: autoBatchState.activeAccounts,
    verified: autoBatchState.verified, retries: autoBatchState.retries
  });
});

// =====================================================================
// REPAIR SYSTEM — selective + subtitle priority
// =====================================================================
function findBrokenEpisodes(options = {}) {
  const broken = [];
  const animeEntries = options.animeId
    ? Object.entries(library.anime).filter(([id]) => id === options.animeId)
    : Object.entries(library.anime);
  for (const [animeId, anime] of animeEntries) {
    for (const [arcKey, arc] of Object.entries(anime.arcs)) {
      if (options.arcKey && arcKey !== options.arcKey) continue;
      for (const [epKey, ep] of Object.entries(arc.episodes)) {
        const keysCount = (ep.keys || []).length;
        if (keysCount < 2 || !ep.verified) {
          broken.push({ animeId, arcKey, epKey, animeTitle: anime.title, arcTitle: arc.title, seasonNumber: arc.seasonNumber, programTitle: anime.title, arcPublicId: anime.publicId, arcSlug: arcKey, ...ep, hasSubs: !!(ep.subtitleFa || ep.subtitleEn) });
        }
      }
    }
  }
  if (options.prioritizeSubs) {
    broken.sort((a, b) => (b.hasSubs ? 1 : 0) - (a.hasSubs ? 1 : 0));
  }
  return broken;
}

async function startRepair(options = {}) {
  const active = getActiveAccounts();
  if (!active.length) { repairState.status = 'error'; repairState.message = 'Login required'; return; }
  const broken = findBrokenEpisodes(options);
  if (!broken.length) { repairState.status = 'done'; repairState.message = 'All episodes are complete!'; repairState.total = 0; return; }
  repairState = { status: 'running', message: `Repairing ${broken.length}...`, total: broken.length, processed: 0, fixed: 0, stillBroken: 0, currentAnime: '', currentEp: '', results: [] };
  writeLog('INFO', 'REPAIR', `Starting ${options.animeId ? 'selective' : 'full'} repair — ${broken.length} broken${options.prioritizeSubs ? ' (subs priority)' : ''}`);
  for (let i = 0; i < broken.length; i++) {
    if (repairState.status !== 'running') break;
    const ep = broken[i];
    const acc = getAccountForTask('repair');
    repairState.currentAnime = `(${i + 1}/${broken.length}) ${ep.animeTitle} [ACC${acc}]`;
    repairState.currentEp = `Episode ${ep.number}`;
    try {
      const arc = { publicId: ep.arcPublicId, slug: ep.arcSlug, title: ep.arcTitle };
      const kr = await fetchEpisodeKeys(ep, arc, acc);
      if (kr && kr.keys && kr.keys.length >= 2 && kr.verified) {
        saveLibraryIncremental({ ...ep, keys: kr.keys, keysCount: kr.keys.length, verified: true, retryCount: kr.retryCount || 0, updatedAt: new Date().toISOString(), status: 'complete' });
        repairState.fixed++;
        writeLog('SUCCESS', 'REPAIR', `Fixed: ${ep.animeTitle} Ep ${ep.number}`);
      } else if (kr && kr.keys && kr.keys.length > (ep.keys || []).length) {
        saveLibraryIncremental({ ...ep, keys: kr.keys, keysCount: kr.keys.length, verified: kr.verified || false, retryCount: kr.retryCount || 0, updatedAt: new Date().toISOString(), status: kr.keys.length >= 2 ? 'complete' : 'partial' });
        repairState.stillBroken++;
      } else { repairState.stillBroken++; writeLog('WARN', 'REPAIR', `Still broken: ${ep.animeTitle} Ep ${ep.number}`); }
    } catch (e) { repairState.stillBroken++; }
    repairState.processed++;
    if (repairState.status !== 'running') break;
    await new Promise(r => setTimeout(r, jitter(300)));
  }
   flushLibrary();
   if (repairState.status === 'running') {
     repairState.status = 'done';
     repairState.message = `Repair complete. ${repairState.fixed}/${repairState.total} fixed.`;
     repairState.currentAnime = '';
     repairState.currentEp = '';
     writeLog('SUCCESS', 'REPAIR', `Repair done — ${repairState.fixed}/${repairState.total} fixed`);
     sendWebhook('repair.complete', { fixed: repairState.fixed, total: repairState.total, stillBroken: repairState.stillBroken });
   } else if (repairState.status === 'stopped') repairState.message = `Repair stopped. ${repairState.processed}/${repairState.total}.`;
 }

app.post('/api/library/fix-start', (req, res) => {
  if (repairState.status === 'running') return res.json({ ok: false, error: 'Running' });
  const options = req.body || {};
  startRepair(options);
  res.json({ ok: true });
});

app.post('/api/library/fix-arc', (req, res) => {
  if (repairState.status === 'running') return res.json({ ok: false, error: 'Running' });
  const { animeId, arcKey, prioritizeSubs } = req.body || {};
  if (!animeId) return res.json({ ok: false, error: 'animeId لازم است' });
  startRepair({ animeId, arcKey, prioritizeSubs });
  res.json({ ok: true });
});

app.post('/api/library/fix-stop', (req, res) => { repairState.status = 'stopped'; res.json({ ok: true }); });
app.get('/api/library/fix-status', (req, res) => { res.json({ ...repairState, brokenCount: repairState.status === 'idle' ? findBrokenEpisodes().length : 0 }); });
app.get('/api/library/broken-stats', (req, res) => {
  const broken = findBrokenEpisodes();
  const stats = { total: broken.length, noKeys: broken.filter(e => !(e.keys || []).length).length, oneKey: broken.filter(e => (e.keys || []).length === 1).length, unverified: broken.filter(e => (e.keys || []).length >= 2 && !e.verified).length, byAnime: {} };
  for (const ep of broken) stats.byAnime[ep.animeTitle] = (stats.byAnime[ep.animeTitle] || 0) + 1;
  res.json({ ok: true, stats });
});

// =====================================================================
// MISSING EPISODES RECOVERY
// =====================================================================
function findMissingEpisodes() {
  const missing = [];
  for (const [animeId, anime] of Object.entries(library.anime)) {
    for (const [arcKey, arc] of Object.entries(anime.arcs)) {
      const nums = Object.keys(arc.episodes).map(Number).sort((a, b) => a - b);
      if (!nums.length) continue;
      const min = nums[0]; const max = nums[nums.length - 1];
      for (let n = min; n <= max; n++) {
        if (!nums.includes(n)) missing.push({ animeId, arcKey, episodeNumber: n, animeTitle: anime.title, arcTitle: arc.title, arcPublicId: anime.publicId, arcSlug: arcKey, seasonNumber: arc.seasonNumber, reason: 'gap' });
      }
      if (arc.episodesCount && arc.episodesCount > max) {
        for (let n = max + 1; n <= arc.episodesCount; n++) missing.push({ animeId, arcKey, episodeNumber: n, animeTitle: anime.title, arcTitle: arc.title, arcPublicId: anime.publicId, arcSlug: arcKey, seasonNumber: arc.seasonNumber, reason: 'tail' });
      }
    }
  }
  return missing;
}

app.get('/api/library/missing-episodes', (req, res) => {
  const missing = findMissingEpisodes();
  const byAnime = {};
  for (const m of missing) { const k = `${m.animeId}|${m.arcKey}`; if (!byAnime[k]) byAnime[k] = { animeTitle: m.animeTitle, arcTitle: m.arcTitle, episodes: [] }; byAnime[k].episodes.push(m.episodeNumber); }
  res.json({ ok: true, total: missing.length, missing, byAnime: Object.values(byAnime) });
});

async function startRecoverEpisodes() {
  const active = getActiveAccounts();
  if (!active.length) { recoverEpState = { status: 'error', message: 'Login required', total: 0, processed: 0, recovered: 0, failed: 0, current: '' }; return; }
  const missing = findMissingEpisodes();
  if (!missing.length) { recoverEpState = { status: 'done', message: 'No missing episodes!', total: 0, processed: 0, recovered: 0, failed: 0, current: '' }; return; }
  recoverEpState = { status: 'running', message: `Recovering ${missing.length}...`, total: missing.length, processed: 0, recovered: 0, failed: 0, current: '' };
  writeLog('INFO', 'RECOVERY', `Found ${missing.length} missing episodes`);
  for (let i = 0; i < missing.length; i++) {
    if (recoverEpState.status !== 'running') break;
    const m = missing[i]; const acc = getAccountForTask('repair');
    recoverEpState.current = `(${i + 1}/${missing.length}) ${m.animeTitle} S${m.seasonNumber} Ep${m.episodeNumber} [ACC${acc}]`;
    try {
      if (!getSession(acc).xsrfToken) await initSession(acc);
      const r = await fetchWithRetry(`${API}/api/watch/programs/${m.arcPublicId}/arcs/${m.arcSlug}/episodes/${m.episodeNumber}`, { headers: apiHeaders(acc) });
      if (!r || !r.ok) { recoverEpState.failed++; recoverEpState.processed++; continue; }
      const data = await r.json();
      const fullEp = data.data || data.episode || data;
      const vod = extractVodId(fullEp);
      if (!vod) { recoverEpState.failed++; recoverEpState.processed++; continue; }
      const ep = { number: m.episodeNumber, title: fullEp.title || `قسمت ${m.episodeNumber}`, vod, episodeId: fullEp.id || '', url: `https://${H}/watch/${m.arcPublicId}/${m.arcSlug}/${m.episodeNumber}`, m3u8: extractPlaylist(fullEp, vod), poster: fullEp.episode_poster_url || '', subtitleFa: fullEp.episode_subtitle_direct_url || '', subtitleEn: fullEp.episode_en_subtitle_direct_url || '' };
      const kr = await fetchEpisodeKeys(ep, { publicId: m.arcPublicId, slug: m.arcSlug, title: m.arcTitle }, acc);
      saveLibraryIncremental({ arcPublicId: m.arcPublicId, arcSlug: m.arcSlug, arcTitle: m.arcTitle, seasonNumber: m.seasonNumber, programTitle: m.animeTitle, ...ep, keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '', status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0 });
      recoverEpState.recovered++;
    } catch (e) { recoverEpState.failed++; }
    recoverEpState.processed++;
    if (recoverEpState.status !== 'running') break;
    await new Promise(r => setTimeout(r, jitter(300)));
  }
  flushLibrary();
  if (recoverEpState.status === 'running') { recoverEpState.status = 'done'; recoverEpState.message = `Recovery complete. ${recoverEpState.recovered} recovered, ${recoverEpState.failed} failed.`; recoverEpState.current = ''; writeLog('SUCCESS', 'RECOVERY', `Episodes recovery done — ${recoverEpState.recovered} recovered`); }
  else if (recoverEpState.status === 'stopped') recoverEpState.message = `Recovery stopped. ${recoverEpState.processed}/${recoverEpState.total}.`;
}

app.post('/api/library/recover-episodes-start', (req, res) => { if (recoverEpState.status === 'running') return res.json({ ok: false, error: 'Running' }); startRecoverEpisodes(); res.json({ ok: true }); });
app.post('/api/library/recover-episodes-stop', (req, res) => { recoverEpState.status = 'stopped'; res.json({ ok: true }); });
app.get('/api/library/recover-episodes-status', (req, res) => { res.json(recoverEpState); });

// =====================================================================
// MISSING SUBTITLES RECOVERY
// =====================================================================
function findMissingSubtitles() {
  const missingFa = []; const missingEn = []; const missingBoth = [];
  for (const [animeId, anime] of Object.entries(library.anime)) {
    for (const [arcKey, arc] of Object.entries(anime.arcs)) {
      for (const [epKey, ep] of Object.entries(arc.episodes)) {
        const hasFa = !!ep.subtitleFa; const hasEn = !!ep.subtitleEn;
        if (!hasFa || !hasEn) {
          const item = { animeId, arcKey, epKey, episodeNumber: ep.number, animeTitle: anime.title, arcTitle: arc.title, arcPublicId: anime.publicId, arcSlug: arcKey, seasonNumber: arc.seasonNumber, hasFa, hasEn, vod: ep.vod, title: ep.title };
          if (!hasFa && !hasEn) missingBoth.push(item);
          else if (!hasFa) missingFa.push(item);
          else missingEn.push(item);
        }
      }
    }
  }
  return { missingFa, missingEn, missingBoth, total: missingFa.length + missingEn.length + missingBoth.length };
}

app.get('/api/library/missing-subtitles', (req, res) => { res.json({ ok: true, ...findMissingSubtitles() }); });

async function startRecoverSubtitles() {
  const active = getActiveAccounts();
  if (!active.length) { recoverSubState = { status: 'error', message: 'Login required', total: 0, processed: 0, fixed: 0, failed: 0, current: '' }; return; }
  const { missingFa, missingEn, missingBoth } = findMissingSubtitles();
  const all = [...missingBoth, ...missingFa, ...missingEn];
  const seen = new Set();
  const unique = all.filter(i => { const k = `${i.animeId}|${i.arcKey}|${i.epKey}`; if (seen.has(k)) return false; seen.add(k); return true; });
  if (!unique.length) { recoverSubState = { status: 'done', message: 'All subtitles present!', total: 0, processed: 0, fixed: 0, failed: 0, current: '' }; return; }
  recoverSubState = { status: 'running', message: `Recovering subs for ${unique.length}...`, total: unique.length, processed: 0, fixed: 0, failed: 0, current: '' };
  writeLog('INFO', 'RECOVERY', `Found ${unique.length} episodes missing subtitles`);
  for (let i = 0; i < unique.length; i++) {
    if (recoverSubState.status !== 'running') break;
    const m = unique[i]; const acc = getAccountForTask('repair');
    recoverSubState.current = `(${i + 1}/${unique.length}) ${m.animeTitle} Ep${m.episodeNumber} [ACC${acc}]`;
    try {
      if (!getSession(acc).xsrfToken) await initSession(acc);
      const r = await fetchWithRetry(`${API}/api/watch/programs/${m.arcPublicId}/arcs/${m.arcSlug}/episodes/${m.episodeNumber}`, { headers: apiHeaders(acc) });
      if (!r || !r.ok) { recoverSubState.failed++; recoverSubState.processed++; continue; }
      const data = await r.json();
      const fullEp = data.data || data.episode || data;
      const newFa = fullEp.episode_subtitle_direct_url || '';
      const newEn = fullEp.episode_en_subtitle_direct_url || '';
      const libEp = library.anime[m.animeId]?.arcs[m.arcKey]?.episodes[m.epKey];
      if (libEp) {
        let updated = false;
        if (!libEp.subtitleFa && newFa) { libEp.subtitleFa = newFa; updated = true; }
        if (!libEp.subtitleEn && newEn) { libEp.subtitleEn = newEn; updated = true; }
        if (updated) { libEp.updatedAt = new Date().toISOString(); recoverSubState.fixed++; } else { recoverSubState.failed++; }
        saveLibraryDebounced(library);
      } else { recoverSubState.failed++; }
    } catch (e) { recoverSubState.failed++; }
    recoverSubState.processed++;
    if (recoverSubState.status !== 'running') break;
    await new Promise(r => setTimeout(r, jitter(250)));
  }
  flushLibrary();
  if (recoverSubState.status === 'running') { recoverSubState.status = 'done'; recoverSubState.message = `Subtitle recovery complete. ${recoverSubState.fixed} fixed, ${recoverSubState.failed} unchanged.`; recoverSubState.current = ''; writeLog('SUCCESS', 'RECOVERY', `Subtitles recovery done — ${recoverSubState.fixed} fixed`); }
  else if (recoverSubState.status === 'stopped') recoverSubState.message = `Stopped. ${recoverSubState.processed}/${recoverSubState.total}.`;
}

app.post('/api/library/recover-subtitles-start', (req, res) => { if (recoverSubState.status === 'running') return res.json({ ok: false, error: 'Running' }); startRecoverSubtitles(); res.json({ ok: true }); });
app.post('/api/library/recover-subtitles-stop', (req, res) => { recoverSubState.status = 'stopped'; res.json({ ok: true }); });
app.get('/api/library/recover-subtitles-status', (req, res) => { res.json(recoverSubState); });

// =====================================================================
// PLAYER
// =====================================================================
function findLibraryKeysForVod(vod) { return vodKeyIndex.get(vod) || []; }

function findEpisodeByVod(vod) {
  for (const [animeId, anime] of Object.entries(library.anime || {})) {
    for (const [arcKey, arc] of Object.entries(anime.arcs || {})) {
      for (const [epKey, ep] of Object.entries(arc.episodes || {})) {
        if (ep.vod === vod) {
          return { animeId, arcKey, epKey, anime, arc, ep };
        }
      }
    }
  }
  return null;
}

function resolveM3u8Url(part, baseUrl) {
  if (!part) return baseUrl;
  try { if (/^https?:\/\//i.test(part)) return part; return new URL(part, baseUrl).toString(); } catch (e) { return part; }
}

function rewriteM3u8({ text, baseUrl, offlineKeys, tokenMap }) {
  let keyIndex = 0;
  const lines = text.split('\n');
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (line.includes('#EXT-X-KEY') && line.includes('URI=')) {
      const m = line.match(/URI=(["'])([^"']*)\1/i);
      const originalUri = m ? m[2] : '';
      let keyUrl = '';
      const hex = offlineKeys[keyIndex];
      const token = tokenMap ? tokenMap[keyIndex] : null;
      if (hex) keyUrl = `/api/offline/key?hex=${encodeURIComponent(hex)}`;
      else if (token) keyUrl = `/api/vod-key-proxy?t=${encodeURIComponent(token)}`;
      else if (originalUri) keyUrl = `/api/player/proxy?u=${encodeURIComponent(resolveM3u8Url(originalUri, baseUrl))}`;
      if (keyUrl) lines[i] = line.replace(/URI=(["'])([^"']*)\1/i, `URI="${keyUrl}"`);
      keyIndex++;
    } else {
      const trimmed = line.trim();
      if (trimmed && !trimmed.startsWith('#')) {
        const segmentUrl = resolveM3u8Url(trimmed, baseUrl);
        lines[i] = `/api/player/proxy?u=${encodeURIComponent(segmentUrl)}`;
      }
    }
  }
  return lines.join('\n');
}

app.get('/api/vod-key-proxy', async (req, res) => {
  const token = req.query.t;
  if (!token) return res.status(400).send('Missing token');
  const acc = getAccountForTask('batch');
  try {
    const r = await fetchWithRetry(`${API}/api/vod-key?t=${encodeURIComponent(token)}`, { headers: apiHeaders(acc, { 'Accept': 'application/octet-stream' }) });
    if (!r || !r.ok) return res.status(r?.status || 500).send('Key fetch failed');
    const buf = Buffer.from(await r.arrayBuffer());
    res.setHeader('Content-Type', 'application/octet-stream');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(buf);
  } catch (e) { res.status(500).send(e.message); }
});

app.get('/api/player/proxy', async (req, res) => {
  const target = req.query.u;
  if (!target) return res.status(400).send('Missing u');
  let u;
  try { u = new URL(target); } catch (e) { return res.status(400).send('Bad url'); }
  const allowedHosts = [D.VOD, 'api.' + D.MAIN, D.WWW];
  if (!allowedHosts.includes(u.hostname)) return res.status(403).send('Forbidden host');
  try {
    const headers = apiHeaders(getAccountForTask('batch'), { 'Accept': '*/*', 'Origin': `https://${H}`, 'Referer': `https://${H}/` });
    if (req.headers.range) headers['Range'] = req.headers.range;
    const r = await fetch(u.toString(), { headers, redirect: 'manual' });
    if (r.status >= 300 && r.status < 400) return res.status(403).send('Redirects not allowed');
    res.status(r.status);
    const contentType = r.headers.get('content-type');
    if (contentType) res.setHeader('Content-Type', contentType);
    const contentRange = r.headers.get('content-range');
    if (contentRange) res.setHeader('Content-Range', contentRange);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Access-Control-Allow-Origin', '*');
    if (r.body) { r.body.pipe(res); r.body.on('error', (e) => { if (!res.headersSent) res.status(502).send(e.message); else try { res.end(); } catch (_) {} }); }
    else res.end();
  } catch (e) { res.status(502).send(e.message); }
});

app.get('/api/player/playlist', async (req, res) => {
  const vod = req.query.vod;
  const urlParam = req.query.url;
  const keysParam = req.query.keys;
  if (!vod && !urlParam) return res.status(400).send('vod or url required');
  const acc = getAccountForTask('batch');
  try {
    const userKeys = keysParam ? String(keysParam).split(',').filter(k => /^[a-f0-9]{32}$/i.test(k)) : [];
    const libraryKeys = vod ? findLibraryKeysForVod(vod) : [];
    const offlineKeys = userKeys.length ? userKeys : libraryKeys;
    let tokenMap = {};
    if (vod) {
      const tokensRaw = await getVodKeyTokens(vod, acc);
      for (const t of tokensRaw) { if (t && t.token) tokenMap[t.index] = t.token; }
    }
    const candidates = [];
    if (urlParam) candidates.push(urlParam);
    if (vod) { candidates.push(`https://vod.anime-ninja.com/stream/${vod}/master.m3u8`); candidates.push(`https://vod.anime-ninja.com/stream/${vod}/master.m3u8`); candidates.push(`https://vod.anime-ninja.com/stream/${vod}/index.m3u8`); candidates.push(`https://vod.anime-ninja.com/stream/${vod}/index.m3u8`); }
    let text = null; let used = null;
    for (const u of candidates) {
      try { const r = await fetch(u, { headers: apiHeaders(acc, { 'Accept': '*/*' }) }); if (r.ok) { const t = await r.text(); if (t.includes('#EXTM3U')) { text = t; used = u; break; } } } catch (e) {}
    }
    if (!text) return res.status(404).send('playlist not found');
    let baseUrl = used.substring(0, used.lastIndexOf('/') + 1);
    if (text.includes('#EXT-X-STREAM-INF')) {
      const L = text.split('\n');
      let best = null; let bw = -1;
      for (let i = 0; i < L.length; i++) {
        if (L[i].includes('#EXT-X-STREAM-INF')) {
          const b = parseInt((L[i].match(/BANDWIDTH=(\d+)/) || [])[1] || '0', 10);
          const nx = (L[i + 1] || '').trim();
          if (nx && b > bw) { bw = b; best = nx; }
        }
      }
      if (best) {
        const v = resolveM3u8Url(best, used);
        try { const r2 = await fetch(v, { headers: apiHeaders(acc, { 'Accept': '*/*' }) }); if (r2.ok) { const t2 = await r2.text(); if (t2.includes('#EXTM3U')) { text = t2; baseUrl = v.substring(0, v.lastIndexOf('/') + 1); } } } catch (e) {}
      }
    }
    const fixed = rewriteM3u8({ text, baseUrl, offlineKeys, tokenMap });
    res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(fixed);
  } catch (e) { res.status(500).send(e.message); }
});

// =====================================================================
// AUTO DISCOVERY — stored timer + airing detection
// =====================================================================
function addLog(msg) {
  const e = `[${new Date().toLocaleTimeString('fa-IR')}] ${msg}`;
  autoDiscoverState.log.unshift(e);
  if (autoDiscoverState.log.length > 100) autoDiscoverState.log.pop();
  writeLog('INFO', 'DISCOVERY', msg);
}

async function runAutoDiscovery() {
  if (!autoDiscoverState.enabled) return;
  const active = getActiveAccounts();
  if (!active.length) { addLog('❌ No active accounts'); return; }
  autoDiscoverState.currentStatus = 'running';
  autoDiscoverState.lastRun = new Date().toISOString();
  addLog('🔍 Starting auto-discovery (NUXT)...');
  try {
    const acc = getAccountForTask('scan');
    if (!getSession(acc).xsrfToken) await initSession(acc);
    const res = await fetchWithRetry(`https://${H}/`, { headers: apiHeaders(acc) });
    if (res && res.ok) {
      const html = await res.text();
      const payload = extractNuxt(html);
      const items = [];
      if (payload) {
        (payload.trending_programs || []).forEach(i => items.push(i));
        const rec = payload.home_index_sections && payload.home_index_sections.recent;
        ((rec && rec.items) || []).forEach(i => items.push(i));
      }
      addLog(`🔍 ${items.length} items from homepage payload`);
      let discovered = 0;
      for (const item of items.slice(0, 20)) {
        const pid = item.public_id || item.program_public_id;
        const slug = item.en_slug;
        const title = item.title || item.name || '';
        if (!pid || !slug) continue;
        const dAcc = getAccountForTask('batch');
        if (library.anime[pid]) {
          const arcData = await getArcEpisodesForBatch(pid, slug, dAcc);
          const existingArc = library.anime[pid]?.arcs?.[slug];
          const existingCount = existingArc ? Object.keys(existingArc.episodes).length : 0;
          if (arcData.episodes.length > existingCount) {
            addLog(`📺 New episodes: ${title} (${existingCount} → ${arcData.episodes.length})`);
            writeLog('SUCCESS', 'DISCOVERY', `New episodes: ${title} — local: ${existingCount}, API: ${arcData.episodes.length}`);
            for (const ep of arcData.episodes.filter(e => !existingArc?.episodes?.[String(e.number)])) {
              const kr = await fetchEpisodeKeys(ep, { publicId: pid, slug, title }, dAcc);
              saveLibraryIncremental({ arcPublicId: pid, arcSlug: slug, arcTitle: title, seasonNumber: existingArc?.seasonNumber || 1, programTitle: title, ...ep, keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '', status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0 });
              discovered++;
              await new Promise(r => setTimeout(r, jitter(200)));
            }
          }
        } else {
          addLog(`🆕 New anime: ${title}`);
          const arcData = await getArcEpisodesForBatch(pid, slug, dAcc);
          for (const ep of arcData.episodes.slice(0, 5)) {
            const kr = await fetchEpisodeKeys(ep, { publicId: pid, slug, title }, dAcc);
            saveLibraryIncremental({ arcPublicId: pid, arcSlug: slug, arcTitle: title, seasonNumber: 1, programTitle: title, ...ep, keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '', status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0 });
            discovered++;
            await new Promise(r => setTimeout(r, jitter(200)));
          }
        }
      }
      autoDiscoverState.totalDiscovered += discovered;
      addLog(`✅ Discovery complete: ${discovered} new episodes`);
    }
    autoDiscoverState.currentStatus = 'idle';
  } catch (e) { addLog(`❌ ${e.message}`); autoDiscoverState.currentStatus = 'error'; }
  scheduleNextDiscovery();
}

function scheduleNextDiscovery() {
  if (discoveryTimer) clearTimeout(discoveryTimer);
  if (!autoDiscoverState.enabled) { autoDiscoverState.nextRun = null; return; }
  const ms = autoDiscoverState.intervalMinutes * 60 * 1000;
  autoDiscoverState.nextRun = new Date(Date.now() + ms).toISOString();
  discoveryTimer = setTimeout(runAutoDiscovery, ms);
}

async function checkAiringAnime() {
  const airingCandidates = [];
  for (const [animeId, meta] of Object.entries(spData.anime || {})) {
    if (meta.status === 'RELEASING' || meta.status === 'ONGOING' || meta.status === 'AIRING') {
      airingCandidates.push({ animeId, title: meta.title || animeId, source: 'metadata' });
    }
  }
  for (const [animeId, anime] of Object.entries(library.anime || {})) {
    if (airingCandidates.find(c => c.animeId === animeId)) continue;
    for (const [arcKey, arc] of Object.entries(anime.arcs || {})) {
      const epCount = Object.keys(arc.episodes || {}).length;
      if (epCount > 0 && epCount < 30) { airingCandidates.push({ animeId, arcKey, title: anime.title || animeId, source: 'library' }); break; }
    }
  }
  writeLog('INFO', 'DISCOVERY', `Checking ${airingCandidates.length} potentially airing anime`);
  const newEpisodes = [];
  for (const candidate of airingCandidates) {
    if (!candidate.animeId) continue;
    const anime = library.anime[candidate.animeId];
    if (!anime) continue;
    for (const [arcKey, arc] of Object.entries(anime.arcs || {})) {
      if (!arc.slug) continue;
      try {
        const acc = getAccountForTask('scan');
        const r = await fetchWithRetry(`${API}/api/watch/programs/${candidate.animeId}/arcs/${arc.slug}/page`, { headers: apiHeaders(acc) });
        if (!r || !r.ok) continue;
        const data = await r.json();
        const apiEps = data.episodes || data.arc?.episodes || [];
        const localEpCount = Object.keys(arc.episodes || {}).length;
        if (apiEps.length > localEpCount) {
          writeLog('SUCCESS', 'DISCOVERY', `New episodes: ${candidate.title} — local: ${localEpCount}, API: ${apiEps.length}`);
          newEpisodes.push({ publicId: candidate.animeId, slug: arc.slug, title: candidate.title, seasonNumber: 1, programTitle: candidate.title, episodesCount: apiEps.length, source: 'auto-discovery' });
        }
      } catch (e) { writeLog('WARN', 'DISCOVERY', `Check failed for ${candidate.title}: ${e.message}`); }
      await new Promise(r => setTimeout(r, jitter(200)));
    }
  }
  if (newEpisodes.length) { autoDiscoverState.totalDiscovered += newEpisodes.length; writeLog('SUCCESS', 'DISCOVERY', `${newEpisodes.length} anime with new episodes found`); }
  return newEpisodes;
}

app.get('/api/auto-discover/status', (req, res) => { res.json({ ok: true, ...autoDiscoverState }); });
app.post('/api/auto-discover/toggle', (req, res) => {
  autoDiscoverState.enabled = !autoDiscoverState.enabled;
  if (autoDiscoverState.enabled) { addLog('🟢 ENABLED'); scheduleNextDiscovery(); }
  else { addLog('🔴 DISABLED'); autoDiscoverState.nextRun = null; if (discoveryTimer) clearTimeout(discoveryTimer); }
  res.json({ ok: true, enabled: autoDiscoverState.enabled });
});
app.post('/api/auto-discover/set-interval', (req, res) => {
  const { minutes } = req.body || {};
  if (minutes >= 5 && minutes <= 1440) { autoDiscoverState.intervalMinutes = minutes; addLog(`⏱ ${minutes} min`); if (autoDiscoverState.enabled) scheduleNextDiscovery(); res.json({ ok: true, intervalMinutes: minutes }); }
  else res.json({ ok: false, error: '5-1440' });
});
app.post('/api/auto-discover/run-now', (req, res) => {
  if (autoDiscoverState.currentStatus === 'running') return res.json({ ok: false, error: 'Running' });
  addLog('▶ Manual'); runAutoDiscovery(); res.json({ ok: true });
});
app.get('/api/auto-discover/logs', (req, res) => { res.json({ ok: true, logs: autoDiscoverState.log }); });

app.post('/api/auto-discover/airing', async (req, res) => {
  const newEps = await checkAiringAnime();
  res.json({ ok: true, newEpisodes: newEps, count: newEps.length });
});

app.get('/api/auto-discover/airing/status', (req, res) => {
  const airing = [];
  for (const [id, meta] of Object.entries(spData.anime || {})) {
    if (meta.status === 'RELEASING' || meta.status === 'ONGOING' || meta.status === 'AIRING') {
      const anime = library.anime[id];
      airing.push({ animeId: id, title: meta.title || anime?.title || id, status: meta.status, episodesInLibrary: anime ? Object.values(Object.values(anime.arcs || {})[0]?.episodes || {}).length : 0, totalEpisodes: meta.totalEpisodes || null });
    }
  }
  res.json({ ok: true, airing, count: airing.length });
});

// =====================================================================
// LOG ENDPOINTS
// =====================================================================
app.get('/api/logs', (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 100, 1000);
  try {
    const data = fs.existsSync(LOG_PATH) ? fs.readFileSync(LOG_PATH, 'utf8') : '';
    const lines = data.split('\n').filter(Boolean);
    const inMemory = logBuffer.slice();
    const all = [...inMemory.reverse(), ...lines.reverse()].slice(0, limit);
    res.json({ ok: true, logs: all });
  } catch (e) { res.json({ ok: true, logs: logBuffer.slice().reverse() }); }
});

app.get('/api/logs/export', (req, res) => {
  const format = req.query.format || 'txt';
  try {
    const data = fs.existsSync(LOG_PATH) ? fs.readFileSync(LOG_PATH, 'utf8') : '';
    const inMemory = logBuffer.slice();
    const allLogs = [...inMemory, ...data.split('\n').filter(Boolean)];
    
    if (format === 'json') {
      const parsed = allLogs.map(line => {
        const match = line.match(/^\[([^\]]+)\] (\w+) \[([^\]]+)\] (.+)$/);
        if (match) {
          return { timestamp: match[1], level: match[2], category: match[3], message: match[4] };
        }
        return { raw: line };
      });
      res.setHeader('Content-Type', 'application/json');
      res.setHeader('Content-Disposition', 'attachment; filename="logs.json"');
      return res.json({ ok: true, logs: parsed, total: parsed.length });
    }
    
    if (format === 'csv') {
      const csv = 'timestamp,level,category,message\n' + allLogs.map(line => {
        const match = line.match(/^\[([^\]]+)\] (\w+) \[([^\]]+)\] (.+)$/);
        if (match) {
          return `"${match[1]}","${match[2]}","${match[3]}","${match[4].replace(/"/g, '""')}"`;
        }
        return `"","","","${line.replace(/"/g, '""')}"`;
      }).join('\n');
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', 'attachment; filename="logs.csv"');
      return res.send(csv);
    }
    
    // Default: txt
    res.setHeader('Content-Type', 'text/plain');
    res.setHeader('Content-Disposition', 'attachment; filename="logs.txt"');
    res.send(allLogs.join('\n'));
  } catch (e) {
    res.json({ ok: false, error: e.message });
  }
});

app.post('/api/logs/clear', (req, res) => {
  try { fs.writeFileSync(LOG_PATH, ''); logBuffer.length = 0; writeLog('INFO', 'SYSTEM', 'Logs cleared'); res.json({ ok: true }); }
  catch (e) { res.json({ ok: false, error: e.message }); }
});

app.get('/api/logs/search', (req, res) => {
  const q = (req.query.q || '').toLowerCase();
  const level = req.query.level || '';
  const category = req.query.category || '';
  try {
    const data = fs.existsSync(LOG_PATH) ? fs.readFileSync(LOG_PATH, 'utf8') : '';
    let lines = data.split('\n').filter(Boolean);
    if (q) lines = lines.filter(l => l.toLowerCase().includes(q));
    if (level) lines = lines.filter(l => l.includes(`[${level}]`));
    if (category) lines = lines.filter(l => l.includes(`[${category}]`));
    res.json({ ok: true, logs: lines.reverse().slice(0, 500) });
  } catch (e) { res.json({ ok: true, logs: [] }); }
});

// =====================================================================
// SETTINGS / UI / FULL STATE
// =====================================================================
app.get('/api/settings', (req, res) => { res.json({ ok: true, settings: readJsonSafe(SETTINGS_PATH, {}) }); });
app.post('/api/settings', (req, res) => {
  const current = readJsonSafe(SETTINGS_PATH, {});
  const next = { ...current, ...(req.body || {}) };
  writeJsonAtomic(SETTINGS_PATH, next);
  res.json({ ok: true, settings: next });
});
app.get('/api/ui-state/load', (req, res) => { res.json({ ok: true, state: readJsonSafe(UI_STATE_PATH, {}) }); });
app.post('/api/ui-state/save', (req, res) => { writeJsonAtomic(UI_STATE_PATH, req.body || {}); res.json({ ok: true }); });

app.get('/api/full-state', (req, res) => {
  res.json({
    ok: true,
    activeAccounts: getActiveAccounts().length,
    maxAccounts: MAX_ACCOUNTS,
    libraryStats: libraryStats(),
    scan: { status: scanState.status, message: scanState.message, count: scanState.programs.size },
    homepage: homepageScanState,
    queue: queueState,
    autoBatch: autoBatchState,
    repair: repairState,
    recoverEp: recoverEpState,
    recoverSub: recoverSubState,
    autoDiscover: autoDiscoverState,
    archiveAuto: archiveAutoState,
    metadata: metaState,
    spCount: Object.keys(spData.anime || {}).length,
    sessions: Array.from(sessions.entries()).map(([i, s]) => ({ index: i, loggedIn: s.loggedIn, user: s.user, hasToken: !!s.bearerToken, xsrf: !!s.xsrfToken, requestCount: s.requestCount, lastUsed: s.lastUsed }))
  });
});

app.post('/api/program/arcs', async (req, res) => {
  const { publicId, slug } = req.body || {};
  if (!publicId || !slug) return res.json({ ok: false, error: 'publicId/slug required' });
  const accountIndex = getAccountForTask('scan');
  const s = getSession(accountIndex);
  if (!s.loggedIn) return res.json({ ok: false, error: `لاگین اکانت ${accountIndex} لازم است` });
  if (!s.xsrfToken) await initSession(accountIndex);
  const pageEndpoint = `${API}/api/watch/programs/${publicId}/arcs/${slug}/page`;
  try {
    let r = await fetchWithRetry(pageEndpoint, { headers: apiHeaders(accountIndex) });
    if (r && (r.status === 401 || r.status === 419)) { await initSession(accountIndex); r = await fetchWithRetry(pageEndpoint, { headers: apiHeaders(accountIndex) }); }
    if (!r || !r.ok) return res.json({ ok: false, error: `HTTP ${r?.status || 'unknown'}` });
    const pd = await r.json();
    const program = pd.program || pd;
    const rawArcs = pd.arcs || program.arcs || [];
    let allArcs = [];
    if (Array.isArray(rawArcs) && rawArcs.length) {
      allArcs = rawArcs.sort((a, b) => (a.year || 0) - (b.year || 0)).map((a, idx) => ({ seasonNumber: idx + 1, title: a.title || a.name || `فصل ${idx + 1}`, slug: a.slug || a.en_slug || slug, publicId: a.public_id || a.publicId || publicId, year: a.year || null, programTitle: program.title || program.name || '', episodesCount: a.episodes_count || 0 }));
    } else {
      allArcs = [{ seasonNumber: 1, title: program.title || slug, slug, publicId, year: null, programTitle: program.title || program.name || slug, episodesCount: program.episodes_count || 0 }];
    }
    res.json({ ok: true, program: { publicId, slug, title: program.title || program.name || slug, poster: normPoster(program.poster_url || program.cover_image || '') }, arcs: allArcs });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

app.post('/api/program/episodes', async (req, res) => {
  const { publicId, slug } = req.body || {};
  if (!publicId || !slug) return res.json({ ok: false, error: 'publicId/slug required' });
  const accountIndex = getAccountForTask('scan');
  const s = getSession(accountIndex);
  if (!s.loggedIn) return res.json({ ok: false, error: `لاگین اکانت ${accountIndex} لازم است` });
  if (!s.xsrfToken) await initSession(accountIndex);
  try { const data = await getArcEpisodesForBatch(publicId, slug, accountIndex); res.json({ ok: true, ...data }); } catch (e) { res.json({ ok: false, error: e.message }); }
});

// =====================================================================
// QUEUE — Pipeline: کشف و پردازش همزمان
// =====================================================================
async function startQueuePipeline(arcs, options = {}) {
  queueState = { status: 'running', message: 'در حال آماده‌سازی...', total: 0, processed: 0, success: 0, failed: 0, skipped: 0, keys: 0, verified: 0, currentAnime: '', currentEp: '', startedAt: new Date().toISOString(), endedAt: null, arcsTotal: arcs.length, arcsProcessed: 0, failedArcs: 0 };
  writeLog('INFO', 'QUEUE', `Pipeline start — ${arcs.length} arcs`);
  try {
    const active = getActiveAccounts();
    if (!active.length) { queueState.status = 'error'; queueState.message = 'حداقل یک اکانت لاگین لازم است'; queueState.endedAt = new Date().toISOString(); return; }
    const taskQueue = new TaskQueue();
    const concurrency = Math.max(1, Math.min(20, Number(options.concurrency) || 4));
    const skipComplete = options.skipComplete !== false;
    const fetchKeys = options.fetchKeys !== false;
    const saveToLibrary = options.save !== false;
    let discoveryComplete = false;

    // [FIX] Start discovery and processing simultaneously
    const discoveryPromise = (async () => {
      await asyncPool(Math.min(5, arcs.length), arcs, async (arc) => {
        if (queueState.status !== 'running') return;
        const acc = getAccountForTask('scan');
        queueState.currentAnime = arc.programTitle || arc.title || arc.slug;
        queueState.currentEp = `فهرست قسمت‌ها (${queueState.arcsProcessed + 1}/${queueState.arcsTotal})`;
        try {
          const arcData = await getArcEpisodesForBatch(arc.publicId, arc.slug, acc);
          const eps = arcData.episodes || [];
          if (arcData.episodesCount && !arc.episodesCount) arc.episodesCount = arcData.episodesCount;
          if (!eps.length) {
            queueState.failedArcs++;
            writeLog('WARN', 'QUEUE', `No episodes for ${arc.publicId}/${arc.slug} — failed arc`);
          }
          for (const ep of eps) taskQueue.push({ arc, ep });
          queueState.total += eps.length;
        } catch (e) {
          queueState.failedArcs++;
          writeLog('ERROR', 'QUEUE', `Arc fetch failed: ${arc.publicId}/${arc.slug}: ${e.message}`);
        }
        queueState.arcsProcessed++;
        queueState.message = `فهرست‌گیری: ${queueState.arcsProcessed}/${queueState.arcsTotal} آرک | ${queueState.total} قسمت`;
      });
      discoveryComplete = true;
      writeLog('DEBUG', 'QUEUE', `Discovery complete, closing queue. Total tasks: ${queueState.total}`);
      taskQueue.close(); // Signal workers to exit
      writeLog('INFO', 'QUEUE', 'Discovery phase complete');
    })();

    // [FIX] Start processing immediately, consuming from the shared queue
    const processingPromise = (async () => {
      let processed = 0;
      const workers = [];
      for (let w = 0; w < concurrency; w++) {
        workers.push((async () => {
          let workerProcessed = 0;
          while (queueState.status === 'running') {
            const item = await taskQueue.pop();
            writeLog('DEBUG', 'QUEUE', `Worker ${w} got item: ${item ? `${item.arc.publicId}/${item.arc.slug} Ep${item.ep.number}` : 'NULL (queue closed)'}`);
            if (!item || queueState.status !== 'running') break;
            const { arc, ep } = item;
            const acc = getAccountForTask('batch');
            queueState.currentAnime = `${arc.programTitle || arc.title || arc.slug} S${arc.seasonNumber || 1}`;
            queueState.currentEp = `Ep ${ep.number}`;
            try {
              const libEp = library.anime?.[arc.publicId]?.arcs?.[arc.slug]?.episodes?.[String(ep.number)];
              if (skipComplete && libEp && libEp.status === 'complete' && libEp.verified) { queueState.skipped++; queueState.processed++; continue; }
              let kr = null;
              if (fetchKeys) kr = await fetchEpisodeKeys(ep, arc, acc);
              const result = { arcPublicId: arc.publicId, arcSlug: arc.slug, arcTitle: arc.title, seasonNumber: arc.seasonNumber || 1, arcYear: arc.year || null, programTitle: arc.programTitle || arc.title, episodesCount: arc.episodesCount || 0, ...ep, keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '', status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0 };
              if (saveToLibrary) saveLibraryIncremental(result);
              queueState.processed++;
              if (kr) { queueState.success++; queueState.keys += result.keysCount; if (result.verified) queueState.verified++; } else { queueState.failed++; }
            } catch (e) { queueState.failed++; queueState.processed++; writeLog('ERROR', 'QUEUE', `Episode ${ep.number} failed: ${e.message}`); }
            workerProcessed++;
            await new Promise(r => setTimeout(r, jitter(80)));
          }
          writeLog('DEBUG', 'QUEUE', `Worker ${w} exiting, processed ${workerProcessed} items`);
        })());
      }
      await Promise.all(workers);
    })();

    await Promise.race([
      Promise.all([discoveryPromise, processingPromise]),
      new Promise((_, reject) => setTimeout(() => reject(new Error('Pipeline timeout after 10 minutes')), 10 * 60 * 1000))
    ]);
    flushLibrary();
    if (queueState.status === 'running') {
      if (queueState.total === 0 && queueState.processed === 0) {
        queueState.status = queueState.failedArcs > 0 ? 'error' : 'done';
        queueState.message = queueState.failedArcs > 0
          ? `هیچ قسمتی پردازش نشد؛ ${queueState.failedArcs}/${queueState.arcsTotal} آرک در کشف ناموفق بودند.`
          : 'هیچ قسمتی برای پردازش پیدا نشد (صف/کتابخانه خالی یا بدون اپیزود).';
        writeLog('WARN', 'QUEUE', `Queue finished with 0 tasks — failedArcs=${queueState.failedArcs}/${queueState.arcsTotal}`);
      } else {
        queueState.status = 'done';
        queueState.message = `تمام شد. موفق: ${queueState.success} | ناموفق: ${queueState.failed} | رد: ${queueState.skipped} | کلید: ${queueState.keys} | تایید: ${queueState.verified}`;
        writeLog('SUCCESS', 'QUEUE', `Queue done — ${queueState.success} ok, ${queueState.failed} fail, ${queueState.keys} keys`);
      }
      sendWebhook('queue.complete', { success: queueState.success, failed: queueState.failed, skipped: queueState.skipped, keys: queueState.keys, verified: queueState.verified, total: queueState.total, failedArcs: queueState.failedArcs });
    }
    queueState.endedAt = new Date().toISOString();
    saveScanCache();
  } catch (e) {
    queueState.status = 'error';
    queueState.message = e.message;
    queueState.endedAt = new Date().toISOString();
    writeLog('ERROR', 'QUEUE', `Pipeline error: ${e.message}`);
  }
}

async function discoverQueueArcs(arcs, options = {}) {
  queueState = { status: 'discovering', message: 'در حال کشف آرک‌ها...', total: 0, processed: 0, success: 0, failed: 0, skipped: 0, keys: 0, verified: 0, currentAnime: '', currentEp: '', startedAt: new Date().toISOString(), endedAt: null, arcsTotal: arcs.length, arcsProcessed: 0, failedArcs: 0, discoveredTasks: [] };
  writeLog('INFO', 'QUEUE', `Discovery start — ${arcs.length} arcs`);
  try {
    const active = getActiveAccounts();
    if (!active.length) { queueState.status = 'error'; queueState.message = 'حداقل یک اکانت لاگین لازم است'; queueState.endedAt = new Date().toISOString(); return; }
    const tasks = [];
    await asyncPool(Math.min(5, arcs.length), arcs, async (arc) => {
      if (queueState.status !== 'discovering') return;
      const acc = getAccountForTask('scan');
      queueState.currentAnime = arc.programTitle || arc.title || arc.slug;
      queueState.currentEp = `فهرست قسمت‌ها (${queueState.arcsProcessed + 1}/${queueState.arcsTotal})`;
      try {
        const arcData = await getArcEpisodesForBatch(arc.publicId, arc.slug, acc);
        const eps = arcData.episodes || [];
        if (arcData.episodesCount && !arc.episodesCount) arc.episodesCount = arcData.episodesCount;
        if (!eps.length) {
          queueState.failedArcs++;
          writeLog('WARN', 'QUEUE', `No episodes for ${arc.publicId}/${arc.slug} — failed arc`);
        }
        for (const ep of eps) tasks.push({ arc, ep });
      } catch (e) {
        queueState.failedArcs++;
        writeLog('ERROR', 'QUEUE', `Arc fetch failed: ${arc.publicId}/${arc.slug}: ${e.message}`);
      }
      queueState.arcsProcessed++;
      queueState.message = `فهرست‌گیری: ${queueState.arcsProcessed}/${queueState.arcsTotal} آرک | ${tasks.length} قسمت پیدا شد`;
    });
    queueState.discoveredTasks = tasks;
    queueState.total = tasks.length;
    queueState.processed = 0;
    queueState.success = 0;
    queueState.failed = 0;
    queueState.skipped = 0;
    queueState.keys = 0;
    queueState.verified = 0;
    if (!tasks.length) {
      queueState.status = arcs.length === 0 ? 'error' : 'done';
      queueState.message = arcs.length === 0
        ? 'هیچ آرک/فصلی برای کشف وجود ندارد'
        : `کشف کامل شد اما هیچ قسمتی پیدا نشد (${queueState.failedArcs}/${arcs.length} آرک ناموفق). کتابخانه/آرک‌ها ممکن است خالی یا نامعتبر باشند.`;
      queueState.endedAt = new Date().toISOString();
      writeLog('WARN', 'QUEUE', `Discovery produced 0 tasks — arcs=${arcs.length}, failedArcs=${queueState.failedArcs}`);
      sendWebhook('queue.discovery.empty', { tasks: 0, arcs: arcs.length, failedArcs: queueState.failedArcs });
    } else {
      queueState.status = 'ready';
      queueState.message = `کشف شد: ${tasks.length} قسمت از ${arcs.length} آرک. آماده پردازش.`;
      queueState.endedAt = null;
      writeLog('SUCCESS', 'QUEUE', `Discovery done — ${tasks.length} tasks, ${queueState.failedArcs} failed arcs`);
      sendWebhook('queue.discovery.complete', { tasks: tasks.length, arcs: arcs.length, failedArcs: queueState.failedArcs });
    }
  } catch (e) {
    queueState.status = 'error';
    queueState.message = e.message;
    queueState.endedAt = new Date().toISOString();
    writeLog('ERROR', 'QUEUE', `Discovery error: ${e.message}`);
  }
}

async function processQueueTasks(options = {}) {
  if (queueState.status !== 'ready') { writeLog('WARN', 'QUEUE', 'No discovered tasks to process'); return; }
  const tasks = queueState.discoveredTasks || [];
  if (!tasks.length) { queueState.status = 'done'; queueState.message = 'هیچ قسمتی برای پردازش نیست'; return; }
  queueState.status = 'running';
  queueState.message = `در حال پردازش ${tasks.length} قسمت...`;
  writeLog('INFO', 'QUEUE', `Processing start — ${tasks.length} tasks`);
  const concurrency = Math.max(1, Math.min(20, Number(options.concurrency) || 4));
  const skipComplete = options.skipComplete !== false;
  const fetchKeys = options.fetchKeys !== false;
  const saveToLibrary = options.save !== false;
  try {
    await asyncPool(concurrency, tasks, async ({ arc, ep }) => {
      if (queueState.status !== 'running') return;
      const acc = getAccountForTask('batch');
      queueState.currentAnime = `${arc.programTitle || arc.title || arc.slug} S${arc.seasonNumber || 1}`;
      queueState.currentEp = `Ep ${ep.number}`;
      try {
        const libEp = library.anime?.[arc.publicId]?.arcs?.[arc.slug]?.episodes?.[String(ep.number)];
        if (skipComplete && libEp && libEp.status === 'complete' && libEp.verified) { queueState.skipped++; queueState.processed++; return; }
        let kr = null;
        if (fetchKeys) kr = await fetchEpisodeKeys(ep, arc, acc);
        const result = { arcPublicId: arc.publicId, arcSlug: arc.slug, arcTitle: arc.title, seasonNumber: arc.seasonNumber || 1, arcYear: arc.year || null, programTitle: arc.programTitle || arc.title, episodesCount: arc.episodesCount || 0, ...ep, keys: kr?.keys || [], keysCount: kr?.keys.length || 0, endpoint: kr?.endpoint || '', status: kr ? 'ok' : 'failed', verified: kr?.verified || false, retryCount: kr?.retryCount || 0 };
        if (saveToLibrary) saveLibraryIncremental(result);
        queueState.processed++;
        if (kr) { queueState.success++; queueState.keys += result.keysCount; if (result.verified) queueState.verified++; } else { queueState.failed++; }
      } catch (e) { queueState.failed++; queueState.processed++; writeLog('ERROR', 'QUEUE', `Episode ${ep.number} failed: ${e.message}`); }
      await new Promise(r => setTimeout(r, jitter(80)));
    });
    flushLibrary();
    if (queueState.status === 'running') {
      queueState.status = 'done';
      queueState.message = `تمام شد. موفق: ${queueState.success} | ناموفق: ${queueState.failed} | رد: ${queueState.skipped} | کلید: ${queueState.keys} | تایید: ${queueState.verified}`;
      writeLog('SUCCESS', 'QUEUE', `Queue done — ${queueState.success} ok, ${queueState.failed} fail, ${queueState.keys} keys`);
      sendWebhook('queue.complete', { success: queueState.success, failed: queueState.failed, skipped: queueState.skipped, keys: queueState.keys, verified: queueState.verified });
    }
    queueState.endedAt = new Date().toISOString();
    saveScanCache();
  } catch (e) {
    queueState.status = 'error';
    queueState.message = e.message;
    queueState.endedAt = new Date().toISOString();
    writeLog('ERROR', 'QUEUE', `Processing error: ${e.message}`);
  }
}

app.post('/api/queue/start', (req, res) => {
  if (queueState.status === 'running' || queueState.status === 'discovering') return res.json({ ok: false, error: 'صف در حال اجراست' });
  const arcs = req.body?.arcs || [];
  const options = req.body?.options || {};
  if (!Array.isArray(arcs) || !arcs.length) return res.json({ ok: false, error: 'آرک/فصلی برای پردازش نیست' });
  const active = getActiveAccounts();
  if (!active.length) return res.json({ ok: false, error: 'حداقل یک اکانت لاگین لازم است' });
  if (options.pipeline) { startQueuePipeline(arcs, options); res.json({ ok: true, message: 'پایپ‌لاین شروع شد (کشف + پردازش همزمان)' }); }
  else { discoverQueueArcs(arcs, options); res.json({ ok: true, message: 'کشف آرک‌ها شروع شد' }); }
});

app.post('/api/queue/process', (req, res) => {
  if (queueState.status === 'running' || queueState.status === 'discovering') return res.json({ ok: false, error: 'پردازش در حال اجراست' });
  if (queueState.status !== 'ready') return res.json({ ok: false, error: 'اول آرک‌ها را کشف کنید' });
  const options = req.body?.options || {};
  processQueueTasks(options);
  res.json({ ok: true, message: 'پردازش شروع شد' });
});

app.post('/api/queue/stop', (req, res) => {
  if (queueState.status === 'running' || queueState.status === 'discovering') { queueState.status = 'stopped'; queueState.message = 'صف توسط کاربر متوقف شد'; }
  res.json({ ok: true });
});
app.get('/api/queue/status', (req, res) => { res.json({ ok: true, ...queueState }); });

// =====================================================================
// ARCHIVE SYSTEM
// =====================================================================
app.get('/api/archive/list', (req, res) => {
  try {
    const files = fs.readdirSync(ARCHIVE_DIR).filter(f => f.endsWith('.json')).map(f => { const p = join(ARCHIVE_DIR, f); const st = fs.statSync(p); return { file: f, size: st.size, mtime: st.mtime }; }).sort((a, b) => new Date(b.mtime) - new Date(a.mtime));
    res.json({ ok: true, archives: files });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

app.post('/api/archive/create', (req, res) => {
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const file = join(ARCHIVE_DIR, `archive-${stamp}.json`);
    const payload = { version: 47, createdAt: new Date().toISOString(), library, scanPrograms: Array.from(scanState.programs.values()).slice(-30000), settings: readJsonSafe(SETTINGS_PATH, {}), spData };
    writeJsonAtomic(file, payload);
    writeLog('SUCCESS', 'ARCHIVE', `Created: ${file.split(/[\\/]/).pop()}`);
    res.json({ ok: true, file: file.split(/[\\/]/).pop(), size: fs.statSync(file).size, message: 'آرشیو ساخته شد' });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

app.post('/api/archive/restore', (req, res) => {
  try {
    const safe = String(req.body?.file || '').split(/[\\/]/).pop();
    const restoreLibrary = req.body?.restoreLibrary !== false;
    const restoreScan = req.body?.restoreScan === true;
    const restoreSP = req.body?.restoreSP === true;
    if (!safe) return res.json({ ok: false, error: 'فایل آرشیو مشخص نیست' });
    const p = join(ARCHIVE_DIR, safe);
    if (!fs.existsSync(p)) return res.json({ ok: false, error: 'آرشیو پیدا نشد' });
    const data = JSON.parse(fs.readFileSync(p, 'utf8'));
    if (restoreLibrary && data.library && data.library.anime) { library = data.library; saveLibrary(library); rebuildVodIndex(); }
    if (restoreScan && Array.isArray(data.scanPrograms)) { scanState.programs.clear(); for (const item of data.scanPrograms) { if (item && item.publicId) scanState.programs.set(item.publicId, item); } saveScanCache(); }
    if (restoreSP && data.spData) { spData = data.spData; saveSP(spData); }
    writeLog('SUCCESS', 'ARCHIVE', `Restored: ${safe}`);
    res.json({ ok: true, message: 'آرشیو بازیابی شد', stats: libraryStats() });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

app.get('/api/archive/download', (req, res) => {
  const safe = String(req.query.file || '').split(/[\\/]/).pop();
  const p = join(ARCHIVE_DIR, safe);
  if (!safe || !fs.existsSync(p)) return res.status(404).json({ ok: false, error: 'Not found' });
  res.download(p);
});

app.post('/api/archive/delete', (req, res) => {
  try {
    const safe = String(req.body?.file || '').split(/[\\/]/).pop();
    const p = join(ARCHIVE_DIR, safe);
    if (!safe || !fs.existsSync(p)) return res.json({ ok: false, error: 'Not found' });
    fs.unlinkSync(p);
    res.json({ ok: true, message: 'آرشیو حذف شد' });
  } catch (e) { res.json({ ok: false, error: e.message }); }
});

app.get('/api/archive/auto-status', (req, res) => { res.json({ ok: true, ...archiveAutoState }); });
app.post('/api/archive/auto-toggle', (req, res) => {
  archiveAutoState.enabled = !archiveAutoState.enabled;
  if (archiveAutoState.enabled) addLog('🗄 آرشیو خودکار فعال شد');
  else { addLog('🗄 آرشیو خودکار غیرفعال شد'); archiveAutoState.nextRun = null; }
  scheduleAutoArchive();
  res.json({ ok: true, enabled: archiveAutoState.enabled });
});
app.post('/api/archive/auto-interval', (req, res) => {
  const minutes = Number(req.body?.minutes);
  if (!minutes || minutes < 15 || minutes > 10080) return res.json({ ok: false, error: 'بازه 15 تا 10080 دقیقه' });
  archiveAutoState.intervalMinutes = minutes;
  scheduleAutoArchive();
  res.json({ ok: true, intervalMinutes: minutes });
});

async function runAutoArchive() {
  try {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const file = join(ARCHIVE_DIR, `auto-archive-${stamp}.json`);
    const payload = { version: 47, createdAt: new Date().toISOString(), auto: true, library, scanPrograms: Array.from(scanState.programs.values()).slice(-30000), settings: readJsonSafe(SETTINGS_PATH, {}), spData };
    writeJsonAtomic(file, payload);
    archiveAutoState.lastRun = new Date().toISOString();
    addLog('🗄 آرشیو خودکار ذخیره شد');
  } catch (e) { addLog(`❌ آرشیو خودکار: ${e.message}`); }
}

function scheduleAutoArchive() {
  if (archiveAutoTimer) clearTimeout(archiveAutoTimer);
  if (!archiveAutoState.enabled) { archiveAutoState.nextRun = null; return; }
  const ms = archiveAutoState.intervalMinutes * 60 * 1000;
  archiveAutoState.nextRun = new Date(Date.now() + ms).toISOString();
  archiveAutoTimer = setTimeout(async () => { await runAutoArchive(); scheduleAutoArchive(); }, ms);
}
scheduleAutoArchive();

app.post('/api/scan/cache-save', (req, res) => { saveScanCache(); res.json({ ok: true, size: scanState.programs.size }); });
app.post('/api/scan/cache-load', (req, res) => { loadScanCache(); res.json({ ok: true, size: scanState.programs.size }); });

// =====================================================================
// OFFLINE PLAYER
// =====================================================================
app.get('/offline', (req, res) => {
  const cookies = parseAuthCookies(req);
  const token = cookies.session_token || req.headers['x-session-token'];
  if (!isValidSession(token)) return res.redirect('/login.html');
  res.sendFile(join(__dirname, 'offline-player.html'), (err) => { if (err) res.status(404).send('offline-player.html not found'); });
});

app.get('/api/offline/library', (req, res) => {
  const items = [];
  for (const [animeId, anime] of Object.entries(library.anime || {})) {
    for (const [arcKey, arc] of Object.entries(anime.arcs || {})) {
      for (const [epKey, ep] of Object.entries(arc.episodes || {})) {
        if ((ep.keys || []).length > 0 && ep.vod) {
          items.push({ animeId, arcKey, epKey, animeTitle: anime.title || '', arcTitle: arc.title || '', seasonNumber: arc.seasonNumber || 1, number: ep.number || Number(epKey), title: ep.title || '', vod: ep.vod, m3u8: ep.m3u8 || '', poster: ep.poster || '', keys: ep.keys || [], subtitleFa: ep.subtitleFa || '', subtitleEn: ep.subtitleEn || '' });
        }
      }
    }
  }
  items.sort((a, b) => String(a.animeTitle).localeCompare(String(b.animeTitle), 'fa') || a.seasonNumber - b.seasonNumber || a.number - b.number);
  res.json({ ok: true, total: items.length, items });
});

app.get('/api/offline/key', (req, res) => {
  const hex = req.query.hex;
  if (!hex || !/^[a-f0-9]{32}$/i.test(hex)) return res.status(400).send('Invalid key hex');
  const buf = Buffer.from(hex, 'hex');
  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Cache-Control', 'public, max-age=86400');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.send(buf);
});

app.get('/api/offline/playlist', async (req, res) => {
  const vod = req.query.vod;
  const keysParam = req.query.keys;
  if (!vod) return res.status(400).send('vod required');
  const keys = keysParam ? keysParam.split(',').filter(k => /^[a-f0-9]{32}$/i.test(k)) : [];
  const libKeys = findLibraryKeysForVod(vod);
  const allKeys = keys.length ? keys : libKeys;
  const candidates = [`https://vod.anime-ninja.com/stream/${vod}/master.m3u8`, `https://vod.anime-ninja.com/stream/${vod}/index.m3u8`];
  let text = null; let used = null;
  for (const u of candidates) {
    try { const r = await fetch(u, { headers: { 'User-Agent': UA } }); if (r.ok) { const t = await r.text(); if (t.includes('#EXTM3U')) { text = t; used = u; break; } } } catch (e) {}
  }
  if (!text) return res.status(404).send('Playlist not found');
  let base = used.substring(0, used.lastIndexOf('/') + 1);
  if (text.includes('#EXT-X-STREAM-INF')) {
    const L = text.split('\n');
    let best = null; let bw = -1;
    for (let i = 0; i < L.length; i++) {
      if (L[i].includes('#EXT-X-STREAM-INF')) {
        const b = parseInt((L[i].match(/BANDWIDTH=(\d+)/) || [])[1] || '0', 10);
        const nx = (L[i + 1] || '').trim();
        if (nx && b > bw) { bw = b; best = nx; }
      }
    }
    if (best) {
      const v = best.startsWith('http') ? best : base + best;
      try { const r2 = await fetch(v, { headers: { 'User-Agent': UA } }); if (r2.ok) { const t2 = await r2.text(); if (t2.includes('#EXTM3U')) { text = t2; base = v.substring(0, v.lastIndexOf('/') + 1); } } } catch (e) {}
    }
  }
  const fixed = rewriteM3u8({ text, baseUrl: base, offlineKeys: allKeys, tokenMap: {} });
  res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
  res.setHeader('Cache-Control', 'no-cache');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.send(fixed);
});

// =====================================================================
// OFFLINE SUBTITLES
// =====================================================================
app.get('/api/offline/subtitle/:lang', async (req, res) => {
  const vod = req.query.vod;
  const lang = req.params.lang === 'en' ? 'en' : 'fa';
  if (!vod) return res.status(400).send('vod required');
  const found = findEpisodeByVod(vod);
  if (!found) return res.status(404).send('Episode not found');
  const subUrl = lang === 'en' ? found.ep.subtitleEn : found.ep.subtitleFa;
  if (!subUrl) return res.status(404).send('Subtitle not available');
  try {
    const r = await fetch(subUrl, { headers: SRC_HEADERS }, 15000);
    if (!r.ok) return res.status(r.status).send('Subtitle fetch failed');
    let text = await r.text();
    text = applyBrandRules(text);
    res.setHeader('Content-Type', 'text/vtt; charset=utf-8');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    res.send(text);
  } catch (e) {
    res.status(502).send('Subtitle proxy error');
  }
});

// =====================================================================
// CATEGORY SCAN — Persian category support
// =====================================================================
const CATEGORY_BASE = 'https://www.anime-ninja.com/category';

async function fetchCategoryPage(url) {
  try {
    const acc = getAccountForTask('scan');
    const r = await fetchWithRetry(url, { headers: apiHeaders(acc, { 'Accept': 'text/html,application/xhtml+xml', 'Accept-Language': 'fa-IR,fa;q=0.9,en-US;q=0.8,en;q=0.7' }) });
    if (!r || !r.ok) return null;
    return await r.text();
  } catch (e) { return null; }
}

function extractProgramsFromCategoryHTML(html) {
  const programs = [];
  const linkRegex = /href=["']\/watch\/([a-zA-Z0-9]+)\/([a-zA-Z0-9-]+)["']/gi;
  const seen = new Set();
  let m;
  while ((m = linkRegex.exec(html)) !== null) {
    const publicId = m[1]; const slug = m[2];
    const key = `${publicId}|${slug}`;
    if (seen.has(key)) continue;
    seen.add(key);
    const beforeSlice = html.slice(Math.max(0, m.index - 2000), m.index);
    const afterSlice = html.slice(m.index, Math.min(html.length, m.index + 1000));
    const context = beforeSlice + afterSlice;
    let poster = '';
    const posterMatch = context.match(/(?:poster_url|cover_image|background-image:\s*url\(["']?|src=["'])(https?:\/\/[^"')\s]+?\.(?:jpg|png|webp)[^"')\s]*)/i);
    if (posterMatch) poster = normPoster(posterMatch[1]);
    let title = '';
    const titleMatch = context.match(/<h[34][^>]*>([^<]+)<\/h[34]>/i) || context.match(/title=["']([^"']+)["']/i) || context.match(/alt=["']([^"']+)["']/i);
    if (titleMatch) title = titleMatch[1].trim();
    programs.push({ publicId, slug, title, poster });
  }
  return programs;
}

function extractPaginationLinks(html) {
  const nextLinks = [];
  const relNext = html.match(/rel=["']next["'][^>]*href=["']([^"']+)["']/i) || html.match(/href=["']([^"']+)["'][^>]*rel=["']next["']/i);
  if (relNext) nextLinks.push(relNext[1]);
  const pageLinks = [...html.matchAll(/href=["']([^"']*(?:\?page=\d+|\/page\/\d+)[^"']*)["']/gi)].map(m => m[1]);
  for (const pl of pageLinks) { if (!nextLinks.includes(pl)) nextLinks.push(pl); }
  return [...new Set(nextLinks)];
}

async function startCategoryScan() {
  if (scanState.status === 'running') return;
  scanState.status = 'running';
  scanState.message = '📂 اسکن دسته‌بندی‌ها...';
  writeLog('INFO', 'SCAN', 'Starting category scan');
  const active = getActiveAccounts();
  if (!active.length) { scanState.status = 'error'; scanState.message = 'حداقل یک اکانت لاگین لازم است'; return; }
  const indexHtml = await fetchCategoryPage(CATEGORY_BASE);
  if (!indexHtml) { scanState.status = 'error'; scanState.message = '❌ صفحه دسته‌بندی اصلی دریافت نشد'; return; }
  const categoryUrls = new Set([CATEGORY_BASE]);
  const catLinkRegex = /href=["'](\/category\/[^"']+?)["']/gi;
  let cm;
  while ((cm = catLinkRegex.exec(indexHtml)) !== null) {
    const catPath = cm[1];
    const fullUrl = catPath.startsWith('http') ? catPath : `https://${H}${catPath}`;
    categoryUrls.add(fullUrl);
  }
  scanState.message = `📂 ${categoryUrls.size} دسته‌بندی یافت شد...`;
  writeLog('INFO', 'SCAN', `Found ${categoryUrls.size} categories`);
  const allPrograms = new Map();
  let pagesCrawled = 0;
  const maxPagesPerCategory = 20;
  for (const catUrl of categoryUrls) {
    if (scanState.status !== 'running') break;
    let currentUrl = catUrl; let pageCount = 0;
    while (currentUrl && pageCount < maxPagesPerCategory) {
      if (scanState.status !== 'running') break;
      const html = await fetchCategoryPage(currentUrl);
      if (!html) break;
      const programs = extractProgramsFromCategoryHTML(html);
      const categoryName = catUrl.replace(CATEGORY_BASE, '').replace(/^\//, '').split('/')[0] || 'general';
      for (const p of programs) {
        if (!allPrograms.has(p.publicId)) {
          allPrograms.set(p.publicId, { publicId: p.publicId, slug: p.slug, title: p.title || '', poster: p.poster || '', categories: new Set([categoryName]) });
        } else {
          const existing = allPrograms.get(p.publicId);
          existing.categories.add(categoryName);
          if (!existing.title && p.title) existing.title = p.title;
          if (!existing.poster && p.poster) existing.poster = p.poster;
        }
      }
      pagesCrawled++;
      if (pagesCrawled % 10 === 0) scanState.message = `📂 اسکن دسته‌بندی: ${pagesCrawled} صفحه | ${allPrograms.size} انیمه`;
      const paginationLinks = extractPaginationLinks(html);
      const nextPage = paginationLinks.find(l => { const normalized = l.startsWith('http') ? l : `https://${H}${l}`; return normalized !== currentUrl && (normalized.includes('?page=') || normalized.includes('/page/')); });
      if (nextPage) { currentUrl = nextPage.startsWith('http') ? nextPage : `https://${H}${nextPage}`; pageCount++; await new Promise(r => setTimeout(r, jitter(300))); }
      else break;
    }
    await new Promise(r => setTimeout(r, jitter(500)));
  }
  let added = 0;
  for (const [publicId, prog] of allPrograms) {
    if (!scanState.programs.has(publicId)) {
      scanState.programs.set(publicId, { publicId: prog.publicId, title: prog.title || prog.publicId, slug: prog.slug || '', poster: prog.poster || '', isVip: false, allSlugs: [prog.slug].filter(Boolean), arcs: [], sections: ['category', ...Array.from(prog.categories)] });
      added++;
    } else {
      const existing = scanState.programs.get(publicId);
      for (const cat of prog.categories) { if (!existing.sections.includes(cat)) existing.sections.push(cat); }
      if (!existing.sections.includes('category')) existing.sections.push('category');
      if (!existing.title && prog.title) existing.title = prog.title;
      if (!existing.poster && prog.poster) existing.poster = prog.poster;
    }
  }
  if (scanState.status === 'running') { scanState.status = 'done'; scanState.message = `✅ اسکن دسته‌بندی کامل شد! ${added} انیمه جدید (مجموع: ${scanState.programs.size})`; saveScanCache(); writeLog('SUCCESS', 'SCAN', `Category scan done — ${added} added, total: ${scanState.programs.size}`); }
  else if (scanState.status === 'stopped') scanState.message = `⏹ اسکن دسته‌بندی متوقف شد. ${added} انیمه اضافه شد.`;
}

app.post('/api/scan-categories', async (req, res) => {
  if (scanState.status === 'running') return res.json({ ok: false, error: 'اسکن دیگری در حال اجراست' });
  startCategoryScan();
  res.json({ ok: true, message: 'اسکن دسته‌بندی شروع شد' });
});
app.get('/api/scan-categories/status', (req, res) => { res.json({ ok: true, status: scanState.status, message: scanState.message, totalPrograms: scanState.programs.size }); });

// =====================================================================
// LOGIN PAGE + START
// =====================================================================
app.get('/login.html', (req, res) => {
  res.send(`<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Login</title><style>*{box-sizing:border-box;font-family:Segoe UI,Tahoma,sans-serif}body{margin:0;background:#070b11;color:#eaf2ff;display:flex;align-items:center;justify-content:center;min-height:100vh}.box{background:rgba(17,24,39,0.94);border:1px solid rgba(148,163,184,0.18);border-radius:18px;padding:30px;width:360px;box-shadow:0 12px 40px rgba(0,0,0,0.35)}h1{margin:0 0 20px;font-size:20px}input{width:100%;background:rgba(7,12,20,0.82);color:#eaf2ff;border:1px solid rgba(148,163,184,0.18);border-radius:12px;padding:12px;outline:none;margin-bottom:12px}button{width:100%;background:linear-gradient(90deg,rgba(34,211,238,0.25),rgba(59,130,246,0.25));border:1px solid rgba(34,211,238,0.65);color:#fff;border-radius:12px;padding:12px;cursor:pointer;font-size:14px}button:hover{transform:translateY(-1px)}</style></head><body><div class="box"><h1>🔐 ورود به پنل</h1><input type="password" id="pw" placeholder="رمز عبور" onkeydown="if(event.key==='Enter')doLogin()"><button onclick="doLogin()">ورود</button></div><script>async function doLogin(){const p=document.getElementById('pw').value;const r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:p})});if(r.ok){location.href='/'}else{alert('رمز اشتباه')}}</script></body></html>`);
});

app.get('/', (req, res) => { res.sendFile(join(__dirname, 'index.html')); });

app.listen(PORT, '0.0.0.0', () => {
  writeLog('SUCCESS', 'SYSTEM', `🚀 Anime Worker v47 on port ${PORT}`);
  writeLog('INFO', 'SYSTEM', `📁 Library: ${Object.keys(library.anime).length} anime, ${vodKeyIndex.size} VOD entries`);
  writeLog('INFO', 'SYSTEM', `📝 SP: ${Object.keys(spData.anime).length} metadata entries`);
  writeLog('INFO', 'SYSTEM', `🔍 Scan cache: ${scanState.programs.size} programs`);
  writeLog('INFO', 'SYSTEM', `👥 Accounts: ${MAX_ACCOUNTS} slots | Active: ${getActiveAccounts().length}`);
  writeLog('INFO', 'SYSTEM', `🔗 Internal API: /api/internal/library, /api/internal/sp`);
  writeLog('INFO', 'SYSTEM', `🔐 Auth: enabled (password protected)`);
  writeLog('INFO', 'SYSTEM', `📝 Logs: /api/logs, /api/logs/search`);
  writeLog('SUCCESS', 'SYSTEM', `🚀 Anime Worker v47 — UNIT 1`);
  writeLog('INFO', 'SYSTEM', `📡 Port: ${PORT}`);
  writeLog('INFO', 'SYSTEM', `👥 Accounts: ${MAX_ACCOUNTS} slots | Active: ${getActiveAccounts().length}`);
  writeLog('INFO', 'SYSTEM', `🔗 Internal API: /api/internal/library, /api/internal/sp`);
  writeLog('INFO', 'SYSTEM', `🔐 Auth: enabled (password protected)`);
  writeLog('INFO', 'SYSTEM', `📝 Logging: worker.log + /api/logs`);
  writeLog('INFO', 'SYSTEM', `🔄 Metadata: reset + re-fetch supported`);
  writeLog('INFO', 'SYSTEM', `🔧 Repair: selective + subtitle priority`);
  writeLog('INFO', 'SYSTEM', `📡 Auto-discovery: airing detection`);
  writeLog('INFO', 'SYSTEM', `🐛 Bug fixes: parseEpisodesFromPage async, name resolution, 4 accounts`);
});