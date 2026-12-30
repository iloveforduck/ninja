// =====================================================================
// server2.js — UNIT 2: STREAM PROXY + WATERMARK + METADATA
// Port: 4000 | Storage: NONE | All in-memory
// =====================================================================

import express from 'express';
import fetch from 'node-fetch';
import fs from 'fs';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { dirname, join } from 'path';
import { Readable } from 'stream';
import { WebSocketServer } from 'ws';
import {
  UA, SRC_HEADERS, SOURCE_HOSTS, isSourceHost, fetchT,
  getEncKey, encryptKey, decryptKey, encryptKeysInPlace, decryptKeysForUse,
  writeJsonAtomic, applyBrandRules, secToVtt, injectVttWatermark, generateWatermarkVtt
} from './lib/shared.js';
import { getDomains } from './lib/domains.js';

const D = getDomains();

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);

const PORT = 4000;
const UNIT1 = 'http://localhost:3000';
const PUBLIC_DOMAIN = process.env.PUBLIC_DOMAIN || 'https://vod.anime-ninja.com';
const PUBLIC_BASE = process.env.PUBLIC_BASE || 'https://vod.anime-ninja.com';
const API_BASE = process.env.API_BASE || 'https://api.anime-ninja.com';
const SITE_BASE = process.env.SITE_BASE || 'https://anime-ninja.com';
const SYNC_SECRET = process.env.SYNC_SECRET || '';
const KEY_ENC_SECRET = process.env.KEY_ENC_SECRET || '';
const SYNC_WEBHOOK = process.env.SYNC_WEBHOOK || 'https://api.anime-ninja.com/webhooks/unit2';
const DUOBIN_ADMIN_PASSWORD = '1234';
const DUOBIN_ADMIN_HASH = crypto.createHash('sha256').update(DUOBIN_ADMIN_PASSWORD).digest('hex');

// Local file paths for fallback
const LIB_PATH = join(__dirname, 'library.json');
const SP_PATH = join(__dirname, 'SP.json');
const LOG_PATH = join(__dirname, 'worker2.log');

// =====================================================================
// LOGGING SYSTEM
// =====================================================================
const logBuffer = [];
let logFlushTimer = null;

function writeLog(level, category, msg, data = null) {
  const timestamp = new Date().toISOString();
  let entry = `[${timestamp}] ${level} [${category}] ${msg}`;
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
// SHARP (اختیاری) — لوگو روی پوستر
// =====================================================================
let sharp = null;
let logoBuffer = null;
try {
  const mod = await import('sharp');
  sharp = mod.default;
  const logoPath = join(__dirname, 'logo.png');
  if (fs.existsSync(logoPath)) {
    logoBuffer = await sharp(logoPath).resize({ height: 60 }).png().toBuffer();
    writeLog('INFO', 'LOGO', 'Logo loaded for poster watermark');
  }
} catch (e) {
  writeLog('WARN', 'LOGO', 'sharp not available — poster logo disabled');
}

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Headers', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, OPTIONS');
  if (req.method === 'OPTIONS') return res.sendStatus(200);
  next();
});

// =====================================================================
// HEALTH CHECK
// =====================================================================
app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'unit2',
    port: PORT,
    unit1: UNIT1,
    libraryLoaded: libOk,
    spLoaded: spLoaded,
    vodIndexSize: vodIndex.size,
    duobinSessions: duobinSessions.size,
    uptime: process.uptime(),
    timestamp: new Date().toISOString()
  });
});

// =====================================================================
// LIBRARY CACHE — از واحد ۱
// =====================================================================
let library = { anime: {} };
let libOk = false;

let vodIndex = new Map();

function loadLibraryLocal() {
  try {
    if (fs.existsSync(LIB_PATH)) {
      const data = JSON.parse(fs.readFileSync(LIB_PATH, 'utf8'));
      return data;
    }
  } catch (e) {}
  return { anime: {} };
}

function loadSPLocal() {
  try {
    if (fs.existsSync(SP_PATH)) {
      const data = JSON.parse(fs.readFileSync(SP_PATH, 'utf8'));
      return data;
    }
  } catch (e) {}
  return { version: 1, updatedAt: null, anime: {} };
}

function rebuildVodIndex() {
  vodIndex.clear();
  for (const [animeId, anime] of Object.entries(library.anime || {})) {
    for (const [arcKey, arc] of Object.entries(anime.arcs || {})) {
      for (const [epKey, ep] of Object.entries(arc.episodes || {})) {
        if (ep.vod) {
          vodIndex.set(ep.vod, { animeId, arcKey, epKey, anime, arc, ep });
        }
      }
    }
  }
  writeLog('INFO', 'VOD', `VOD index rebuilt: ${vodIndex.size} entries`);
}

async function loadLibrary() {
  // Try loading from UNIT 1 first
  for (let i = 0; i < 5; i++) {
    try {
      const r = await fetchT(`${UNIT1}/api/internal/library`, {}, 10000);
      const d = await r.json();
      if (d.ok && d.library) {
        library = d.library;
        libOk = true;
        rebuildVodIndex();
        writeLog('INFO', 'LIBRARY', `Library loaded from UNIT1: ${d.stats?.anime || 0} anime, ${d.stats?.episodes || 0} episodes`);
        return;
      }
    } catch (e) {
      writeLog('ERROR', 'LIBRARY', `Library load attempt ${i + 1} from UNIT1 failed: ${e.message}`);
      await new Promise(r => setTimeout(r, 3000));
    }
  }
  
  // Fallback: load from local file
  writeLog('WARN', 'LIBRARY', 'UNIT1 unavailable, loading library from local file...');
  library = loadLibraryLocal();
  libOk = true;
  rebuildVodIndex();
  writeLog('INFO', 'LIBRARY', `Library loaded from local file: ${Object.keys(library.anime || {}).length} anime`);
}

function findByVod(vod) {
  return vodIndex.get(vod) || null;
}

loadLibrary();
setInterval(loadLibrary, 60000);

// =====================================================================
// METADATA CACHE — از واحد ۱
// =====================================================================
let spCache = { anime: {} };
let spLoaded = false;

async function loadSP() {
  // Try loading from UNIT 1 first
  for (let i = 0; i < 5; i++) {
    try {
      const r = await fetchT(`${UNIT1}/api/internal/sp`, {}, 10000);
      const d = await r.json();
      if (d.ok && d.sp) {
        spCache = d.sp;
        spLoaded = true;
        writeLog('INFO', 'SP', `SP loaded from UNIT1: ${Object.keys(d.sp.anime || {}).length} anime metadata`);
        return;
      }
    } catch (e) {
      writeLog('ERROR', 'SP', `SP load attempt ${i + 1} from UNIT1 failed: ${e.message}`);
      await new Promise(r => setTimeout(r, 3000));
    }
  }
  
  // Fallback: load from local file
  writeLog('WARN', 'SP', 'UNIT1 unavailable, loading SP from local file...');
  spCache = loadSPLocal();
  spLoaded = true;
  writeLog('INFO', 'SP', `SP loaded from local file: ${Object.keys(spCache.anime || {}).length} anime metadata`);
}

loadSP();
setInterval(loadSP, 60000);

// =====================================================================
// WATERMARK TOKEN SYSTEM
// =====================================================================
const WM_SECRET = crypto.randomBytes(32).toString('hex');
const wmTokens = new Map();

function generateWmToken(vod, ip) {
  const raw = `${vod}:${Date.now()}:${ip || 'unknown'}:${WM_SECRET}`;
  const token = crypto.createHash('sha256').update(raw).digest('hex').slice(0, 24);

  wmTokens.set(token, {
    vod,
    token,
    createdAt: Date.now(),
    ip: ip || 'unknown',
    expires: Date.now() + (6 * 3600 * 1000)
  });

  if (wmTokens.size > 5000) {
    const now = Date.now();
    for (const [k, v] of wmTokens.entries()) {
      if (now > v.expires) wmTokens.delete(k);
    }
  }

  return token;
}

function verifyWmToken(vod, token) {
  if (!token) return false;
  const entry = wmTokens.get(token);
  if (!entry) return false;
  if (Date.now() > entry.expires) {
    wmTokens.delete(token);
    return false;
  }
  return entry.vod === vod;
}

// =====================================================================
// VTT WATERMARK HELPERS (from shared)
// =====================================================================
// secToVtt, injectVttWatermark, generateWatermarkVtt imported from lib/shared.js

// =====================================================================
// DUOBIN — دو پخش همزمان با کنترل مدیر
// =====================================================================
const duobinSessions = new Map(); // sessionId -> { adminWs, viewers: Set<ws>, state: { vod, currentTime, playing, duration }, adminAuthed: boolean }

function createDuobinSession(sessionId) {
  if (!duobinSessions.has(sessionId)) {
    duobinSessions.set(sessionId, {
      adminWs: null,
      viewers: new Set(),
      state: { vod: null, currentTime: 0, playing: false, duration: 0 },
      adminAuthed: false,
    });
  }
  return duobinSessions.get(sessionId);
}

function broadcastToSession(sessionId, message, excludeWs = null) {
  const session = duobinSessions.get(sessionId);
  if (!session) return;
  
  const data = JSON.stringify(message);
  [...session.viewers, session.adminWs].filter(Boolean).forEach(ws => {
    if (ws !== excludeWs && ws.readyState === 1) {
      ws.send(data);
    }
  });
}

function handleDuobinWS(ws, req, sessionId) {
  const session = createDuobinSession(sessionId);
  let isAdmin = false;
  let authed = false;

  ws.on('message', (data) => {
    try {
      const msg = JSON.parse(data.toString());
      
      switch (msg.type) {
        case 'auth': {
          if (msg.password && crypto.createHash('sha256').update(msg.password).digest('hex') === DUOBIN_ADMIN_HASH) {
            authed = true;
            isAdmin = true;
            session.adminWs = ws;
            session.adminAuthed = true;
            ws.send(JSON.stringify({ type: 'auth_ok', admin: true, state: session.state }));
          } else {
            authed = true;
            isAdmin = false;
            session.viewers.add(ws);
            ws.send(JSON.stringify({ type: 'auth_ok', admin: false, state: session.state }));
          }
          break;
        }
        
        case 'set_vod': {
          if (!isAdmin || !session.adminAuthed) {
            ws.send(JSON.stringify({ type: 'error', message: 'فقط مدیر می‌تواند ویدیو تنظیم کند' }));
            return;
          }
          session.state.vod = msg.vod;
          session.state.currentTime = 0;
          session.state.playing = false;
          session.state.duration = 0;
          broadcastToSession(sessionId, { type: 'state_update', state: session.state });
          break;
        }
        
        case 'play': {
          if (!isAdmin || !session.adminAuthed) {
            ws.send(JSON.stringify({ type: 'error', message: 'فقط مدیر می‌تواند پخش کند' }));
            return;
          }
          session.state.playing = true;
          session.state.currentTime = msg.currentTime ?? session.state.currentTime;
          broadcastToSession(sessionId, { type: 'state_update', state: session.state });
          break;
        }
        
        case 'pause': {
          if (!isAdmin || !session.adminAuthed) {
            ws.send(JSON.stringify({ type: 'error', message: 'فقط مدیر می‌تواند مکث کند' }));
            return;
          }
          session.state.playing = false;
          session.state.currentTime = msg.currentTime ?? session.state.currentTime;
          broadcastToSession(sessionId, { type: 'state_update', state: session.state });
          break;
        }
        
        case 'seek': {
          if (!isAdmin || !session.adminAuthed) {
            ws.send(JSON.stringify({ type: 'error', message: 'فقط مدیر می‌تواند جابجا کند' }));
            return;
          }
          session.state.currentTime = msg.currentTime;
          session.state.playing = msg.playing ?? session.state.playing;
          broadcastToSession(sessionId, { type: 'state_update', state: session.state });
          break;
        }
        
        case 'time_update': {
          if (!isAdmin || !session.adminAuthed) {
            ws.send(JSON.stringify({ type: 'error', message: 'فقط مدیر می‌تواند زمان آپدیت کند' }));
            return;
          }
          session.state.currentTime = msg.currentTime;
          session.state.duration = msg.duration ?? session.state.duration;
          broadcastToSession(sessionId, { type: 'time_update', currentTime: session.state.currentTime, duration: session.state.duration });
          break;
        }
        
        case 'sync_request': {
          ws.send(JSON.stringify({ type: 'state_update', state: session.state }));
          break;
        }
        
        case 'ping': {
          ws.send(JSON.stringify({ type: 'pong' }));
          break;
        }
      }
    } catch (e) {
      writeLog('ERROR', 'DUOBIN', `WS error: ${e.message}`);
    }
  });

  ws.on('close', () => {
    if (isAdmin) {
      session.adminWs = null;
      session.adminAuthed = false;
    } else {
      session.viewers.delete(ws);
    }
    // Cleanup empty sessions after 5 minutes
    if (!session.adminWs && session.viewers.size === 0) {
      setTimeout(() => {
        const s = duobinSessions.get(sessionId);
        if (s && !s.adminWs && s.viewers.size === 0) {
          duobinSessions.delete(sessionId);
        }
      }, 5 * 60 * 1000);
    }
  });
}

// =====================================================================
// STATIC
// =====================================================================
app.get('/', (req, res) => res.sendFile(join(__dirname, 'unit2.html')));
app.get('/player', (req, res) => res.sendFile(join(__dirname, 'player2.html')));
app.get('/player2.html', (req, res) => res.sendFile(join(__dirname, 'player2.html')));

app.get('/duobin', (req, res) => res.sendFile(join(__dirname, 'duobin.html')));
app.get('/duobin.html', (req, res) => res.sendFile(join(__dirname, 'duobin.html')));

app.get('/logo.png', (req, res) => {
  const p = join(__dirname, 'logo.png');
  if (fs.existsSync(p)) {
    res.setHeader('Content-Type', 'image/png');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.sendFile(p);
  } else res.status(404).send('Logo not found');
});

// =====================================================================
// API — آمار و لیست
// =====================================================================
app.get('/api/library', (req, res) => {
  let a = 0, ar = 0, ep = 0, k = 0, playable = 0;
  for (const x of Object.values(library.anime || {})) {
    a++;
    for (const y of Object.values(x.arcs || {})) {
      ar++;
      for (const z of Object.values(y.episodes || {})) {
        ep++;
        k += (z.keys || []).length;
        if (z.vod && (z.keys || []).length > 0) playable++;
      }
    }
  }
  res.json({ ok: true, stats: { anime: a, arcs: ar, episodes: ep, keys: k, playable }, loaded: libOk, spLoaded });
});

app.get('/api/anime', (req, res) => {
  const list = [];
  for (const [id, anime] of Object.entries(library.anime || {})) {
    const arcs = {};
    let firstPoster = '';
    for (const [arcKey, arc] of Object.entries(anime.arcs || {})) {
      const playableEps = Object.values(arc.episodes || {})
        .filter(ep => ep.vod && (ep.keys || []).length > 0);
      if (playableEps.length > 0) {
        if (!firstPoster && playableEps[0].poster) firstPoster = playableEps[0].poster;
        arcs[arcKey] = {
          title: arc.title || arcKey,
          seasonNumber: arc.seasonNumber || 1,
          episodes: playableEps.length
        };
      }
    }
    if (Object.keys(arcs).length) {
      const meta = spCache.anime?.[id];
      list.push({
        id,
        title: anime.title || id,
        poster: firstPoster ? `/poster/by-vod/${encodeURIComponent(firstPoster)}` : '',
        arcs,
        description: meta?.description || '',
        categories: meta?.categories || [],
        status: meta?.status || '',
        year: meta?.year || null,
        rating: meta?.rating || null
      });
    }
  }
  res.json({ ok: true, total: list.length, anime: list });
});

app.get('/api/anime/:id/:arc', (req, res) => {
  const anime = library.anime?.[req.params.id];
  if (!anime) return res.status(404).json({ ok: false, error: 'Anime not found' });
  const arc = anime.arcs?.[req.params.arc];
  if (!arc) return res.status(404).json({ ok: false, error: 'Arc not found' });

  const episodes = [];
  for (const [epKey, ep] of Object.entries(arc.episodes || {})) {
    if (ep.vod && (ep.keys || []).length > 0) {
      episodes.push({
        key: epKey,
        number: ep.number || epKey,
        title: ep.title || `قسمت ${epKey}`,
        vod: ep.vod,
        poster: ep.poster ? `/poster/${ep.vod}` : '',
        keysCount: (ep.keys || []).length,
        hasSubFa: !!ep.subtitleFa,
        hasSubEn: !!ep.subtitleEn
      });
    }
  }
  episodes.sort((a, b) => (a.number || 0) - (b.number || 0));

  const meta = spCache.anime?.[req.params.id];

  res.json({
    ok: true,
    animeTitle: anime.title,
    arcTitle: arc.title,
    episodes,
    description: meta?.description || '',
    categories: meta?.categories || [],
    status: meta?.status || '',
    year: meta?.year || null,
    rating: meta?.rating || null
  });
});

// =====================================================================
// METADATA ENDPOINTS
// =====================================================================
app.get('/api/meta/:animeId', (req, res) => {
  const meta = spCache.anime?.[req.params.animeId];
  if (!meta) return res.status(404).json({ ok: false, error: 'Metadata not found' });

  const anime = library.anime?.[req.params.animeId];
  const poster = anime?.poster || '';

  res.json({
    ok: true,
    id: req.params.animeId,
    title: meta.title || anime?.title || '',
    description: meta.description || '',
    categories: meta.categories || [],
    status: meta.status || '',
    year: meta.year || null,
    rating: meta.rating || null,
    poster: poster ? `/poster/anime/${req.params.animeId}` : '',
    episodesWithSpoiler: Object.keys(meta.episodes || {}).length
  });
});

app.get('/api/meta/:animeId/:arcSlug/:epNumber', (req, res) => {
  const meta = spCache.anime?.[req.params.animeId];
  if (!meta) return res.status(404).json({ ok: false, error: 'Not found' });

  const epId = `${req.params.arcSlug}:${req.params.epNumber}`;
  const epMeta = meta.episodes?.[epId];

  res.json({
    ok: true,
    animeId: req.params.animeId,
    episodeId: epId,
    title: epMeta?.title || '',
    spoiler: epMeta?.spoiler || ''
  });
});

app.get('/api/meta', (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 100, 500);
  const offset = Number(req.query.offset) || 0;

  const list = [];
  for (const [id, meta] of Object.entries(spCache.anime || {})) {
    const anime = library.anime?.[id];
    list.push({
      id,
      title: meta.title || anime?.title || id,
      description: (meta.description || '').substring(0, 150),
      categories: meta.categories || [],
      year: meta.year || null,
      rating: meta.rating || null,
      status: meta.status || '',
      poster: anime?.poster ? `/poster/anime/${id}` : ''
    });
  }

  list.sort((a, b) => String(a.title || '').localeCompare(String(b.title || ''), 'fa'));

  res.json({
    ok: true,
    total: list.length,
    limit,
    offset,
    count: list.slice(offset, offset + limit).length,
    anime: list.slice(offset, offset + limit),
    loaded: spLoaded
  });
});

// =====================================================================
// WEBHOOK CLIENT — ارسال نتیجه به سایت اصلی
// =====================================================================
let lastWebhookStatus = { success: null, timestamp: null, error: null };

async function sendWebhook(event, data = {}) {
  if (!SYNC_WEBHOOK || !SYNC_SECRET) return;
  const payload = {
    event,
    timestamp: new Date().toISOString(),
    source: 'unit2',
    version: 'v47',
    data
  };
  const headers = {
    'Content-Type': 'application/json',
    'X-Unit2-Secret': SYNC_SECRET,
    'X-Unit2-Version': 'v47'
  };
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const r = await fetchT(SYNC_WEBHOOK, {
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

app.get('/poster/anime/:animeId', async (req, res) => {
  const anime = library.anime?.[req.params.animeId];
  if (!anime?.poster) return res.status(404).send('No poster');
  try {
    const r = await fetchT(anime.poster, { headers: SRC_HEADERS }, 15000);
    if (!r.ok) return res.status(r.status).send('Poster fetch failed');
    let buf = Buffer.from(await r.arrayBuffer());

    if (sharp && logoBuffer) {
      try {
        buf = await sharp(buf)
          .composite([{ input: logoBuffer, gravity: 'southeast' }])
          .toBuffer();
      } catch (e) {}
    }

    res.setHeader('Content-Type', r.headers.get('content-type') || 'image/jpeg');
    res.setHeader('Cache-Control', 'public, max-age=86400');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(buf);
  } catch (e) {
    res.status(502).send('Poster error');
  }
});

// =====================================================================
// WATERMARK INIT
// =====================================================================
app.get('/api/wm/init', (req, res) => {
  const vod = req.query.vod;
  if (!vod) return res.status(400).json({ ok: false, error: 'vod required' });

  const found = findByVod(vod);
  if (!found) return res.status(404).json({ ok: false, error: 'Episode not found' });

  const ip = req.ip || req.connection?.remoteAddress || 'unknown';
  const token = generateWmToken(vod, ip);

  res.json({
    ok: true,
    vod,
    token,
    watermark: {
      brand: 'x انیمه',
      brandEn: 'ANIME_XYZ',
      cueEverySec: 300,
      cueForSec: 4,
      cueOffsetSec: 45,
    }
  });
});

// =====================================================================
// LOGO CHECK — بررسی وجود لوگو/پوستر قبل از پخش
// =====================================================================
app.get('/api/player/logo-check/:vod', (req, res) => {
  const vod = req.params.vod;
  const found = findByVod(vod);
  if (!found) return res.json({ allowed: true, logoUrl: '', reason: 'Episode not found' });

  let logoUrl = '';
  if (found.ep.poster) {
    logoUrl = `/poster/${vod}`;
  } else {
    const anime = library.anime?.[found.animeId];
    const meta = spCache.anime?.[found.animeId];
    const poster = anime?.poster || meta?.poster || '';
    if (poster) logoUrl = `/poster/anime/${found.animeId}`;
  }

  res.json({
    allowed: true,
    logoUrl,
    reason: logoUrl ? '' : 'No poster/logo available for this episode'
  });
});

// =====================================================================
// PLAYLIST REWRITE — URL نسبی + واترمارک
// =====================================================================
function resolveUrl(part, base) {
  if (!part) return base;
  try {
    if (/^https?:\/\//i.test(part)) return part;
    return new URL(part, base).toString();
  } catch (e) { return base + part; }
}

async function fetchPlaylist(vod) {
  const found = findByVod(vod);
  if (!found || !found.ep?.m3u8) {
    return { response: null, source: null };
  }
  const source = found.ep.m3u8;
  const r = await fetchT(source, { headers: SRC_HEADERS }, 15000);
  return { response: r, source };
}

function rewritePlaylistWithWatermark(text, base, vod, wmToken) {
  const lines = text.split('\n');
  let keyIndex = 0;
  const out = [];

  for (let li = 0; li < lines.length; li++) {
    const line = lines[li].trimEnd();

    if (line.startsWith('#EXTM3U')) {
      out.push(line);
      out.push(`#EXT-X-SESSION-DATA:DATA-ID="com.animexyz.brand",VALUE="ANIME_XYZ",LANGUAGE="fa"`);
      out.push(`#EXT-X-SESSION-DATA:DATA-ID="com.animexyz.wm-token",VALUE="${wmToken}"`);
      out.push(`#EXT-X-SESSION-DATA:DATA-ID="com.animexyz.vod",VALUE="${vod}"`);
      out.push(`#EXT-X-DATERANGE:ID="wm-${wmToken.slice(0, 8)}",CLASS="com.animexyz.watermark",START-DATE="${new Date().toISOString()}",DURATION=99999,X-ANIMEXYZ-BRAND="ANIME_XYZ",X-ANIMEXYZ-TOKEN="${wmToken}",X-ANIMEXYZ-VOD="${vod}"`);
      continue;
    }

    if (line.includes('#EXT-X-KEY') && line.includes('URI=')) {
      out.push(line.replace(/URI=(["'])([^"']*)\1/i, `URI="/key/${vod}?i=${keyIndex}&wm=${wmToken}"`));
      keyIndex++;
      continue;
    }

    if (line.includes('#EXT-X-STREAM-INF')) {
      const next = (lines[li + 1] || '').trim();
      if (next && !next.startsWith('#')) {
        const variantUrl = resolveUrl(next, base);
        out.push(line);
        out.push(`/playlist/${vod}/variant?v=${encodeURIComponent(variantUrl)}&wm=${wmToken}`);
        li++;
        continue;
      }
    }

    if (line.trim() && !line.startsWith('#')) {
      const segUrl = resolveUrl(line.trim(), base);
      out.push(`/seg/${vod}/chunk?u=${encodeURIComponent(segUrl)}`);
      continue;
    }

    out.push(line);
  }

  return out.join('\n');
}

// =====================================================================
// PLAYLIST ENDPOINTS
// =====================================================================
app.get('/playlist/:vod', async (req, res) => {
  const vod = req.params.vod;
  const wmToken = req.query.wm;

  if (!verifyWmToken(vod, wmToken)) {
    return res.status(403).json({
      ok: false,
      error: 'Watermark token required. Call /api/wm/init?vod=VOD first.',
      hint: `/api/wm/init?vod=${encodeURIComponent(vod)}`
    });
  }

  try {
    const { response: r, source } = await fetchPlaylist(vod);
    if (!r || !r.ok) return res.status(r?.status || 404).send('Playlist not found');

    const text = await r.text();
    const base = source.substring(0, source.lastIndexOf('/') + 1);
    const rewritten = rewritePlaylistWithWatermark(text, base, vod, wmToken);

    res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
    res.setHeader('Cache-Control', 'no-cache, no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('X-Watermark-Token', wmToken);
    res.send(rewritten);
  } catch (e) {
    res.status(502).send('Playlist proxy error: ' + e.message);
  }
});

app.get('/playlist/:vod/variant', async (req, res) => {
  const vod = req.params.vod;
  const variantUrl = req.query.v;
  const wmToken = req.query.wm;

  if (!variantUrl) return res.status(400).send('Missing variant URL');
  if (!verifyWmToken(vod, wmToken)) {
    return res.status(403).json({ ok: false, error: 'Invalid watermark token' });
  }

  let vparsed;
  try { vparsed = new URL(variantUrl); } catch (e) { return res.status(400).send('Bad variant URL'); }
  if (!isSourceHost(vparsed.hostname)) {
    writeLog('ERROR', 'HOST', `Forbidden variant host: ${vparsed.hostname}`);
    return res.status(403).send('Forbidden variant host');
  }

  try {
    const r = await fetchT(variantUrl, { headers: SRC_HEADERS }, 15000);
    if (!r.ok) return res.status(r.status).send('Variant not found');

    const text = await r.text();
    const base = variantUrl.substring(0, variantUrl.lastIndexOf('/') + 1);
    const rewritten = rewritePlaylistWithWatermark(text, base, vod, wmToken);

    res.setHeader('Content-Type', 'application/vnd.apple.mpegurl');
    res.setHeader('Cache-Control', 'no-cache, no-store');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(rewritten);
  } catch (e) {
    res.status(502).send('Variant proxy error');
  }
});

// =====================================================================
// SEGMENT — streaming + host whitelist
// =====================================================================
app.get('/seg/:vod/chunk', async (req, res) => {
  const u = req.query.u;
  if (!u) return res.status(400).send('Missing segment URL');

  let parsed;
  try { parsed = new URL(u); } catch (e) { return res.status(400).send('Bad URL'); }

  if (!isSourceHost(parsed.hostname)) {
    writeLog('ERROR', 'HOST', `Forbidden host: ${parsed.hostname}`);
    return res.status(403).send('Forbidden host: ' + parsed.hostname);
  }

  try {
    const headers = { ...SRC_HEADERS };
    if (req.headers.range) headers['Range'] = req.headers.range;

    const r = await fetchT(u, { headers }, 30000);

    if (!r.ok) {
      writeLog('ERROR', 'SEGMENT', `Segment fetch failed: ${r.status} for ${u.substring(0, 100)}...`);
    }

    res.status(r.status);
    for (const h of ['content-type', 'content-length', 'content-range', 'accept-ranges']) {
      const v = r.headers.get(h);
      if (v) res.setHeader(h, v);
    }
    res.setHeader('Access-Control-Allow-Origin', '*');

    if (r.body) {
      const nodeStream = Readable.fromWeb(r.body);
      nodeStream.pipe(res);
      nodeStream.on('error', (e) => {
        writeLog('ERROR', 'SEGMENT', `Stream error: ${e.message}`);
        if (!res.headersSent) res.status(502).send('Stream error');
        else try { res.end(); } catch (_) {}
      });
    } else {
      res.end();
    }
  } catch (e) {
      writeLog('ERROR', 'SEGMENT', `Segment proxy error: ${e.message}`);
    res.status(502).send('Segment proxy error');
  }
});

// =====================================================================
// KEY
// =====================================================================
app.get('/key/:vod', (req, res) => {
  const vod = req.params.vod;
  const idx = parseInt(req.query.i || '0', 10);
  if (!verifyWmToken(vod, req.query.wm)) {
    return res.status(403).send('Invalid or missing watermark token');
  }
  const found = findByVod(vod);
  if (!found) return res.status(404).send('Episode not found in library');

  let keys = (found.ep.keys || []).slice().sort((a, b) => (a.index || 0) - (b.index || 0));
  keys = decryptKeysForUse(keys, KEY_ENC_SECRET);
  const key = keys[idx];
  if (!key || !key.hex) return res.status(404).send('Key not found');

  res.setHeader('Content-Type', 'application/octet-stream');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'no-store');
  res.send(Buffer.from(key.hex, 'hex'));
});

// =====================================================================
// SUBTITLE — جایگزینی برند + واترمارک داخل زیرنویس
// =====================================================================
app.get('/subtitle/:vod/:lang', async (req, res) => {
  const vod = req.params.vod;
  const lang = req.params.lang === 'en' ? 'en' : 'fa';
  const found = findByVod(vod);
  if (!found) return res.status(404).send('Episode not found');

  const subUrl = lang === 'en' ? found.ep.subtitleEn : found.ep.subtitleFa;
  if (!subUrl) return res.status(404).send('Subtitle not available');

  try {
    const r = await fetchT(subUrl, { headers: SRC_HEADERS }, 15000);
    if (!r.ok) return res.status(r.status).send('Subtitle fetch failed');
    let text = await r.text();

    text = applyBrandRules(text);

    const wmToken = req.query.wm || crypto.randomBytes(3).toString('hex');
    text = injectVttWatermark(text, wmToken);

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
// WATERMARK ENDPOINT — مستقل از زیرنویس (همیشه روشن)
// =====================================================================
app.get('/subtitle/:vod/wm', async (req, res) => {
  const vod = req.params.vod;
  const token = req.query.wm;

  if (!verifyWmToken(vod, token)) {
    return res.status(403).send('Invalid token');
  }

  const vtt = generateWatermarkVtt(token);

  res.setHeader('Content-Type', 'text/vtt; charset=utf-8');
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'no-store');
  res.send(vtt);
});

// =====================================================================
// POSTER
// =====================================================================
async function servePoster(posterUrl, res) {
  try {
    const r = await fetchT(posterUrl, { headers: SRC_HEADERS }, 15000);
    if (!r.ok) return res.status(r.status).send('Poster fetch failed');
    let buf = Buffer.from(await r.arrayBuffer());

    if (sharp && logoBuffer) {
      try {
        buf = await sharp(buf)
          .composite([{ input: logoBuffer, gravity: 'southeast' }])
          .toBuffer();
      } catch (e) {}
    }

    res.setHeader('Content-Type', r.headers.get('content-type') || 'image/jpeg');
    res.setHeader('Cache-Control', 'public, max-age=3600');
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.send(buf);
  } catch (e) {
    res.status(502).send('Poster proxy error');
  }
}

app.get('/poster/:vod', async (req, res) => {
  const found = findByVod(req.params.vod);
  if (!found || !found.ep.poster) return res.status(404).send('Poster not found');
  await servePoster(found.ep.poster, res);
});

app.get('/poster/by-vod/:url', async (req, res) => {
  const url = decodeURIComponent(req.params.url);

  let parsed;
  try { parsed = new URL(url); } catch (e) { return res.status(400).send('Invalid URL'); }
  if (!isSourceHost(parsed.hostname)) {
    return res.status(403).send('Forbidden host');
  }
  await servePoster(url, res);
});

// =====================================================================
// DEBUG — disabled unless UNIT2_DEBUG=1, never dumps keys
// =====================================================================
app.get('/debug/playlist/:vod', async (req, res) => {
  if (process.env.UNIT2_DEBUG !== '1') return res.status(404).send('Not found');
  const vod = req.params.vod;
  const { response: r, source } = await fetchPlaylist(vod);
  try {
    const text = r ? await r.text() : '';
    const found = findByVod(vod);
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.send(
      `SOURCE: ${source}\nSTATUS: ${r?.status || 'unavailable'}\n\n--- RAW PLAYLIST ---\n${text}\n\n` +
      `--- KEYS IN LIBRARY (${(found?.ep?.keys || []).length}) ---\n` +
      `(${(found?.ep?.keys || []).length} keys present — values redacted)`
    );
  } catch (e) {
    res.send('ERROR: ' + e.message);
  }
});

// =====================================================================
// START
// =====================================================================
const server = app.listen(PORT, () => {
  writeLog('SUCCESS', 'SYSTEM', 'ANIME WORKER v47 — UNIT 2: STREAM PROXY + WATERMARK');
  writeLog('INFO', 'SYSTEM', `Port: ${PORT}`);
  writeLog('INFO', 'SYSTEM', `Unit 1: ${UNIT1}`);
  writeLog('INFO', 'SYSTEM', `Public Domain: ${PUBLIC_DOMAIN}`);
  writeLog('INFO', 'SYSTEM', `Logo: ${logoBuffer ? 'Loaded' : 'Not found'}`);
  writeLog('INFO', 'SYSTEM', 'Storage: NONE (all in-memory)');
  writeLog('INFO', 'SYSTEM', 'Unit 2 ready');
  writeLog('INFO', 'SYSTEM', 'Dashboard: http://localhost:4000');
  writeLog('INFO', 'SYSTEM', 'Metadata: /api/meta, /api/meta/:animeId');
  writeLog('INFO', 'SYSTEM', 'Brand: انیمه نینجا → x انیمه');
  writeLog('INFO', 'SYSTEM', 'Watermark: token-gated playlist + VTT cues (independent) + m3u8 metadata');
  writeLog('INFO', 'SYSTEM', 'Playlist URLs: relative (works on localhost + production)');
  writeLog('INFO', 'SYSTEM', 'Duobin: http://localhost:4000/duobin');
});

// WebSocket server for Duobin sync
const wss = new WebSocketServer({ server, path: '/duobin/ws' });

wss.on('connection', (ws, req) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const sessionId = url.searchParams.get('session') || 'default';
  handleDuobinWS(ws, req, sessionId);
});

wss.on('error', (err) => {
  writeLog('ERROR', 'DUOBIN', `WebSocket server error: ${err.message}`);
});
