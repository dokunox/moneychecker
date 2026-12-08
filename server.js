// Quiet Ledger server with sign-in. No dependencies, Node 16 or newer.
// Run:  node server.js
// Open: http://localhost:3000
//
// It serves index.html, keeps accounts in data/users.json and each person's
// ledger in its own file inside data/. Passwords are stored as salted scrypt
// hashes, never as plain text.
//
// Environment variables:
//   PORT          port to listen on (default 3000)
//   ALLOW_SIGNUP  set to 1 to let anyone create an account. By default only the
//                 first account can be created; after that sign-up is closed.
//
// Use HTTPS in front of this server (Render, Railway and similar hosts do this)
// before putting it on the internet, otherwise passwords travel unencrypted.

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const ALLOW_SIGNUP = process.env.ALLOW_SIGNUP === '1';
const DIR = __dirname;
const DATA_DIR = path.join(DIR, 'data');
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const LEGACY_FILE = path.join(DIR, 'data.json'); // from the earlier no-login version
const COOKIE = 'ql_session';
const SESSION_MS = 30 * 24 * 60 * 60 * 1000;
const MAX_DATA = 5 * 1024 * 1024;
const MAX_AUTH = 4 * 1024;

fs.mkdirSync(DATA_DIR, { recursive: true });

// ---------- storage ----------
function writeAtomic(file, text) {
  const tmp = file + '.tmp';
  fs.writeFileSync(tmp, text);
  fs.renameSync(tmp, file);
}
function readJson(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (e) { return null; }
}
let users = readJson(USERS_FILE) || {}; // username -> { id, salt, hash }
function saveUsers() { writeAtomic(USERS_FILE, JSON.stringify(users, null, 2)); }
function dataFile(id) { return path.join(DATA_DIR, 'u-' + id + '.json'); }
function signupOpen() { return ALLOW_SIGNUP || Object.keys(users).length === 0; }

// ---------- passwords ----------
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function checkPassword(user, password) {
  // Always do the hashing work, so an unknown username takes as long as a wrong password.
  const salt = user ? user.salt : 'f'.repeat(32);
  const got = Buffer.from(hashPassword(password, salt), 'hex');
  const want = Buffer.from(user ? user.hash : '0'.repeat(128), 'hex');
  return !!user && got.length === want.length && crypto.timingSafeEqual(got, want);
}

// ---------- sessions ----------
const sessions = new Map(); // token -> { username, expires }
function newSession(username) {
  const token = crypto.randomBytes(32).toString('hex');
  sessions.set(token, { username, expires: Date.now() + SESSION_MS });
  return token;
}
function cookieToken(req) {
  const m = (req.headers.cookie || '').match(new RegExp('(?:^|;\\s*)' + COOKIE + '=([a-f0-9]{64})'));
  return m ? m[1] : null;
}
function currentUser(req) {
  const token = cookieToken(req);
  const s = token && sessions.get(token);
  if (!s) return null;
  if (s.expires < Date.now() || !users[s.username]) { sessions.delete(token); return null; }
  return { username: s.username, id: users[s.username].id, token };
}
function isSecure(req) {
  return !!req.socket.encrypted || req.headers['x-forwarded-proto'] === 'https';
}
function setCookie(req, value, maxAgeSeconds) {
  return COOKIE + '=' + value + '; HttpOnly; SameSite=Strict; Path=/; Max-Age=' + maxAgeSeconds + (isSecure(req) ? '; Secure' : '');
}

// ---------- brute-force limit ----------
const fails = new Map(); // ip|username -> { n, until }
function failKey(req, username) { return req.socket.remoteAddress + '|' + username; }
function lockedOut(key) {
  const f = fails.get(key);
  return !!f && f.until > Date.now();
}
function recordFail(key) {
  const f = fails.get(key) || { n: 0, until: 0 };
  if (f.until && f.until <= Date.now()) { f.n = 0; f.until = 0; }
  f.n += 1;
  if (f.n >= 5) f.until = Date.now() + 5 * 60 * 1000;
  fails.set(key, f);
}

// ---------- http helpers ----------
function send(res, code, body, type, extra) {
  const headers = Object.assign({
    'Content-Type': type || 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer'
  }, extra || {});
  res.writeHead(code, headers);
  res.end(body);
}
function json(res, code, obj, extra) { send(res, code, JSON.stringify(obj), null, extra); }

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}
function isJsonRequest(req) {
  return /^application\/json/i.test(req.headers['content-type'] || '');
}

function validData(d) {
  return d && typeof d === 'object' && Array.isArray(d.tx) && d.budgets && typeof d.budgets === 'object' &&
    typeof d.currency === 'string' && (d.wallets === undefined || Array.isArray(d.wallets));
}

// ---------- routes ----------
async function handleAuth(req, res, url) {
  if (!isJsonRequest(req)) return json(res, 415, { error: 'Send JSON.' });
  let body;
  try { body = JSON.parse(await readBody(req, MAX_AUTH)); } catch (e) { return json(res, 400, { error: 'Invalid request.' }); }
  const username = String((body && body.username) || '').trim().toLowerCase();
  const password = String((body && body.password) || '');

  if (url === '/api/register') {
    if (!signupOpen()) return json(res, 403, { error: 'Sign-up is closed on this server.' });
    if (!/^[a-z0-9_.-]{3,32}$/.test(username)) {
      return json(res, 400, { error: 'Use 3 to 32 letters, numbers, dots, dashes or underscores for the username.' });
    }
    if (password.length < 8 || password.length > 200) {
      return json(res, 400, { error: 'Use a password of at least 8 characters.' });
    }
    if (users[username]) return json(res, 409, { error: 'That username is taken.' });

    const first = Object.keys(users).length === 0;
    const id = crypto.randomBytes(8).toString('hex');
    const salt = crypto.randomBytes(16).toString('hex');
    users[username] = { id, salt, hash: hashPassword(password, salt) };
    saveUsers();
    // Data saved by the earlier no-login version goes to the first account.
    if (first && fs.existsSync(LEGACY_FILE)) {
      try { fs.renameSync(LEGACY_FILE, dataFile(id)); } catch (e) {}
    }
    const token = newSession(username);
    return json(res, 200, { username }, { 'Set-Cookie': setCookie(req, token, SESSION_MS / 1000) });
  }

  // /api/login
  const key = failKey(req, username);
  if (lockedOut(key)) return json(res, 429, { error: 'Too many attempts. Try again in a few minutes.' });
  const user = users[username];
  if (!checkPassword(user, password)) {
    recordFail(key);
    return json(res, 401, { error: 'Wrong username or password.' });
  }
  fails.delete(key);
  const token = newSession(username);
  return json(res, 200, { username }, { 'Set-Cookie': setCookie(req, token, SESSION_MS / 1000) });
}

async function handleData(req, res, me) {
  const file = dataFile(me.id);
  if (req.method === 'GET') {
    if (!fs.existsSync(file)) return json(res, 404, { error: 'No data yet.' });
    return send(res, 200, fs.readFileSync(file, 'utf8'));
  }
  if (req.method === 'PUT') {
    if (!isJsonRequest(req)) return json(res, 415, { error: 'Send JSON.' });
    let text;
    try { text = await readBody(req, MAX_DATA); } catch (e) { return json(res, 413, { error: 'Too large.' }); }
    let parsed;
    try { parsed = JSON.parse(text); } catch (e) { return json(res, 400, { error: 'Invalid JSON.' }); }
    if (!validData(parsed)) return json(res, 400, { error: 'Invalid data.' });
    writeAtomic(file, text);
    return json(res, 200, { ok: true });
  }
  return json(res, 405, { error: 'Method not allowed.' });
}

const server = http.createServer(async (req, res) => {
  try {
    const url = req.url.split('?')[0];

    if (req.method === 'GET' && (url === '/' || url === '/index.html')) {
      const file = path.join(DIR, 'index.html');
      if (!fs.existsSync(file)) return send(res, 404, 'index.html not found next to server.js', 'text/plain; charset=utf-8');
      return send(res, 200, fs.readFileSync(file), 'text/html; charset=utf-8', { 'X-Frame-Options': 'DENY' });
    }

    if (url === '/api/me' && req.method === 'GET') {
      const me = currentUser(req);
      if (!me) return json(res, 401, { error: 'Sign in required.', signup: signupOpen() });
      return json(res, 200, { username: me.username });
    }

    if ((url === '/api/login' || url === '/api/register') && req.method === 'POST') {
      return await handleAuth(req, res, url);
    }

    if (url === '/api/logout' && req.method === 'POST') {
      const me = currentUser(req);
      if (me) sessions.delete(me.token);
      return json(res, 200, { ok: true }, { 'Set-Cookie': setCookie(req, '', 0) });
    }

    if (url === '/api/data') {
      const me = currentUser(req);
      if (!me) return json(res, 401, { error: 'Sign in required.' });
      return await handleData(req, res, me);
    }

    json(res, 404, { error: 'Not found.' });
  } catch (e) {
    if (!res.headersSent) json(res, 500, { error: 'Server error.' });
  }
});

server.listen(PORT, () => {
  console.log('Quiet Ledger running at http://localhost:' + PORT);
  console.log(signupOpen()
    ? 'No account yet: the first person to open the page can create one.'
    : (ALLOW_SIGNUP ? 'Sign-up is open to anyone.' : 'Sign-up is closed. Existing accounts can sign in.'));
});
