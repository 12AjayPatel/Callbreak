/**
 * ♠ Call Break — Real-Time Server
 * ──────────────────────────────────────────────────────────────
 *
 *  MongoDB is REQUIRED and MANDATORY.
 *
 *  On startup the server:
 *    1. Reads MONGODB_URI from env (or .env file)
 *    2. Connects to MongoDB — retries every 5 s forever if it fails
 *    3. Auto-creates the database "callbreak" if it doesn't exist
 *    4. Auto-creates collections:  users, sessions, history
 *    5. Auto-creates all indexes   (unique email, TTL sessions, etc.)
 *    6. Only THEN starts the HTTP + WebSocket server
 *
 *  You never need to create anything in MongoDB manually.
 *
 * ──────────────────────────────────────────────────────────────
 *  Setup:
 *    1.  npm install
 *    2.  Copy .env.example → .env  and fill in MONGODB_URI
 *    3.  node server.js
 *
 *  MONGODB_URI examples:
 *    Local:   mongodb://127.0.0.1:27017/callbreak
 *    Atlas:   mongodb+srv://user:pass@cluster0.xxxxx.mongodb.net/callbreak?retryWrites=true&w=majority
 * ──────────────────────────────────────────────────────────────
 */

'use strict';

/* ── load .env file if present (no extra package needed) ── */
const fs   = require('fs');
const path = require('path');
const envPath = path.join(__dirname, '.env');
if (fs.existsSync(envPath)) {
  fs.readFileSync(envPath, 'utf8')
    .split('\n')
    .forEach(line => {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) return;
      const eqIdx = trimmed.indexOf('=');
      if (eqIdx === -1) return;
      const key = trimmed.slice(0, eqIdx).trim();
      const val = trimmed.slice(eqIdx + 1).trim().replace(/^["']|["']$/g, '');
      if (key && !process.env[key]) process.env[key] = val;
    });
  console.log('📄  Loaded .env file');
}

const http   = require('http');
const crypto = require('crypto');
const { MongoClient } = require('mongodb');

const PORT        = process.env.PORT        || 3000;
const MONGODB_URI = process.env.MONGODB_URI || '';
const DB_NAME     = 'callbreak';   // always use this database name

/* ══════════════════════════════════════════════════════════════
   MONGODB — mandatory connection with auto-retry + auto-setup
══════════════════════════════════════════════════════════════ */

let mongoClient;
let db, Users, Sessions, History;

/**
 * Connect to MongoDB. Retries indefinitely every 5 seconds.
 * Once connected, creates the DB + all collections + indexes
 * automatically — nothing needs to exist beforehand.
 */
async function connectMongo() {
  if (!MONGODB_URI) {
    console.error('\n❌  MONGODB_URI is not set!');
    console.error('    Create a .env file with:');
    console.error('    MONGODB_URI=mongodb+srv://user:pass@cluster.mongodb.net/callbreak\n');
    console.error('    Get a free MongoDB Atlas cluster at: https://www.mongodb.com/cloud/atlas/register\n');
    process.exit(1);   // hard stop — URI is required config
  }

  let attempt = 0;

  while (true) {
    attempt++;
    try {
      console.log(`🔄  MongoDB connecting… (attempt ${attempt})  →  ${maskUri(MONGODB_URI)}`);

      mongoClient = new MongoClient(MONGODB_URI, {
        serverSelectionTimeoutMS : 8000,   // give up on THIS attempt after 8 s
        connectTimeoutMS         : 8000,
        socketTimeoutMS          : 30000,
      });

      await mongoClient.connect();

      // Ping to verify the connection is actually alive
      await mongoClient.db('admin').command({ ping: 1 });

      /* ── point at our database (created automatically on first write) ── */
      db = mongoClient.db(DB_NAME);

      /* ── get collection handles ──────────────────────────────────────── */
      Users    = db.collection('users');
      Sessions = db.collection('sessions');
      History  = db.collection('history');

      /* ── create collections explicitly if they don't exist yet ──────── */
      const existingCols = (await db.listCollections().toArray()).map(c => c.name);
      for (const name of ['users', 'sessions', 'history']) {
        if (!existingCols.includes(name)) {
          await db.createCollection(name);
          console.log(`   📁  Created collection: ${name}`);
        }
      }

      /* ── create indexes (idempotent — safe to call every startup) ───── */
      // users: unique email lookup
      await Users.createIndex({ email: 1 }, { unique: true, name: 'email_unique' });

      // sessions: fast token lookup + TTL auto-delete after 30 days
      await Sessions.createIndex({ token: 1 },     { unique: true, name: 'token_unique' });
      await Sessions.createIndex({ createdAt: 1 }, { expireAfterSeconds: 60 * 60 * 24 * 30, name: 'session_ttl' });

      // history: fast date sort + filter by gameCode
      await History.createIndex({ date: -1 },    { name: 'history_date' });
      await History.createIndex({ gameCode: 1 }, { name: 'history_gameCode' });

      console.log(`✅  MongoDB connected  →  database "${DB_NAME}" ready`);
      console.log(`    Collections: users ✓  sessions ✓  history ✓`);
      console.log(`    Indexes:     all created / verified ✓\n`);

      /* ── listen for unexpected disconnection and auto-reconnect ─────── */
      mongoClient.on('close', () => {
        console.warn('⚠️   MongoDB connection dropped — reconnecting…');
        setTimeout(reconnectMongo, 5000);
      });

      return; // success — exit the retry loop

    } catch (err) {
      const waitSec = Math.min(5 * attempt, 30); // back-off up to 30 s
      console.error(`❌  MongoDB attempt ${attempt} failed: ${err.message}`);
      console.error(`    Retrying in ${waitSec} seconds…\n`);
      try { await mongoClient?.close(); } catch(_) {}
      await sleep(waitSec * 1000);
    }
  }
}

async function reconnectMongo() {
  try { await mongoClient?.close(); } catch(_) {}
  await connectMongo();
}

function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }

/** Hide password in URI for safe logging */
function maskUri(uri) {
  try { const u = new URL(uri); u.password = '***'; return u.toString(); }
  catch { return uri.replace(/:([^@]+)@/, ':***@'); }
}

/* ══════════════════════════════════════════════════════════════
   HELPERS
══════════════════════════════════════════════════════════════ */

function hashPassword(password, salt) {
  return crypto.createHmac('sha256', salt).update(password).digest('hex');
}
function generateToken() {
  return crypto.randomBytes(32).toString('hex');
}
function generateGameCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  let code = '';
  for (let i = 0; i < 6; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return games.has(code) ? generateGameCode() : code;
}

/* ══════════════════════════════════════════════════════════════
   DATABASE API  (all MongoDB — no in-memory fallback)
══════════════════════════════════════════════════════════════ */

async function dbGetUser(email) {
  return Users.findOne({ email: email.toLowerCase().trim() });
}

async function dbCreateUser(email, name, password) {
  const e    = email.toLowerCase().trim();
  const salt = crypto.randomBytes(16).toString('hex');
  await Users.insertOne({
    email        : e,
    name         : name.trim(),
    passwordHash : hashPassword(password, salt),
    salt,
    createdAt    : new Date(),
  });
}

async function dbCreateSession(email) {
  const token = generateToken();
  await Sessions.insertOne({
    token,
    email     : email.toLowerCase().trim(),
    createdAt : new Date(),
  });
  return token;
}

async function dbGetSessionUser(token) {
  if (!token) return null;
  const session = await Sessions.findOne({ token });
  if (!session) return null;
  return Users.findOne({ email: session.email });
}

async function dbDeleteSession(token) {
  if (token) await Sessions.deleteOne({ token });
}

async function dbSaveHistory(entry) {
  await History.insertOne({ ...entry, createdAt: new Date() });
}

async function dbGetHistory(limit = 10) {
  return History
    .find({}, { projection: { _id: 0, createdAt: 0 } })
    .sort({ date: -1 })
    .limit(limit)
    .toArray();
}

async function dbGetGameHistory(gameCode, limit = 10) {
  return History
    .find({ gameCode }, { projection: { _id: 0, createdAt: 0 } })
    .sort({ date: -1 })
    .limit(limit)
    .toArray();
}

/* ══════════════════════════════════════════════════════════════
   IN-MEMORY: active game rooms (live state only)
══════════════════════════════════════════════════════════════ */
const games = new Map(); // gameCode → { state, hostEmail }

/* ══════════════════════════════════════════════════════════════
   WEBSOCKET  (RFC 6455, zero dependencies)
══════════════════════════════════════════════════════════════ */
const clients       = new Map();
let   clientIdCounter = 0;

function wsHandshake(req, socket) {
  const key = req.headers['sec-websocket-key'];
  if (!key) { socket.destroy(); return; }
  const accept = crypto
    .createHash('sha1')
    .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
    .digest('base64');
  socket.write(
    'HTTP/1.1 101 Switching Protocols\r\n' +
    'Upgrade: websocket\r\nConnection: Upgrade\r\n' +
    `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
  );
}

function wsSend(socket, data) {
  if (socket.destroyed) return;
  try {
    const buf = Buffer.from(typeof data === 'string' ? data : JSON.stringify(data), 'utf8');
    const len = buf.length;
    let hdr;
    if      (len < 126)   { hdr = Buffer.alloc(2);  hdr[0]=0x81; hdr[1]=len; }
    else if (len < 65536) { hdr = Buffer.alloc(4);  hdr[0]=0x81; hdr[1]=126; hdr.writeUInt16BE(len, 2); }
    else                  { hdr = Buffer.alloc(10); hdr[0]=0x81; hdr[1]=127; hdr.writeBigUInt64BE(BigInt(len), 2); }
    socket.write(Buffer.concat([hdr, buf]));
  } catch (_) {}
}

function wsParse(buf) {
  const out = []; let o = 0;
  while (o + 2 <= buf.length) {
    const b1=buf[o], b2=buf[o+1], op=b1&0x0f;
    if (op===0x8) { out.push({type:'close'}); break; }
    if (op===0x9) { out.push({type:'ping'}); o+=2; continue; }
    const masked=(b2&0x80)!==0; let plen=b2&0x7f, hlen=2+(masked?4:0);
    if (plen===126){ if(buf.length<o+4) break; plen=buf.readUInt16BE(o+2); hlen+=2; }
    else if(plen===127){ if(buf.length<o+10) break; plen=Number(buf.readBigUInt64BE(o+2)); hlen+=8; }
    if (buf.length<o+hlen+plen) break;
    const ms=o+hlen-(masked?4:0), ds=o+hlen;
    const payload=Buffer.alloc(plen);
    for(let i=0;i<plen;i++) payload[i]=masked?buf[ds+i]^buf[ms+(i%4)]:buf[ds+i];
    out.push({type:'message', data:payload.toString('utf8')});
    o+=hlen+plen;
  }
  return out;
}

function broadcastToGame(gameCode, msg, excludeId=null) {
  const json = JSON.stringify(msg);
  for (const [id, c] of clients)
    if (id !== excludeId && c.gameCode === gameCode) wsSend(c.socket, json);
}

/* ══════════════════════════════════════════════════════════════
   MESSAGE HANDLER
══════════════════════════════════════════════════════════════ */
async function handleMessage(clientId, raw) {
  let msg; try { msg = JSON.parse(raw); } catch { return; }
  const client = clients.get(clientId);
  if (!client) return;

  switch (msg.type) {

    /* ── SIGN UP ── */
    case 'signup': {
      const email    = (msg.email    || '').trim().toLowerCase();
      const password = (msg.password || '').trim();
      const name     = (msg.name     || '').trim();

      if (!email || !password || !name)
        return wsSend(client.socket, { type:'authError', message:'All fields are required.' });
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))
        return wsSend(client.socket, { type:'authError', message:'Invalid email address.' });
      if (password.length < 6)
        return wsSend(client.socket, { type:'authError', message:'Password must be at least 6 characters.' });
      if (name.length < 2)
        return wsSend(client.socket, { type:'authError', message:'Name must be at least 2 characters.' });

      try {
        await dbCreateUser(email, name, password);
      } catch (e) {
        if (e.code === 11000)
          return wsSend(client.socket, { type:'authError', message:'Email already registered. Please login.' });
        console.error('Signup DB error:', e.message);
        return wsSend(client.socket, { type:'authError', message:'Server error. Please try again.' });
      }

      const token = await dbCreateSession(email);
      client.token = token;
      wsSend(client.socket, { type:'authOk', token, user:{ email, name } });
      console.log(`✅  Signup  →  ${email}  (${name})`);
      break;
    }

    /* ── LOGIN ── */
    case 'login': {
      const email    = (msg.email    || '').trim().toLowerCase();
      const password = (msg.password || '').trim();

      if (!email || !password)
        return wsSend(client.socket, { type:'authError', message:'Email and password are required.' });

      const user = await dbGetUser(email);
      if (!user || hashPassword(password, user.salt) !== user.passwordHash)
        return wsSend(client.socket, { type:'authError', message:'Incorrect email or password.' });

      const token = await dbCreateSession(email);
      client.token = token;
      wsSend(client.socket, { type:'authOk', token, user:{ email:user.email, name:user.name } });
      console.log(`✅  Login   →  ${email}`);
      break;
    }

    /* ── RESUME SESSION (page refresh) ── */
    case 'resumeSession': {
      const user = await dbGetSessionUser(msg.token);
      if (!user) return wsSend(client.socket, { type:'sessionInvalid' });
      client.token = msg.token;
      wsSend(client.socket, { type:'authOk', token:msg.token, user:{ email:user.email, name:user.name }, silent:true });
      break;
    }

    /* ── LOGOUT ── */
    case 'logout': {
      await dbDeleteSession(client.token);
      client.token = null;
      break;
    }

    /* ── CREATE GAME ── */
    case 'createGame': {
      const user = await dbGetSessionUser(client.token);
      if (!user) return wsSend(client.socket, { type:'error', message:'Not authenticated.' });

      const gameCode    = generateGameCode();
      const initialState = {
        players:['','','',''], rounds:[], totalRounds:5, fineAmount:0, phase:'setup',
        currentCalls:[null,null,null,null], currentHands:['','','',''],
        activePlayerIndex:0, firstCallPlayer:0,
      };
      games.set(gameCode, { state:initialState, hostEmail:user.email });
      client.gameCode = gameCode;
      wsSend(client.socket, { type:'gameCreated', gameCode, state:initialState });
      console.log(`🎮  Game ${gameCode}  created by  ${user.email}`);
      break;
    }

    /* ── JOIN GAME ── */
    case 'joinGame': {
      const code = (msg.gameCode || '').toUpperCase().trim();
      const game = games.get(code);
      if (!game)
        return wsSend(client.socket, { type:'joinError', message:`Game "${code}" not found. Is the host online?` });

      client.gameCode = code;
      const gameHistory = await dbGetGameHistory(code, 10);
      wsSend(client.socket, { type:'joinOk', gameCode:code, state:game.state, history:gameHistory });
      console.log(`👀  Client ${clientId} watching game ${code}`);
      break;
    }

    /* ── STATE UPDATE (host pushes each change) ── */
    case 'stateUpdate': {
      const game = games.get(client.gameCode); if (!game) return;
      game.state = msg.state;
      broadcastToGame(client.gameCode, { type:'stateSync', state:game.state }, clientId);
      break;
    }

    /* ── GAME COMPLETE ── */
    case 'gameComplete': {
      const game = games.get(client.gameCode); if (!game) return;
      game.state = msg.state;
      await dbSaveHistory({
        gameCode : client.gameCode,
        players  : [...msg.state.players],
        totals   : msg.totals,
        date     : Date.now(),
      });
      broadcastToGame(client.gameCode, { type:'stateSync', state:game.state }, clientId);
      console.log(`🏁  Game ${client.gameCode} complete — saved to MongoDB`);
      break;
    }

    /* ── GET HISTORY ── */
    case 'getHistory': {
      const history = await dbGetHistory(10);
      wsSend(client.socket, { type:'historyData', history });
      break;
    }

    /* ── RESET ── */
    case 'reset': {
      const game = games.get(client.gameCode); if (!game) return;
      game.state = msg.state;
      broadcastToGame(client.gameCode, { type:'stateSync', state:game.state }, clientId);
      break;
    }
  }
}

/* ══════════════════════════════════════════════════════════════
   HTTP SERVER
══════════════════════════════════════════════════════════════ */
const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url === '/index.html') {
    try {
      const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
      res.writeHead(200, { 'Content-Type':'text/html; charset=utf-8' });
      res.end(html);
    } catch {
      res.writeHead(404); res.end('index.html not found');
    }

  } else if (req.url === '/status') {
    /* Health check — shows DB stats */
    const payload = {
      ok         : true,
      db         : 'mongodb',
      dbName     : DB_NAME,
      activeGames: games.size,
      clients    : clients.size,
      uptime     : Math.floor(process.uptime()) + 's',
    };
    res.writeHead(200, { 'Content-Type':'application/json' });
    res.end(JSON.stringify(payload, null, 2));

  } else {
    res.writeHead(404); res.end('Not found');
  }
});

server.on('upgrade', (req, socket) => {
  if (req.url !== '/ws') { socket.destroy(); return; }
  wsHandshake(req, socket);

  const id     = ++clientIdCounter;
  const client = { socket, buffer:Buffer.alloc(0), token:null, gameCode:null };
  clients.set(id, client);
  console.log(`Client ${id} connected.   Online: ${clients.size}`);

  socket.on('data', chunk => {
    client.buffer = Buffer.concat([client.buffer, chunk]);
    for (const m of wsParse(client.buffer)) {
      if (m.type === 'message')
        handleMessage(id, m.data).catch(e => console.error(`[client ${id}] error:`, e.message));
      else if (m.type === 'close')
        socket.destroy();
    }
    client.buffer = Buffer.alloc(0);
  });

  socket.on('close', () => {
    clients.delete(id);
    console.log(`Client ${id} disconnected.  Online: ${clients.size}`);
  });
  socket.on('error', () => clients.delete(id));
});

server.on('error', err => {
  if (err.code === 'EADDRINUSE') {
    console.error(`\n❌  Port ${PORT} already in use.  Try: PORT=3001 node server.js\n`);
    process.exit(1);
  } else throw err;
});

/* ══════════════════════════════════════════════════════════════
   BOOT  —  MongoDB first (mandatory), then HTTP
══════════════════════════════════════════════════════════════ */
(async () => {
  await connectMongo();   // blocks until connected (retries forever)

  server.listen(PORT, () => {
    console.log('─'.repeat(52));
    console.log(`♠   Call Break Server`);
    console.log(`    URL     →  http://localhost:${PORT}`);
    console.log(`    Status  →  http://localhost:${PORT}/status`);
    console.log(`    DB      →  MongoDB ✅  (${maskUri(MONGODB_URI)})`);
    console.log('─'.repeat(52) + '\n');
  });
})();