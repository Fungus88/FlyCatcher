'use strict';

// ─────────────────────────────────────────────────────────────────────────────
// Node.js Honeypot — server.js
//
// A production-ready honeypot that presents realistic decoy surfaces to
// attackers, correlates their behaviour across sessions, captures payloads,
// issues canary tokens, and maintains a persistent ban list.
//
// Configuration is done entirely through environment variables. Copy
// .env.example to .env and fill in your values before starting the server.
// ─────────────────────────────────────────────────────────────────────────────

const express      = require('express');
const path         = require('path');
const fs           = require('fs');
const crypto       = require('crypto');
const cookieParser = require('cookie-parser');
const jwt          = require('jsonwebtoken');
const rateLimit    = require('express-rate-limit');
require('dotenv').config();

// ─── Constants ────────────────────────────────────────────────────────────────

const THRESHOLDS = { session: 25, ip: 20 };
const SESSION_TTL        = 24 * 60 * 60 * 1000;    // 24 h idle expiry
const SESSION_MAX_AGE    =  7 * 24 * 60 * 60 * 1000;  // 7 day hard eviction
const FINGERPRINT_TTL    = 10 * 60 * 1000;          // 10 min fingerprint cache
const CLEANUP_INTERVAL   = 60 * 60 * 1000;          // 1 h cleanup interval
const MAX_PAYLOAD_BYTES  = 4096;

// Memory caps — prevent unbounded growth under sustained flood.
// At 10,000 sessions the oldest is evicted first (O(1) via Map insertion order).
const MAX_SESSIONS   = 10_000;
const MAX_FP_ENTRIES = 50_000;

// Log rotation — 6 files × MAX_LOG_BYTES × (MAX_LOG_ROTATIONS + 1) total disk usage.
// Default: 6 × 10 MB × 4 = 240 MB. Raise MAX_LOG_BYTES if you have more disk.
const MAX_LOG_BYTES     = parseInt(process.env.MAX_LOG_BYTES, 10) || 10 * 1024 * 1024;
const MAX_LOG_ROTATIONS = parseInt(process.env.MAX_LOG_ROTATIONS, 10) || 3;

// Cookie secret — signs session cookies so attackers can't forge valid IDs.
// Set COOKIE_SECRET in .env for persistence across restarts. If unset, a new
// secret is generated each startup (sessions won't survive a restart).
const COOKIE_SECRET = process.env.COOKIE_SECRET || crypto.randomBytes(32).toString('hex');

// IPs that are never scored or banned. Add your monitoring IPs here.
const whiteList = new Set([
    '127.0.0.1',
    '::1',
    // Add additional trusted IPs as strings: '203.0.113.10',
]);

// ─── Canary Components ────────────────────────────────────────────────────────
// Every value here is embedded in a decoy response that gets served to attackers.
// Use real Canarytokens.org token IDs so you get out-of-band alerts when an
// attacker exfiltrates and uses them.
//
// Set all CANARY_* variables in .env. The server will warn at startup about
// any that are still set to placeholder values.

const canary = {
    jwtIssuer:   'canarytokens.com',
    jwtAudience: process.env.CANARY_JWT_AUDIENCE || 'REPLACE_WITH_YOUR_CANARYTOKEN_JWT_AUDIENCE',
    cdnPath:     process.env.CANARY_CDN_PATH     || '/cdn/assets/REPLACE_WITH_YOUR_CANARYTOKEN_ID/bundle.js',
    analyticsId: process.env.CANARY_GTM_ID       || 'GTM-REPLACE_WITH_YOUR_CANARYTOKEN_ID',
    dbSchema:    process.env.CANARY_DB_SCHEMA     || 'REPLACE_WITH_YOUR_CANARYTOKEN_SCHEMA',
    apiKeyFrag:  process.env.CANARY_API_KEY_FRAG  || 'REPLACE_WITH_YOUR_CANARYTOKEN_API_KEY',
};

// ─── App Bootstrap ────────────────────────────────────────────────────────────

const app = express();

// TRUST_PROXY controls how Express resolves req.ip from X-Forwarded-For.
// Set it to the number of proxy hops between the internet and this process.
//   0 = no proxy (direct exposure)
//   1 = one proxy (e.g. nginx, Cloudflare)
//   2 = two proxies (e.g. CDN + reverse proxy)
// Getting this wrong lets attackers spoof their IP via XFF header injection.
const trustProxy = parseInt(process.env.TRUST_PROXY, 10);
app.set('trust proxy', isNaN(trustProxy) ? 1 : trustProxy);

app.use(express.json({ limit: '16kb' }));
app.use(express.urlencoded({ extended: true, limit: '16kb' }));
app.use(cookieParser(COOKIE_SECRET));   // COOKIE_SECRET must be defined before this line
app.disable('x-powered-by');

// ─── Decoy Secrets ───────────────────────────────────────────────────────────
// Generated fresh at each startup with crypto.randomBytes — not hardcoded,
// so source code exposure doesn't reveal that these credentials are fake.

const DECOY_JWT_SECRET  = crypto.randomBytes(32).toString('hex');
const DECOY_AWS_KEY_ID  = `AKIA${crypto.randomBytes(8).toString('hex').toUpperCase().slice(0, 16)}`;
const DECOY_AWS_SECRET  = crypto.randomBytes(20).toString('base64');
const DECOY_DB_PASSWORD = crypto.randomBytes(12).toString('base64');

// ─── Rotating Log Streams ─────────────────────────────────────────────────────
// Each stream tracks its own byte count. When a write would push the file over
// MAX_LOG_BYTES, the file is rotated before the write proceeds.
// Rotation order: active → .1 → .2 → .3 (oldest is deleted).

class RotatingStream {
    constructor(filename) {
        this.filepath  = path.join(__dirname, 'logs', filename);
        this.filename  = filename;
        this.byteCount = fs.existsSync(this.filepath)
            ? fs.statSync(this.filepath).size
            : 0;
        this._open();
    }

    _open() {
        this.stream = fs.createWriteStream(this.filepath, { flags: 'a' });
        this.stream.on('error', err =>
            console.error(`[LOG-ERR] ${this.filename}: ${err.message}`));
    }

    _rotate() {
        this.stream.end();
        for (let i = MAX_LOG_ROTATIONS - 1; i >= 1; i--) {
            const src  = `${this.filepath}.${i}`;
            const dest = `${this.filepath}.${i + 1}`;
            if (fs.existsSync(src)) {
                if (i === MAX_LOG_ROTATIONS - 1 && fs.existsSync(dest))
                    fs.unlinkSync(dest);
                fs.renameSync(src, dest);
            }
        }
        if (fs.existsSync(this.filepath))
            fs.renameSync(this.filepath, `${this.filepath}.1`);
        this.byteCount = 0;
        this._open();
        console.log(`[LOG-ROTATE] ${this.filename}`);
    }

    write(data) {
        const bytes = Buffer.byteLength(data, 'utf8');
        if (this.byteCount + bytes > MAX_LOG_BYTES) this._rotate();
        this.byteCount += bytes;
        this.stream.write(data);
    }

    end() { this.stream.end(); }
}

const streams = {};

const initStreams = () => {
    // Ensure the logs directory exists before opening any streams
    const logsDir = path.join(__dirname, 'logs');
    if (!fs.existsSync(logsDir)) fs.mkdirSync(logsDir, { recursive: true });

    streams.threat   = new RotatingStream('intel.log');
    streams.ban      = new RotatingStream('banned_entities.log');
    streams.auth     = new RotatingStream('auth_events.log');
    streams.payload  = new RotatingStream('payloads.log');
    streams.token    = new RotatingStream('token_triggers.log');
    streams.eviction = new RotatingStream('evicted_sessions.log');
};

const logJSON = (stream, obj) =>
    stream.write(JSON.stringify({ ...obj, timestamp: new Date().toISOString() }) + '\n');

// ─── In-Memory State ──────────────────────────────────────────────────────────

const bannedIPs          = new Set();
const suspiciousSessions = new Map();   // sessionID → session object
const ipThreatScores     = new Map();   // ip        → threat data
const ipSessionMap       = new Map();   // ip+ua fingerprint → session correlation

// ─── Ban Persistence ──────────────────────────────────────────────────────────
// banned_entities.log is a rotating audit trail — rotated copies aren't read at
// startup, so bans in .1/.2/.3 would be lost across restarts. Instead, the
// authoritative ban list lives in banned_ips.json, which is never rotated and
// is the only file read at startup.
//
// Writes are debounced over a 5-second window so a ban flood doesn't block
// the event loop with repeated synchronous disk writes. Worst case on a crash:
// 5 seconds of bans are lost. The in-memory bannedIPs Set is always current.

const BAN_SNAPSHOT_PATH = path.join(__dirname, 'banned_ips.json');

let _persistTimer = null;
const persistBanSnapshot = () => {
    if (_persistTimer) return;
    _persistTimer = setTimeout(() => {
        _persistTimer = null;
        const tmp = BAN_SNAPSHOT_PATH + '.tmp';
        try {
            fs.writeFileSync(tmp, JSON.stringify([...bannedIPs], null, 2));
            fs.renameSync(tmp, BAN_SNAPSHOT_PATH);
        } catch (err) {
            console.error('[BAN-PERSIST] Snapshot write failed:', err.message);
        }
    }, 5000);
};

const loadBans = () => {
    if (!fs.existsSync(BAN_SNAPSHOT_PATH)) {
        console.log('[INIT] No banned_ips.json found — starting with empty ban set.');
        return;
    }
    try {
        const ips = JSON.parse(fs.readFileSync(BAN_SNAPSHOT_PATH, 'utf8'));
        if (!Array.isArray(ips)) throw new Error('Expected array');
        for (const ip of ips) if (typeof ip === 'string') bannedIPs.add(ip);
        console.log(`[INIT] ${bannedIPs.size} banned IPs loaded.`);
    } catch (err) {
        console.error('[INIT] Ban snapshot load error:', err.message);
    }
};

// ─── IP Resolution ────────────────────────────────────────────────────────────

const getTrustedIP = (req) => req.ip || req.socket?.remoteAddress || '0.0.0.0';

// ─── Session Correlation ──────────────────────────────────────────────────────
// Sessions are correlated using three signals:
//   1. Signed cookie (session_id) — HMAC-signed, tampered values are rejected
//   2. IP + User-Agent fingerprint — cached 10 min, survives cookie rotation
//   3. Regex validation of the cookie value before trusting it

const correlateSession = (req, res) => {
    const ip  = getTrustedIP(req);
    const ua  = req.get('User-Agent') || 'none';
    const key = `${ip}_${ua}`;
    const now = Date.now();

    const existing = ipSessionMap.get(key);
    if (existing && now - existing.timestamp < FINGERPRINT_TTL) {
        existing.timestamp = now;
        existing.requestCount++;
        return existing.sessionID;
    }

    let sessionID = req.signedCookies?.session_id;
    if (!sessionID || typeof sessionID !== 'string' || !/^[0-9a-f]{32}$/.test(sessionID))
        sessionID = crypto.randomBytes(16).toString('hex');

    res.cookie('session_id', sessionID, {
        httpOnly: true,
        secure:   true,     // Requires HTTPS — set to false if testing locally without TLS
        signed:   true,
        maxAge:   SESSION_TTL,
        sameSite: 'lax',
    });

    if (!ipSessionMap.has(key) && ipSessionMap.size >= MAX_FP_ENTRIES) {
        const firstKey = ipSessionMap.keys().next().value;
        if (firstKey) ipSessionMap.delete(firstKey);
    }

    ipSessionMap.set(key, { sessionID, timestamp: now, requestCount: 1 });
    return sessionID;
};

const getSessionIdentity = (req, res) => ({
    sessionID: correlateSession(req, res),
    ip:        getTrustedIP(req),
});

// ─── Target Classification ────────────────────────────────────────────────────

const targetAnalysis = {
    '/druid/index.html':        'Apache Druid RCE (CVE-2021-25646)',
    '/actuator':                'Spring Boot actuator exposure',
    '/actuator/health':         'Spring Boot actuator exposure',
    '/.env':                    'Config file enumeration',
    '/wp-login.php':            'WordPress exploit attempt',
    '/wp-admin':                'WordPress admin enumeration',
    '/wp-admin/':               'WordPress admin enumeration',
    '/phpMyAdmin':              'Database admin enumeration',
    '/phpMyAdmin/':             'Database admin enumeration',
    '/phpmyadmin':              'Database admin enumeration',
    '/phpmyadmin/':             'Database admin enumeration',
    '/.git/config':             'Version control exposure',
    '/.aws/credentials':        'AWS credential theft',
    '/containers/json':         'Docker API exposure',
    '/api/login':               'Auth endpoint probe',
    '/api/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php':    'PHPUnit RCE (CVE-2017-9841)',
    '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php':        'PHPUnit RCE (CVE-2017-9841)',
    '/public/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php': 'PHPUnit RCE (CVE-2017-9841)',
};

// ─── Scanner Identification ───────────────────────────────────────────────────

const identifyScannerTool = (session) => {
    const uas   = session.userAgents ? [...session.userAgents] : [];
    const paths = session.pathSequence || [];

    if (uas.some(u => u.includes('libredtail')))        return 'libredtail-http';
    if (uas.some(u => u.includes('zgrab')))              return 'ZGrab/Censys';
    if (uas.some(u => u.includes('Go-http-client')))     return 'Go Scanner';
    if (uas.some(u => u.includes('python-requests')))    return 'Python/requests';
    if (uas.some(u => u.includes('Nuclei')))             return 'Nuclei';
    if (uas.some(u => u.includes('curl/')))              return 'curl';
    if (paths.some(p => p.includes('phpunit')))          return 'PHPUnit Exploiter';
    if (paths.some(p => p.includes('think')))            return 'ThinkPHP Exploiter';
    if (session.userAgents?.size > 2)                    return 'Multi-UA Scanner';
    return 'Unknown';
};

// ─── Payload Analysis ─────────────────────────────────────────────────────────
// Patterns require injection context, not bare character presence.
// Query objects use URLSearchParams serialization so slashes and special
// characters are preserved exactly as submitted — not escaped by JSON.stringify.

const serializeForAnalysis = (data) => {
    if (!data) return '';
    if (typeof data === 'string') return data;
    if (data && typeof data === 'object' && !Array.isArray(data)) {
        try { return new URLSearchParams(data).toString(); }
        catch (e) {
            console.error('[WARN] serializeForAnalysis URLSearchParams fallback:', e.message);
        }
    }
    return JSON.stringify(data);
};

const analyzePayload = (data) => {
    const s = serializeForAnalysis(data);
    if (!s.length) return null;
    return {
        sqlInjection: (
            /--/.test(s) ||
            /'\s*(OR|AND)\s*'/i.test(s) ||
            /\bUNION\s+(?:ALL\s+)?SELECT\b/i.test(s) ||
            /;\s*(?:DROP|INSERT|UPDATE|DELETE|EXEC|EXECUTE)\b/i.test(s) ||
            /\bSLEEP\s*\(\d+\)/i.test(s)
        ),
        xss:               /<script[\s>]|javascript:|on\w+\s*=/i.test(s),
        pathTraversal:     /\.\.[\\/]|\/etc\/(?:passwd|shadow)|%2e%2e/i.test(s),
        commandInjection:  /[;|`$]|\$\(|`[^`]+`/.test(s),
        templateInjection: /\{\{.+?\}\}|\$\{.+?\}|<%/.test(s),
        xxe:               /<!ENTITY|SYSTEM\s+["']/i.test(s),
    };
};

// Preview is sanitised to prevent log injection into NDJSON files.
// Control characters (null bytes, newlines, etc.) are replaced with spaces.
const safePayload = (data) => {
    const s = typeof data === 'string' ? data : JSON.stringify(data);
    const byteLen = Buffer.byteLength(s, 'utf8');
    if (byteLen <= MAX_PAYLOAD_BYTES) return data;
    const preview = s.slice(0, 256).replace(/[\x00-\x1f\x7f]/g, ' ');
    return { truncated: true, originalSize: byteLen, preview };
};

// ─── Request Fingerprinting ───────────────────────────────────────────────────
// TLS cipher (JA3/JA4) is not captured here because TLS typically terminates
// at an upstream proxy. All HTTP-layer signals are captured instead.

const fingerprintRequest = (req) => ({
    tlsCipher:         null,
    httpVersion:       req.httpVersion,
    headerOrder:       Object.keys(req.headers),
    hasAcceptLanguage: !!req.get('Accept-Language'),
    hasReferer:        !!req.get('Referer'),
    connectionType:    req.get('Connection')      || null,
    acceptEncoding:    req.get('Accept-Encoding') || null,
});

// ─── Canary Token Trigger ─────────────────────────────────────────────────────

const logTokenTrigger = (sessionID, ip, triggerType, triggerData) => {
    logJSON(streams.token, {
        sessionID, ip, triggerType, triggerData,
        alert: 'CANARY TOKEN TRIGGERED',
    });
    console.warn(`[CANARY] ${triggerType} | ${ip} | session:${(sessionID ?? 'none').slice(0, 8)}`);
};

// ─── Threat Scoring ───────────────────────────────────────────────────────────

const banEntity = (sessionID, ip, reason, detail) => {
    if (whiteList.has(ip) || bannedIPs.has(ip)) return;
    bannedIPs.add(ip);
    persistBanSnapshot();
    const session = suspiciousSessions.get(sessionID);
    const tool    = session ? identifyScannerTool(session) : 'Unknown';
    logJSON(streams.ban, { sessionID: sessionID ?? 'none', ip, reason, detail, tool });
    console.warn(`[BAN] ${ip} | ${reason} | ${tool}`);
};

const trackIPThreat = (ip, severity) => {
    if (whiteList.has(ip)) return;
    if (!ipThreatScores.has(ip)) {
        ipThreatScores.set(ip, {
            score: 0, firstSeen: Date.now(),
            lastSeen: Date.now(), requestCount: 0,
        });
    }
    const data = ipThreatScores.get(ip);
    data.score += severity;
    data.lastSeen = Date.now();
    data.requestCount++;

    if (data.score >= THRESHOLDS.ip && !bannedIPs.has(ip)) {
        banEntity(null, ip, 'IP score threshold',
            `score:${data.score} requests:${data.requestCount}`);
    }
};

const logSuspiciousAction = (sessionID, ip, action, severity, req, metadata = {}) => {
    if (whiteList.has(ip)) {
        console.log(`[WHITELIST] ${action} from ${ip}`);
        return;
    }

    // Memory cap — Map insertion order makes this O(1)
    if (!suspiciousSessions.has(sessionID) && suspiciousSessions.size >= MAX_SESSIONS) {
        const oldestID = suspiciousSessions.keys().next().value;
        if (oldestID) suspiciousSessions.delete(oldestID);
    }

    if (!suspiciousSessions.has(sessionID)) {
        suspiciousSessions.set(sessionID, {
            ip, ips: new Set([ip]),
            actions: [], firstSeen: Date.now(), lastSeen: Date.now(),
            score: 0, userAgents: new Set(),
            pathSequence: [], methods: new Set(), fingerprints: [],
        });
    }

    const session = suspiciousSessions.get(sessionID);
    const ua      = req.get('User-Agent') || 'none';
    session.lastSeen = Date.now();
    session.ips.add(ip);
    session.userAgents.add(ua);
    if (session.pathSequence.length < 500) session.pathSequence.push(req.path);
    session.methods.add(req.method);
    if (session.fingerprints.length < 100) session.fingerprints.push(fingerprintRequest(req));

    // Evasion bonuses — applied per-event, not stored permanently on session score
    let bonusScore = 0;
    if (session.ips.size > 2)        bonusScore += 4;
    if (session.userAgents.size > 3) bonusScore += 3;
    session.score += severity + bonusScore;

    const targetIntent = targetAnalysis[req.path];
    if (targetIntent) metadata.targetIntent = targetIntent;

    const scannerTool = identifyScannerTool(session);

    if (session.actions.length < 500) {
        session.actions.push({
            timestamp: Date.now(), action, severity, bonusScore,
            userAgent: ua, path: req.path, method: req.method, metadata,
        });
    }

    logJSON(streams.threat, {
        sessionID, ip, action, severity,
        userAgent: ua, path: req.path, method: req.method,
        cumulativeScore: session.score, metadata,
        fingerprint: fingerprintRequest(req), scannerTool,
    });

    trackIPThreat(ip, severity);

    const ipScore = ipThreatScores.get(ip)?.score ?? 0;
    console.log(
        `[INTEL] ${sessionID.slice(0, 8)} | ${action} | ` +
        `Sess:${session.score}/${THRESHOLDS.session} | ` +
        `IP:${ipScore}/${THRESHOLDS.ip} | ${scannerTool}`
    );

    if (session.score >= THRESHOLDS.session && !bannedIPs.has(ip)) {
        banEntity(sessionID, ip, 'Session score threshold', `${session.score} pts`);
    }
};

// ─── Decoy Response Templates ─────────────────────────────────────────────────
// These templates are intentionally generic. Customise them to match whatever
// your server is supposed to be running (CMS, API, corporate site, etc.).
// The more realistic they look, the longer attackers stay engaged.

// ── Git config ──
// Update the remote URL to something plausible for your deployment.
// DECOY_GIT_REMOTE is set in .env — e.g. https://github.com/yourorg/yourapp.git
const DECOY_GIT_REMOTE = process.env.DECOY_GIT_REMOTE || 'https://github.com/org/app.git';

const DECOY_GIT_CONFIG = `[core]
\trepositoryformatversion = 0
\tfilemode = false
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = ${DECOY_GIT_REMOTE}
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main`;

// ── WordPress login ──
// Customise DECOY_SITE_NAME in .env to match your site's name.
const DECOY_SITE_NAME = process.env.DECOY_SITE_NAME || 'My Site';

const DECOY_WP_LOGIN = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>Log In &lsaquo; ${DECOY_SITE_NAME} &#8212; WordPress</title>
  <link rel="stylesheet" href="/wp-includes/css/buttons.css"/>
</head>
<body class="login">
  <div id="login">
    <h1><a href="/">${DECOY_SITE_NAME}</a></h1>
    <form method="post" action="/wp-login.php">
      <label for="user_login">Username</label>
      <input type="text" name="log" id="user_login" autocomplete="username"/>
      <label for="user_pass">Password</label>
      <input type="password" name="pwd" id="user_pass" autocomplete="current-password"/>
      <input type="submit" name="wp-submit" value="Log In"/>
      <input type="hidden" name="redirect_to" value="/wp-admin/"/>
    </form>
  </div>
</body>
</html>`;

const DECOY_WP_LOGIN_FAIL = DECOY_WP_LOGIN.replace('</form>', `
  <div id="login_error">
    <strong>Error</strong>: The username or password you entered is incorrect.
  </div>
</form>`);

// ── Spring Boot actuator ──
const DECOY_ACTUATOR = { status: 'UP', components: { db: { status: 'UP' }, ping: { status: 'UP' } } };

// ── phpMyAdmin ──
const DECOY_PMA = `<!DOCTYPE html>
<html>
<head><title>phpMyAdmin</title></head>
<body>
  <form method="post" action="index.php">
    <input type="text"     name="pma_username" placeholder="Username"/>
    <input type="password" name="pma_password" placeholder="Password"/>
    <input type="submit"   value="Go"/>
  </form>
</body>
</html>`;

const DECOY_PMA_FAIL = DECOY_PMA.replace(
    '<input type="submit"',
    '<p style="color:red">Access denied</p><input type="submit"'
);

// ─── Global Middleware ────────────────────────────────────────────────────────

// 1. Ban check — evaluated before any other processing
app.use((req, res, next) => {
    if (bannedIPs.has(getTrustedIP(req)))
        return res.status(403).send('<h1>403 Forbidden</h1>');
    next();
});

// 2. Spoof server identity — change to match your deployment context
app.use((req, res, next) => {
    res.setHeader('Server', process.env.DECOY_SERVER_HEADER || 'nginx/1.18.0');
    next();
});

// 3. Known scanner UA detection — logs and scores, never blocks on its own
app.use((req, res, next) => {
    const ua = req.get('User-Agent') || '';
    const knownScanners = [
        'zgrab', 'masscan', 'Go-http-client',
        'libredtail', 'python-requests', 'Nuclei', 'curl/',
    ];
    const matched = knownScanners.find(s => ua.includes(s));
    if (matched) {
        const { sessionID, ip } = getSessionIdentity(req, res);
        logSuspiciousAction(
            sessionID, ip,
            `Known scanner UA: ${ua.slice(0, 80)}`, 5, req,
            { scannerUA: matched }
        );
    }
    next();
});

// ─── Trap Routes ─────────────────────────────────────────────────────────────

app.get('/robots.txt', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'robots.txt access', 1, req,
        { targetIntent: 'Standard reconnaissance' });
    res.type('text/plain').send(
        'User-agent: *\nDisallow: /admin/\nDisallow: /api/\nSitemap: /sitemap.xml'
    );
});

app.get('/sitemap.xml', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'sitemap.xml access', 1, req,
        { targetIntent: 'Attack surface mapping' });
    res.type('application/xml').send(
        '<?xml version="1.0" encoding="UTF-8"?>\n' +
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n' +
        '  <url><loc>/</loc></url>\n</urlset>'
    );
});

// .env — dynamically generated with canary-tagged values and runtime-generated secrets
app.get('/.env', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Environment file access', 4, req,
        { targetIntent: 'Config file enumeration' });
    logTokenTrigger(sessionID, ip, 'ENV_FILE_ACCESSED', { path: req.path });
    // Customise the variable names and values to match your application's .env format.
    // The important thing is that DECOY_AWS_KEY_ID / SECRET appear here so an attacker
    // who grabs this file can be tracked when they try to use those credentials.
    res.type('text/plain').send(
`PORT=3000
NODE_ENV=production
AWS_ACCESS_KEY_ID=${DECOY_AWS_KEY_ID}
AWS_SECRET_ACCESS_KEY=${DECOY_AWS_SECRET}
AWS_REGION=us-east-1
DATABASE_URL=postgresql://admin:${DECOY_DB_PASSWORD}@db.internal:5432/${canary.dbSchema}
APP_API_KEY=${canary.apiKeyFrag}
JWT_SECRET=${DECOY_JWT_SECRET}
CDN_BASE=https://cdn.example.com${canary.cdnPath}`
    );
});

// .git/config
app.get('/.git/config', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Version control exposure', 3, req,
        { targetIntent: 'VCS enumeration' });
    logTokenTrigger(sessionID, ip, 'GIT_CONFIG_ACCESSED', { path: req.path });
    res.type('text/plain').send(DECOY_GIT_CONFIG);
});

// config.json — embeds canary DB schema name and analytics ID
app.get('/config.json', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Configuration discovery', 3, req);
    res.json({
        version:   '1.0.0',
        api:       { baseUrl: '/api/v1' },
        database:  { name: canary.dbSchema },
        analytics: { id: canary.analyticsId },
    });
});

// .aws/credentials — same decoy key pair as .env so either access path is traceable
app.get('/.aws/credentials', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'AWS credential theft attempt', 7, req,
        { targetIntent: 'Cloud credential exfiltration' });
    logTokenTrigger(sessionID, ip, 'AWS_CREDENTIALS_ACCESSED', { path: req.path });
    res.type('text/plain').send(
`[default]
aws_access_key_id = ${DECOY_AWS_KEY_ID}
aws_secret_access_key = ${DECOY_AWS_SECRET}
region = us-east-1`
    );
});

// WordPress
app.get('/wp-login.php', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'WordPress exploit attempt', 3, req);
    res.type('text/html').send(DECOY_WP_LOGIN);
});

app.post('/wp-login.php', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const payloadAnalysis = analyzePayload(req.body);
    logSuspiciousAction(sessionID, ip, 'WordPress login POST', 5, req, { payloadAnalysis });
    logJSON(streams.auth, {
        sessionID, ip, type: 'WP_LOGIN_ATTEMPT',
        payload: safePayload(req.body), payloadAnalysis,
    });
    res.type('text/html').send(DECOY_WP_LOGIN_FAIL);
});

app.get(['/wp-admin', '/wp-admin/'], (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'WordPress admin enumeration', 3, req);
    res.redirect(301, '/wp-login.php');
});

// Spring Boot actuator — respond with valid JSON so the scanner doesn't
// immediately rule out this being a Spring app
app.get(['/actuator', '/actuator/health'], (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Spring Boot actuator probe', 3, req);
    res.json(DECOY_ACTUATOR);
});

// phpMyAdmin
app.get(['/phpMyAdmin', '/phpMyAdmin/', '/phpmyadmin', '/phpmyadmin/'], (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Database admin enumeration', 3, req);
    res.type('text/html').send(DECOY_PMA);
});

app.post(['/phpMyAdmin', '/phpMyAdmin/', '/phpmyadmin', '/phpmyadmin/'], (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const payloadAnalysis = analyzePayload(req.body);
    logSuspiciousAction(sessionID, ip, 'phpMyAdmin login POST', 6, req, { payloadAnalysis });
    logJSON(streams.auth, {
        sessionID, ip, type: 'PHPMYADMIN_LOGIN_ATTEMPT',
        payload: safePayload(req.body), payloadAnalysis,
    });
    res.type('text/html').send(DECOY_PMA_FAIL);
});

// Apache Druid CVE-2021-25646
app.get('/druid/index.html', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Apache Druid RCE scan (CVE-2021-25646)', 5, req,
        { cve: 'CVE-2021-25646' });
    res.status(404).send('Not Found');
});

// PHPUnit RCE CVE-2017-9841 — all three path variants seen in the wild
const phpUnitPaths = [
    '/api/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
    '/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
    '/public/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php',
];
app.all(phpUnitPaths, (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const payloadAnalysis = req.method === 'POST' ? analyzePayload(req.body) : null;
    logSuspiciousAction(sessionID, ip, 'PHPUnit RCE (CVE-2017-9841)', 8, req,
        { cve: 'CVE-2017-9841', payloadAnalysis });
    if (req.method === 'POST') {
        logJSON(streams.payload, {
            sessionID, ip, type: 'PHPUNIT_RCE_PAYLOAD',
            payload: safePayload(req.body), payloadAnalysis,
        });
    }
    res.status(404).send('Not Found');
});

// ThinkPHP RCE CVE-2018-20062 and PEAR path traversal
// Payloads arrive via GET query string OR POST body — both are checked
// independently to prevent a body key collision masking a query-string payload.
app.all('/index.php', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const query = req.query;
    const body  = req.method === 'POST' ? (req.body || {}) : {};
    const combined = { ...query, ...body };

    const queryAnalysis   = analyzePayload(query);
    const bodyAnalysis    = analyzePayload(body);
    const payloadAnalysis = queryAnalysis || bodyAnalysis;

    let action   = 'index.php probe';
    let severity = 2;
    let detectedType = null;

    const sParam    = String(query.s || query.c || query.f || body.s || body.c || body.f || '');
    const method    = String(query._method || body._method || '');
    const langParam = String(query.lang || body.lang || '');

    if (sParam.toLowerCase().includes('think') || method.toLowerCase().includes('think')) {
        action       = 'ThinkPHP RCE (CVE-2018-20062)';
        severity     = 9;
        detectedType = 'THINKPHP_RCE';
    } else if (langParam.includes('..')) {
        action       = 'PEAR path traversal';
        severity     = 9;
        detectedType = 'PATH_TRAVERSAL';
    } else if (bodyAnalysis && (bodyAnalysis.commandInjection || bodyAnalysis.templateInjection)) {
        severity = Math.max(severity, 6);
    }

    if (detectedType) {
        logJSON(streams.payload, {
            sessionID, ip, type: detectedType,
            payload: safePayload(combined), payloadAnalysis,
        });
    }

    logSuspiciousAction(sessionID, ip, action, severity, req,
        { payload: safePayload(combined), payloadAnalysis });
    res.status(404).send('Not Found');
});

// Docker API exposure
app.get('/containers/json', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Docker API exposure check', 7, req);
    res.status(404).send('Not Found');
});

// ─── Fake Auth Endpoint (JWT Canary) ─────────────────────────────────────────
// Presents a plausible login endpoint. Issued JWTs carry canary issuer/audience
// values — if replayed or exfiltrated, the token is traceable.
// Adjust the endpoint path (/api/login) to match your application's auth route.

app.post('/api/login', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const { username }      = req.body || {};
    const payloadAnalysis   = analyzePayload(req.body);

    logSuspiciousAction(sessionID, ip, 'Fake auth endpoint hit', 6, req,
        { username: username?.slice(0, 64), payloadAnalysis });
    logJSON(streams.auth, {
        sessionID, ip, type: 'LOGIN_ATTEMPT',
        username: username?.slice(0, 64), payloadAnalysis,
    });
    logTokenTrigger(sessionID, ip, 'AUTH_ENDPOINT_ACCESSED',
        { username: username?.slice(0, 64) });

    const token = jwt.sign(
        { sub: crypto.randomBytes(8).toString('hex'), role: 'user', aud: canary.jwtAudience },
        DECOY_JWT_SECRET,
        { issuer: canary.jwtIssuer, expiresIn: '1h' }
    );

    res.json({ token, expiresIn: 3600 });
});

// ─── Your Real Application Routes ─────────────────────────────────────────────
// Add your actual application routes here, above the static file middleware
// and the catch-all trap. Example:
//
// app.get('/api/status', (req, res) => res.json({ status: 'ok' }));
//
// If you use a rate limiter on a real endpoint, import express-rate-limit and
// follow the pattern used in the original template. Non-browser User-Agent
// requests to real endpoints can also be scored:
//
// const isBrowser = /Mozilla|Chrome|Safari|Firefox|Edge/i.test(ua);
// if (!isBrowser) logSuspiciousAction(sessionID, ip, 'API probe (non-browser UA)', 2, req);

// ─── Static Files ─────────────────────────────────────────────────────────────
// Serves files from the /public directory. Place your frontend assets there.
// This middleware must come after all trap and application routes.

app.use(express.static('public'));

// ─── Catch-all 404 Trap ───────────────────────────────────────────────────────
// Catches every path not matched above. Scores +2 and logs path + method.
// POST bodies are analysed and written to payloads.log.
// This is where novel scanner payloads and unrecognised path variants land.

app.use((req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);

    const payloadAnalysis = (req.method !== 'GET' && req.method !== 'HEAD')
        ? analyzePayload(req.body)
        : null;

    logSuspiciousAction(sessionID, ip, `Unhandled path: ${req.path.slice(0, 120)}`, 2, req,
        { method: req.method, payloadAnalysis });

    if (payloadAnalysis) {
        logJSON(streams.payload, {
            sessionID, ip, type: 'UNHANDLED_POST',
            path: req.path.slice(0, 120),
            payload: safePayload(req.body), payloadAnalysis,
        });
    }

    res.status(404).send('Not Found');
});

// ─── Session Cleanup & Eviction ───────────────────────────────────────────────

const runCleanup = () => {
    const now = Date.now();
    let evicted = 0;
    let retained = 0;

    for (const [sessionID, session] of suspiciousSessions.entries()) {
        const age      = now - session.lastSeen;
        const isOld    = age > SESSION_TTL;
        const isExpired = age > SESSION_MAX_AGE;
        const highValue = session.score >= 10;

        if (isExpired) {
            if (highValue) {
                logJSON(streams.eviction, {
                    sessionID, ip: session.ip, score: session.score,
                    scanner: identifyScannerTool(session),
                    actionCount: session.actions.length,
                    pathSequence: session.pathSequence.slice(-20),
                    reason: 'max_age_eviction',
                });
            }
            suspiciousSessions.delete(sessionID);
            evicted++;
        } else if (isOld && !highValue) {
            suspiciousSessions.delete(sessionID);
            evicted++;
        } else {
            retained++;
        }
    }

    for (const [ip, data] of ipThreatScores.entries()) {
        if (now - data.lastSeen > SESSION_TTL && data.score < 10)
            ipThreatScores.delete(ip);
    }

    for (const [fp, data] of ipSessionMap.entries()) {
        if (now - data.timestamp > SESSION_TTL) ipSessionMap.delete(fp);
    }

    console.log(
        `[CLEANUP] Evicted:${evicted} Retained:${retained} ` +
        `Banned:${bannedIPs.size} IPs:${ipThreatScores.size} FPs:${ipSessionMap.size}`
    );
};

setInterval(runCleanup, CLEANUP_INTERVAL);

// ─── Process-level Error Handlers ────────────────────────────────────────────

process.on('uncaughtException', (err) => {
    console.error('[FATAL] Uncaught exception:', err);
    Object.values(streams).forEach(s => { try { s.end(); } catch {} });
    process.exit(1);
});

process.on('unhandledRejection', (reason) => {
    console.error('[FATAL] Unhandled rejection:', reason instanceof Error ? reason.stack : reason);
});

process.on('SIGTERM', () => {
    if (_persistTimer) {
        clearTimeout(_persistTimer);
        _persistTimer = null;
        const tmp = BAN_SNAPSHOT_PATH + '.tmp';
        try {
            fs.writeFileSync(tmp, JSON.stringify([...bannedIPs], null, 2));
            fs.renameSync(tmp, BAN_SNAPSHOT_PATH);
        } catch (err) {
            console.error('[BAN-PERSIST] Final snapshot write failed:', err.message);
        }
    }
    Object.values(streams).forEach(s => { try { s.end(); } catch {} });
    process.exit(0);
});

// ─── Startup ──────────────────────────────────────────────────────────────────

const PORT = parseInt(process.env.PORT, 10) || 3000;

(async () => {
    initStreams();   // must come first — loadBans may write error logs
    loadBans();

    app.listen(PORT, () => {
        console.log('=========================================');
        console.log(`HONEYPOT ACTIVE  →  http://localhost:${PORT}`);
        console.log(`Trust proxy:       ${app.get('trust proxy')} hop(s)`);
        console.log(`Session threshold: ${THRESHOLDS.session} pts | IP threshold: ${THRESHOLDS.ip} pts`);
        console.log(`Decoy AWS key ID:  ${DECOY_AWS_KEY_ID}`);
        console.log(`Log directory:     ${path.join(__dirname, 'logs')}`);

        const placeholders = Object.entries(canary)
            .filter(([, v]) => v.includes('REPLACE_WITH'));
        if (placeholders.length) {
            console.warn(`[WARN] Canary fields using placeholder values: ${placeholders.map(([k]) => k).join(', ')}`);
            console.warn('[WARN] Set CANARY_* variables in .env before deploying to production.');
        }
        console.log('=========================================');
    });
})();
