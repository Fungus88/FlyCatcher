'use strict';

const express      = require('express');
const axios        = require('axios');
const path         = require('path');
const fs           = require('fs');
const crypto       = require('crypto');
const cookieParser = require('cookie-parser');
const jwt          = require('jsonwebtoken');
const rateLimit    = require('express-rate-limit');
require('dotenv').config();

// ─── Constants ────────────────────────────────────────────────────────────────

// Ban thresholds — tune via env vars to match your traffic volume.
// Lower values = more aggressive banning; higher = more tolerance.
const THRESHOLDS = {
    session: parseInt(process.env.SESSION_THRESHOLD ?? '25', 10),
    ip:      parseInt(process.env.IP_THRESHOLD      ?? '20', 10),
};

const SESSION_TTL        = 24 * 60 * 60 * 1000;  // 24 h
const SESSION_MAX_AGE    =  7 * 24 * 60 * 60 * 1000;  // 7-day hard eviction
const FINGERPRINT_TTL    = 10 * 60 * 1000;        // 10 min
const CLEANUP_INTERVAL   = 60 * 60 * 1000;        // 1 h
const MAX_PAYLOAD_BYTES  = 4096;

// Memory caps — prevent unbounded growth under sustained flood
const MAX_SESSIONS       = 10_000;   // suspiciousSessions
const MAX_FP_ENTRIES     = 50_000;   // ipSessionMap fingerprints

// Log rotation: 6 files × 10 MB × 4 generations = 240 MB ceiling.
// Adjust MAX_LOG_BYTES / MAX_LOG_ROTATIONS for your available disk space.
const MAX_LOG_BYTES      = 10 * 1024 * 1024;   // 10 MB per file
const MAX_LOG_ROTATIONS  = 3;                   // keep .1 through .3

// Cover story app name — used in decoy git config, WP login page, and CDN URL.
// Set APP_NAME in .env to match your frontend's project name.
const APP_NAME = process.env.APP_NAME || 'quoteboard';

// Cookie secret — from .env if set, otherwise generated at startup.
const COOKIE_SECRET = process.env.COOKIE_SECRET || crypto.randomBytes(32).toString('hex');

// Additional IPs to whitelist beyond localhost (comma-separated in .env).
// Example: WHITELIST_IPS=10.0.0.1,10.0.0.2
const whiteList = new Set(['127.0.0.1', '::1']);
if (process.env.WHITELIST_IPS) {
    for (const ip of process.env.WHITELIST_IPS.split(',').map(s => s.trim()).filter(Boolean))
        whiteList.add(ip);
}

// Used to warn once per unique private-range IP seen as req.ip —
// indicates 'trust proxy' is misconfigured for the current deployment.
const PRIVATE_IP_RE = /^(127\.|10\.|172\.(1[6-9]|2\d|3[01])\.|192\.168\.|::1$|fc00:|fd[0-9a-f]{2}:)/i;
const _warnedPrivateIPs = new Set();

// ─── Canary Components ────────────────────────────────────────────────────────
// These values are loaded from .env so the source code can be public without
// burning your live token IDs.
//
// Generate real tokens at https://canarytokens.org and paste them into .env.
// The honeypot functions without them, but you won't receive out-of-band alerts
// if an attacker actually uses the decoy credentials.
//
//   CANARY_JWT_AUDIENCE  — JWT canary token (audience field)
//   CANARY_CDN_PATH      — URL canary path  (e.g. /cdn/assets/TOKEN/bundle.js)
//   CANARY_GTM_ID        — Web bug / GTM token ID
//   CANARY_DB_SCHEMA     — Unique schema name token
//   CANARY_API_KEY_FRAG  — Custom API key token
//   CANARY_AWS_KEY_ID    — AWS ID canary (optional — auto-generated if unset)
//   CANARY_AWS_SECRET    — AWS secret canary (optional — auto-generated if unset)

const canary = {
    jwtIssuer:   'canarytokens.com',
    jwtAudience: process.env.CANARY_JWT_AUDIENCE || 'terms/feedback/traffic/REPLACE_ME',
    cdnPath:     process.env.CANARY_CDN_PATH     || '/cdn/assets/REPLACE_ME/bundle.js',
    analyticsId: process.env.CANARY_GTM_ID       || 'GTM-REPLACE_ME',
    dbSchema:    process.env.CANARY_DB_SCHEMA     || 'replace_me_schema',
    apiKeyFrag:  process.env.CANARY_API_KEY_FRAG  || 'REPLACE_ME_API_KEY',
};

// ─── App Bootstrap ────────────────────────────────────────────────────────────

const app = express();

// Set TRUST_PROXY_HOPS to match your deployment:
//   1 = single reverse proxy (Nginx, Caddy, Cloudflare, etc.)  ← default
//   2 = two hops (e.g. CDN + application load balancer)
//   0 = no proxy / direct exposure
app.set('trust proxy', parseInt(process.env.TRUST_PROXY_HOPS ?? '1', 10));
app.use(express.json({ limit: '16kb' }));
app.use(express.urlencoded({ extended: true, limit: '16kb' }));
app.use(cookieParser(COOKIE_SECRET));
app.disable('x-powered-by');

// Generated fresh at startup — not hardcoded, so source exposure doesn't
// reveal that these are fake. Consistent within a single server process.
const DECOY_JWT_SECRET  = crypto.randomBytes(32).toString('hex');
const DECOY_AWS_KEY_ID  = process.env.CANARY_AWS_KEY_ID || `AKIA${crypto.randomBytes(8).toString('hex').toUpperCase().slice(0, 16)}`;
const DECOY_AWS_SECRET  = process.env.CANARY_AWS_SECRET || crypto.randomBytes(20).toString('base64');
const DECOY_DB_PASSWORD = crypto.randomBytes(12).toString('base64');

// ─── Rotating Log Streams ─────────────────────────────────────────────────────
// Each stream tracks its own byte count. When a write would push the file over
// MAX_LOG_BYTES, the file is rotated synchronously before the write proceeds.
// Rotation: file.log → file.1.log → file.2.log … up to MAX_LOG_ROTATIONS.
// Oldest rotation is deleted when the limit is reached.

class RotatingStream {
    constructor(filename) {
        this.filepath  = path.join(__dirname, filename);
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

        // Shift existing rotations up: .2 → .3, .1 → .2
        for (let i = MAX_LOG_ROTATIONS - 1; i >= 1; i--) {
            const src  = `${this.filepath}.${i}`;
            const dest = `${this.filepath}.${i + 1}`;
            if (fs.existsSync(src)) {
                if (i === MAX_LOG_ROTATIONS - 1 && fs.existsSync(dest)) {
                    fs.unlinkSync(dest);   // delete oldest
                }
                fs.renameSync(src, dest);
            }
        }

        // Current file becomes .1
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
// startup, so bans in .1/.2/.3 would be silently lost across restarts.
// Solution: maintain banned_ips.json as a separate, never-rotated authoritative
// source. It is rewritten atomically (write to .tmp, then rename) whenever a
// new ban is issued. Startup reads only this file.

const BAN_SNAPSHOT_PATH = path.join(__dirname, 'banned_ips.json');

// Debounced — coalesces rapid ban events into a single disk write within a 5s
// window. bannedIPs is already in memory so the 403 check is unaffected by
// the delay. Worst case on crash: 5 seconds of bans are not persisted.
let _persistTimer = null;
const persistBanSnapshot = () => {
    if (_persistTimer) return;
    _persistTimer = setTimeout(async () => {
        _persistTimer = null;
        const tmp = BAN_SNAPSHOT_PATH + '.tmp';
        try {
            await fs.promises.writeFile(tmp, JSON.stringify([...bannedIPs], null, 2));
            await fs.promises.rename(tmp, BAN_SNAPSHOT_PATH);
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
        console.log(`[INIT] ${bannedIPs.size} banned IPs loaded from snapshot.`);
    } catch (err) {
        console.error('[INIT] Ban snapshot load error:', err.message);
    }
};

// ─── IP Resolution ────────────────────────────────────────────────────────────

const getTrustedIP = (req) => req.ip || req.socket?.remoteAddress || '0.0.0.0';

// ─── Session Correlation ──────────────────────────────────────────────────────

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

    // Use signed cookies — cookieParser(COOKIE_SECRET) validates the signature.
    // An attacker who observes a valid cookie ID cannot forge a new one that
    // passes signature verification. req.signedCookies returns false for tampered values.
    let sessionID = req.signedCookies?.session_id;
    if (!sessionID || typeof sessionID !== 'string' || !/^[0-9a-f]{32}$/.test(sessionID))
        sessionID = crypto.randomBytes(16).toString('hex');

    // Cookie is always re-set — refreshes maxAge on every non-cached request,
    // whether the ID was newly generated or read from an existing signed cookie.
    res.cookie('session_id', sessionID, {
        httpOnly: true,
        secure:   true,
        signed:   true,
        maxAge:   SESSION_TTL,
        sameSite: 'lax',
    });

    // Memory cap on fingerprint map — evict oldest entry if at limit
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
// Keys must exactly match req.path at the time logSuspiciousAction is called.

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

    if (uas.some(u => u.includes('libredtail')))     return 'libredtail-http';
    if (uas.some(u => u.includes('zgrab')))           return 'ZGrab/Censys';
    if (uas.some(u => u.includes('Go-http-client')))  return 'Go Scanner';
    if (uas.some(u => u.includes('python-requests'))) return 'Python/requests';
    if (uas.some(u => u.includes('Nuclei')))          return 'Nuclei';
    if (uas.some(u => u.includes('curl/')))           return 'curl';
    if (paths.some(p => p.includes('phpunit')))       return 'PHPUnit Exploiter';
    if (paths.some(p => p.includes('think')))         return 'ThinkPHP Exploiter';
    if (session.userAgents?.size > 2)                 return 'Multi-UA Scanner';
    return 'Unknown';
};

// ─── Payload Analysis ─────────────────────────────────────────────────────────
// SQL injection detection uses patterns that require injection context,
// not bare characters. A lone apostrophe in "O'Brien" is not a hit.
// Patterns target: comment sequences, tautology injection, UNION SELECT,
// and statement-terminating keyword sequences.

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

const safePayload = (data) => {
    const s = typeof data === 'string' ? data : JSON.stringify(data);
    const byteLen = Buffer.byteLength(s, 'utf8');
    if (byteLen <= MAX_PAYLOAD_BYTES) return data;
    const preview = s.slice(0, 256).replace(/[\x00-\x1f\x7f]/g, ' ');
    return { truncated: true, originalSize: byteLen, preview };
};

// ─── Request Fingerprinting ───────────────────────────────────────────────────
// TLS cipher (JA3/JA4) is null when TLS terminates upstream.
// All HTTP-layer attributes are captured.

const fingerprintRequest = (req) => ({
    tlsCipher:         null,
    httpVersion:       req.httpVersion,
    headerOrder:       Object.keys(req.headers),
    hasAcceptLanguage: !!req.get('Accept-Language'),
    hasReferer:        !!req.get('Referer'),
    connectionType:    req.get('Connection')      || null,
    acceptEncoding:    req.get('Accept-Encoding') || null,
});

// ─── Webhook Alerting ─────────────────────────────────────────────────────────
// Set ALERT_WEBHOOK_URL in .env to receive out-of-band alerts for bans and
// canary token triggers. Accepts any HTTP endpoint (Discord, Slack, custom).
// Fire-and-forget — a failed delivery never affects the request pipeline.

const ALERT_WEBHOOK_URL = process.env.ALERT_WEBHOOK_URL || null;

const sendAlert = (severity, payload) => {
    if (!ALERT_WEBHOOK_URL) return;
    axios.post(ALERT_WEBHOOK_URL, {
        ...payload,
        severity,
        timestamp: new Date().toISOString(),
    }, { timeout: 4000 }).catch(err =>
        console.error('[ALERT] Webhook delivery failed:', err.message)
    );
};

// ─── Canary Token Trigger ─────────────────────────────────────────────────────

const logTokenTrigger = (sessionID, ip, triggerType, triggerData) => {
    logJSON(streams.token, {
        sessionID, ip, triggerType, triggerData,
        alert: 'CANARY TOKEN TRIGGERED',
    });
    console.warn(`[CANARY] ${triggerType} | ${ip} | session:${(sessionID ?? 'none').slice(0, 8)}`);
    sendAlert(8, { event: 'CANARY_TRIGGER', ip, triggerType, triggerData, sessionID: sessionID ?? 'none' });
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
    sendAlert(10, { event: 'BAN', ip, reason, detail, tool, sessionID: sessionID ?? 'none' });
};

const trackIPThreat = (ip, severity) => {
    if (whiteList.has(ip)) return;
    if (!ipThreatScores.has(ip)) {
        ipThreatScores.set(ip, { score: 0, firstSeen: Date.now(), lastSeen: Date.now(), requestCount: 0 });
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

    // Memory cap — Map preserves insertion order; keys().next() is the oldest entry, O(1).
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
    if (session.pathSequence.length < 100) session.pathSequence.push(req.path);
    session.methods.add(req.method);
    if (session.fingerprints.length < 50) session.fingerprints.push(fingerprintRequest(req));

    let bonusScore = 0;
    if (session.ips.size > 2)        bonusScore += 4;
    if (session.userAgents.size > 3) bonusScore += 3;
    session.score += severity + bonusScore;

    const targetIntent = targetAnalysis[req.path];
    if (targetIntent) metadata.targetIntent = targetIntent;

    const scannerTool = identifyScannerTool(session);

    if (session.actions.length < 100) {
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

const DECOY_GIT_CONFIG = `[core]
\trepositoryformatversion = 0
\tfilemode = false
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = https://github.com/org/${APP_NAME}.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main`;

const DECOY_WP_LOGIN = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>Log In &lsaquo; ${APP_NAME} &#8212; WordPress</title>
<link rel="stylesheet" href="/wp-includes/css/buttons.css"/>
</head>
<body class="login">
<div id="login">
<h1><a href="/">${APP_NAME}</a></h1>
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

// Spring Boot — return a real-looking health response, not a 404
const DECOY_ACTUATOR = { status: 'UP', components: { db: { status: 'UP' }, ping: { status: 'UP' } } };

// phpMyAdmin login page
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

// ─── Nginx Error Pages ────────────────────────────────────────────────────────
// Exact HTML body that nginx/1.18.0 generates for 403 and 404.
// Content-Type is intentionally set to 'text/html' without a charset suffix —
// nginx does not append '; charset=utf-8' on its own error pages, and that
// difference alone is enough for ZGrab/Nmap to flag us as non-nginx.

const NGINX_403 = '<html>\n<head><title>403 Forbidden</title></head>\n<body>\n<center><h1>403 Forbidden</h1></center>\n<hr><center>nginx/1.18.0</center>\n</body>\n</html>';
const NGINX_404 = '<html>\n<head><title>404 Not Found</title></head>\n<body>\n<center><h1>404 Not Found</h1></center>\n<hr><center>nginx/1.18.0</center>\n</body>\n</html>';

const nginxError = (res, status) =>
    res.status(status).set('Content-Type', 'text/html').send(
        status === 403 ? NGINX_403 : NGINX_404
    );

// ─── Global Middleware ────────────────────────────────────────────────────────

// 1. Ban check — first thing, before any processing
app.use((req, res, next) => {
    const ip = getTrustedIP(req);
    if (bannedIPs.has(ip))
        return nginxError(res, 403);
    // Warn once per unique private-range IP — likely means 'trust proxy' is
    // misconfigured for the current deployment (wrong hop count, different proxy).
    if (PRIVATE_IP_RE.test(ip) && !whiteList.has(ip) && !_warnedPrivateIPs.has(ip)) {
        _warnedPrivateIPs.add(ip);
        console.warn(
            `[PROXY-WARN] req.ip resolved to private address ${ip} — ` +
            `check 'trust proxy' setting (currently: ${app.get('trust proxy')}). ` +
            `Behind Cloudflare or plain Nginx? Adjust TRUST_PROXY_HOPS.`
        );
    }
    next();
});

// 2. Spoof server identity
app.use((req, res, next) => {
    res.setHeader('Server', 'nginx/1.18.0');
    next();
});

// 3. Scanner UA detection — log and continue; never block here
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

// ─── Rate Limiter for /api/quote ──────────────────────────────────────────────

const quoteLimiter = rateLimit({
    windowMs:        60 * 1000,
    max:             30,
    standardHeaders: true,
    legacyHeaders:   false,
    keyGenerator:    (req) => getTrustedIP(req),
    handler: (req, res) => {
        const { sessionID, ip } = getSessionIdentity(req, res);
        logSuspiciousAction(sessionID, ip, 'Rate limit exceeded on /api/quote', 3, req);
        res.status(429).json({ error: 'Too many requests' });
    },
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

// .env — dynamic decoy; every field either canary-tagged or freshly generated
app.get('/.env', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Environment file access', 4, req,
                        { targetIntent: 'Config file enumeration' });
    logTokenTrigger(sessionID, ip, 'ENV_FILE_ACCESSED', { path: req.path });
    res.type('text/plain').send([
        'PORT=3000',
        'NODE_ENV=production',
        `AWS_ACCESS_KEY_ID=${DECOY_AWS_KEY_ID}`,
        `AWS_SECRET_ACCESS_KEY=${DECOY_AWS_SECRET}`,
        'AWS_REGION=us-east-1',
        `DATABASE_URL=postgresql://sysadmin:${DECOY_DB_PASSWORD}@db-prod.rds.amazonaws.com:5432/${canary.dbSchema}`,
        `API_NINJA_KEY=${canary.apiKeyFrag}`,
        `JWT_SECRET=${DECOY_JWT_SECRET}`,
        `CDN_BASE=https://cdn.${APP_NAME}.io${canary.cdnPath}`,
    ].join('\n'));
});

// .git/config — realistic project config
app.get('/.git/config', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Version control exposure', 3, req,
                        { targetIntent: 'VCS enumeration' });
    logTokenTrigger(sessionID, ip, 'GIT_CONFIG_ACCESSED', { path: req.path });
    res.type('text/plain').send(DECOY_GIT_CONFIG);
});

// config.json — includes canary analyticsId and dbSchema
app.get('/config.json', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Configuration discovery', 3, req);
    res.json({
        version:   '2.1.0',
        api:       { baseUrl: '/api/v2' },
        database:  { name: canary.dbSchema },
        analytics: { id: canary.analyticsId },
    });
});

// AWS credentials — highest-value canary surface
app.get('/.aws/credentials', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'AWS credential theft attempt', 7, req,
                        { targetIntent: 'Cloud credential exfiltration' });
    logTokenTrigger(sessionID, ip, 'AWS_CREDENTIALS_ACCESSED', { path: req.path });
    res.type('text/plain').send([
        '[default]',
        `aws_access_key_id = ${DECOY_AWS_KEY_ID}`,
        `aws_secret_access_key = ${DECOY_AWS_SECRET}`,
        'region = us-east-1',
    ].join('\n'));
});

// WordPress — serve realistic HTML, not a 404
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

// Spring Boot actuator — return JSON, not a 404
app.get(['/actuator', '/actuator/health'], (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Spring Boot actuator probe', 3, req);
    res.json(DECOY_ACTUATOR);
});

// phpMyAdmin — return a login form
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

// Apache Druid
app.get('/druid/index.html', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Apache Druid RCE scan (CVE-2021-25646)', 5, req,
                        { cve: 'CVE-2021-25646' });
    nginxError(res, 404);
});

// PHPUnit RCE — all three path variants, GET and POST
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
    nginxError(res, 404);
});

// index.php — ThinkPHP RCE and PEAR path traversal
// Payloads arrive via GET query string OR POST body depending on tool/variant.
// All known ThinkPHP params: s, c, f, _method (GET or POST).
// PEAR traversal: lang param (GET or POST).
app.all('/index.php', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const query = req.query;
    const body  = req.method === 'POST' ? (req.body || {}) : {};

    const combined = { ...query, ...body };

    const queryAnalysis   = analyzePayload(query);
    const bodyAnalysis    = analyzePayload(body);
    const payloadAnalysis = queryAnalysis || bodyAnalysis;

    let action       = 'index.php probe';
    let severity     = 2;
    let detectedType = null;

    const sParam = String(query.s || query.c || query.f || body.s || body.c || body.f || '');
    const method = String(query._method || body._method || '');
    if (sParam.toLowerCase().includes('think') || method.toLowerCase().includes('think')) {
        action       = 'ThinkPHP RCE (CVE-2018-20062)';
        severity     = 9;
        detectedType = 'THINKPHP_RCE';
    }

    const langParam = String(query.lang || body.lang || '');
    if (!detectedType && langParam.includes('..')) {
        action       = 'PEAR path traversal';
        severity     = 9;
        detectedType = 'PATH_TRAVERSAL';
    }

    if (!detectedType && bodyAnalysis && (
        bodyAnalysis.commandInjection || bodyAnalysis.templateInjection
    )) {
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
    nginxError(res, 404);
});

// Docker API
app.get('/containers/json', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Docker API exposure check', 7, req);
    nginxError(res, 404);
});

// ─── Fake Auth Endpoint (JWT Canary) ─────────────────────────────────────────
// Plausibly, a quote site might have accounts for saving favourites.
// The issued JWT carries a canary issuer/audience — if this token is replayed
// or exfiltrated, it will trigger a Canarytokens.org alert.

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

// ─── Real Endpoint: /api/quote ────────────────────────────────────────────────
// Get a free API key at https://api-ninjas.com — set it as API_NINJA_KEY in .env.
// If unset, a hardcoded fallback quote is returned instead.

app.get('/api/quote', quoteLimiter, async (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    const ua = req.get('User-Agent') || '';

    const isBrowser = /Mozilla|Chrome|Safari|Firefox|Edge/i.test(ua);
    if (!isBrowser) {
        logSuspiciousAction(sessionID, ip, 'API probe (non-browser UA)', 2, req,
                            { userAgent: ua });
    }

    try {
        const response = await axios.get('https://api.api-ninjas.com/v1/quotes', {
            headers: { 'X-Api-Key': process.env.API_NINJA_KEY },
            timeout: 5000,
        });
        res.json(response.data);
    } catch {
        res.json([{
            quote:    'The only way to do great work is to love what you do.',
            author:   'Steve Jobs',
            category: 'inspiration',
        }]);
    }
});

// /quotes.js — canary link embedded in index.html (hidden anchor).
// Only automated crawlers that follow all links will hit this; real users never will.
app.get('/quotes.js', (req, res) => {
    const { sessionID, ip } = getSessionIdentity(req, res);
    logSuspiciousAction(sessionID, ip, 'Canary link followed (/quotes.js)', 4, req,
                        { targetIntent: 'Automated link crawling' });
    nginxError(res, 404);
});

// ─── Static Files ─────────────────────────────────────────────────────────────
// Must come after all API and trap routes.

app.use(express.static('public'));

// ─── Catch-all 404 Trap ───────────────────────────────────────────────────────
// Fires on any path not matched by a trap route or static file.
// Captures novel scanner payloads, path traversal variants, and anything else
// not yet anticipated. Severity 2 — unknown paths score low individually
// but accumulate quickly across a scan session.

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

    nginxError(res, 404);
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
                    sessionID,
                    ip:          session.ip,
                    score:       session.score,
                    scanner:     identifyScannerTool(session),
                    actionCount: session.actions.length,
                    pathSequence: session.pathSequence.slice(-20),
                    reason:      'max_age_eviction',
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
        `Banned:${bannedIPs.size} IPs:${ipThreatScores.size} ` +
        `FPs:${ipSessionMap.size}`
    );
};

setInterval(runCleanup, CLEANUP_INTERVAL);

const PORT = process.env.PORT || 3000;

// Validate API_NINJA_KEY at startup so a missing/invalid key is caught
// immediately rather than silently falling back to the hardcoded quote.
const validateAPIKey = async () => {
    if (!process.env.API_NINJA_KEY) {
        console.warn('[WARN] API_NINJA_KEY not set — /api/quote will use fallback quote only.');
        return;
    }
    try {
        const res = await axios.get('https://api.api-ninjas.com/v1/quotes', {
            headers: { 'X-Api-Key': process.env.API_NINJA_KEY },
            timeout: 5000,
        });
        if (res.status === 200) {
            console.log('[INIT] API_NINJA_KEY validated.');
        } else {
            console.error(`[WARN] API_NINJA_KEY returned unexpected status ${res.status} — check key validity.`);
        }
    } catch (err) {
        const status = err.response?.status;
        if (status === 401 || status === 403) {
            console.error('[WARN] API_NINJA_KEY is invalid or expired — /api/quote will use fallback.');
        } else {
            console.warn(`[WARN] API_NINJA_KEY check failed (${err.message}) — may be a transient network issue.`);
        }
    }
};

// ─── Process-level Error Handlers ────────────────────────────────────────────
// Prevent unhandled promise rejections or unexpected throws from crashing the
// process silently. On uncaughtException, flush log streams before exiting so
// in-flight writes are not lost.

process.on('uncaughtException', (err) => {
    console.error('[FATAL] Uncaught exception:', err);
    Object.values(streams).forEach(s => { try { s.end(); } catch {} });
    process.exit(1);
});

process.on('unhandledRejection', (reason) => {
    console.error('[FATAL] Unhandled rejection:', reason instanceof Error ? reason.stack : reason);
    // Do not exit — a rejection from a non-critical path (e.g. a single failed
    // axios call) should not bring down the server.
});

process.on('SIGTERM', () => {
    // Flush any pending debounced ban snapshot before exit.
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

(async () => {
    initStreams();
    loadBans();
    await validateAPIKey();

    app.listen(PORT, () => {
        console.log('=========================================');
        console.log(`HONEYPOT ACTIVE  →  http://localhost:${PORT}`);
        console.log(`App name:          ${APP_NAME}`);
        console.log(`Proxy trust:       ${app.get('trust proxy')} hop(s)`);
        console.log(`Session threshold: ${THRESHOLDS.session} pts | IP threshold: ${THRESHOLDS.ip} pts`);
        console.log(`Decoy AWS key:     ${DECOY_AWS_KEY_ID}`);
        console.log(`Decoy DB schema:   ${canary.dbSchema}`);
        console.log(`Alert webhook:     ${ALERT_WEBHOOK_URL ?? 'NOT SET — set ALERT_WEBHOOK_URL for out-of-band alerts'}`);
        const placeholders = Object.entries(canary)
            .filter(([, v]) => v.includes('REPLACE_ME') || v.includes('replace_me'));
        if (placeholders.length)
            console.warn(`[WARN] Unset canary fields: ${placeholders.map(([k]) => k).join(', ')} — set CANARY_* env vars.`);
        console.log('=========================================');
    });
})();
