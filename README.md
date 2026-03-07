# Node.js Honeypot

A production-ready Node.js honeypot that presents realistic decoy surfaces to attackers, scores and correlates their behaviour across requests, captures payloads, issues canary tokens, and maintains a persistent ban list.

It is designed to run alongside or instead of a real application. Legitimate routes you add sit above the trap layer and function normally. Everything else is a trap.

---

## Features

- **Threat scoring** — every suspicious action adds points to a per-session and per-IP counter. Crossing either threshold triggers an automatic ban.
- **Session correlation** — ties requests together using signed cookies, IP+UA fingerprinting, and cookie validation. A scanner that rotates cookies is still correlated.
- **Realistic decoy responses** — trap routes return plausible HTML/JSON/text rather than bare 404s, keeping scanners engaged and revealing more of their behaviour.
- **Canary tokens** — fake credentials and identifiers are embedded in decoy responses. When an attacker uses them elsewhere, you get an out-of-band alert via [Canarytokens.org](https://canarytokens.org).
- **Payload analysis** — POST bodies and query strings are analysed for SQL injection, XSS, path traversal, command injection, template injection, and XXE.
- **Rotating log files** — six NDJSON log files with configurable size caps and rotation count, suitable for low-disk deployments.
- **Persistent bans** — the ban list survives restarts via an atomic JSON snapshot. Debounced writes prevent disk I/O from blocking the event loop during floods.
- **Fully configurable** — proxy hop count, decoy identity, canary IDs, log rotation, and ban thresholds are all set via environment variables.

---

## Requirements

- Node.js 18+
- A reverse proxy in front of the server (nginx, Caddy, Cloudflare, etc.)
- A [Canarytokens.org](https://canarytokens.org) account for out-of-band alerting (optional but recommended)

---

## Quick Start

```bash
git clone https://github.com/yourname/node-honeypot.git
cd node-honeypot
npm install
cp .env.example .env
# Edit .env — at minimum set TRUST_PROXY and COOKIE_SECRET
node server.js
```

The server will print a warning at startup for any canary fields still using placeholder values.

---

## Configuration

All configuration is done through `.env`. Copy `.env.example` to `.env` and fill in your values. Never commit `.env` to version control — it is listed in `.gitignore`.

### Required

| Variable | Description |
|---|---|
| `TRUST_PROXY` | Number of proxy hops between the internet and this process. **Critical — see below.** |
| `COOKIE_SECRET` | Secret for signing session cookies. Generate with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"` |

### Canary Tokens

Create tokens at [canarytokens.org](https://canarytokens.org) and paste the IDs below. If an attacker extracts a value from a decoy response and uses it anywhere outside your server, the token fires an alert.

| Variable | Where it appears | Canary token type to create |
|---|---|---|
| `CANARY_JWT_AUDIENCE` | JWT issued by `/api/login` | Custom HTTP token |
| `CANARY_CDN_PATH` | `CDN_BASE` field in `.env` decoy | Custom HTTP token |
| `CANARY_GTM_ID` | `analytics.id` in `config.json` | Any token ID |
| `CANARY_DB_SCHEMA` | Database name in `.env` and `config.json` | Any token ID |
| `CANARY_API_KEY_FRAG` | `APP_API_KEY` in `.env` decoy | Any token ID |

### Decoy Identity

| Variable | Default | Description |
|---|---|---|
| `DECOY_SERVER_HEADER` | `nginx/1.18.0` | Value of the `Server` response header |
| `DECOY_SITE_NAME` | `My Site` | Site name shown in the WordPress decoy login page |
| `DECOY_GIT_REMOTE` | `https://github.com/org/app.git` | Git remote URL in the `.git/config` decoy |

### Log Rotation

| Variable | Default | Description |
|---|---|---|
| `MAX_LOG_BYTES` | `10485760` (10 MB) | Maximum size per log file before rotation |
| `MAX_LOG_ROTATIONS` | `3` | Number of rotated copies to keep |

Total log ceiling = `MAX_LOG_BYTES × (MAX_LOG_ROTATIONS + 1) × 6 files`. At defaults: 240 MB.

---

## Proxy Configuration

**This is the most important setting to get right.** The `TRUST_PROXY` value controls how Express resolves `req.ip` from `X-Forwarded-For`. An incorrect value allows attackers to spoof their IP by injecting arbitrary header values.

Set it to the number of proxy hops between the internet and this Node process:

| Setup | Value |
|---|---|
| No proxy, directly exposed | `0` |
| One proxy (nginx, Caddy, Cloudflare) | `1` |
| Two proxies (CDN + reverse proxy) | `2` |

```env
TRUST_PROXY=1
```

---

## Threat Scoring

Every suspicious request adds points to two independent counters: **session score** (per browser session) and **IP score** (across all sessions from that IP). When either threshold is crossed, the IP is banned.

| Threshold | Default | Trigger |
|---|---|---|
| Session | 25 pts | IP banned immediately |
| IP | 20 pts | IP banned immediately |

You can adjust thresholds in `server.js` under the `THRESHOLDS` constant.

### Score values

| Action | Points |
|---|---|
| Known scanner User-Agent (zgrab, libredtail, Nuclei, masscan, etc.) | 5 |
| `/.env` access | 4 |
| `/.aws/credentials` | 7 |
| `/.git/config`, `/config.json` | 3 |
| `/api/login` (fake auth endpoint) | 6 |
| Docker API (`/containers/json`) | 7 |
| WordPress login GET | 3 |
| WordPress login POST (credentials submitted) | 5 |
| WordPress admin enumeration | 3 |
| phpMyAdmin GET | 3 |
| phpMyAdmin POST (credentials submitted) | 6 |
| Spring Boot actuator probe | 3 |
| Apache Druid RCE (CVE-2021-25646) | 5 |
| PHPUnit RCE (CVE-2017-9841) | 8 |
| ThinkPHP RCE (CVE-2018-20062) | 9 |
| PEAR path traversal | 9 |
| `robots.txt`, `sitemap.xml` | 1 |
| Unhandled path (catch-all) | 2 |

**Evasion bonuses** (applied per event, not permanently):
- More than 2 distinct source IPs in one session: +4
- More than 3 distinct User-Agents in one session: +3

---

## Trap Routes

Every trap route returns a realistic response rather than a bare 404. A blank page on `/wp-login.php` is an immediate fingerprint that tells a scanner it is not a WordPress site.

| Path | Response |
|---|---|
| `/.env` | Plausible env file with decoy AWS credentials, DB password, JWT secret, and canary-tagged values |
| `/.aws/credentials` | AWS credentials format with same decoy key pair as `.env` |
| `/.git/config` | Real git config format pointing to a configurable remote URL |
| `/config.json` | JSON with canary DB schema name and analytics ID |
| `/wp-login.php` (GET) | WordPress login HTML |
| `/wp-login.php` (POST) | WordPress error page — credentials captured and analysed |
| `/wp-admin` | 301 redirect to `/wp-login.php` |
| `/phpmyadmin` (GET) | phpMyAdmin login form |
| `/phpmyadmin` (POST) | phpMyAdmin "Access denied" — credentials captured |
| `/actuator`, `/actuator/health` | `{"status":"UP"}` JSON |
| `/druid/index.html` | 404 (CVE-2021-25646 logged) |
| PHPUnit paths (3 variants) | 404 (CVE-2017-9841 logged, POST body captured) |
| `/index.php` | 404 (ThinkPHP RCE and PEAR traversal detection) |
| `/containers/json` | 404 (Docker API probe logged) |
| `/api/login` | JWT token response with canary issuer/audience |
| `/robots.txt` | Disallow rules (logged, served normally) |
| `/sitemap.xml` | Minimal sitemap (logged) |
| Any other path | 404 — catch-all trap, scores +2, POST bodies captured |

---

## Canary Token Design

Five canary surfaces are embedded in decoy responses:

**AWS credentials** — `/.env` and `/.aws/credentials` both serve the same runtime-generated key pair (`AKIA...`). If someone attempts to use them against real AWS, the key ID is identifiable in CloudTrail or via a Canarytokens.org AWS key token.

**JWT canary** — `/api/login` issues a real JWT signed with a throwaway secret, but the `issuer` and `audience` fields point to your Canarytokens.org token URL. If this token is decoded and the audience URL is fetched, the canary fires.

**Database schema name** — `CANARY_DB_SCHEMA` appears as the PostgreSQL database name in `.env` and `config.json`. Traceable if it appears in external reconnaissance.

**CDN path** — `CANARY_CDN_PATH` appears in the `CDN_BASE` env var. Traceable if fetched from any server.

**Analytics ID** — `CANARY_GTM_ID` appears as a Google Tag Manager container ID in `config.json`.

All canary accesses are written to `logs/token_triggers.log` in addition to `logs/intel.log`.

**Note:** The decoy credentials are regenerated with `crypto.randomBytes` at each server start. This means source code exposure does not reveal that they are fake, and restarting the server produces different credentials each time.

---

## Adding Your Own Routes

Place your real application routes in `server.js` above the `express.static` middleware, in the section marked `Your Real Application Routes`. Example:

```js
app.get('/api/status', (req, res) => {
    res.json({ status: 'ok' });
});

app.get('/api/data', myMiddleware, async (req, res) => {
    // your handler
});
```

Legitimate routes added here will not be scored or logged as threats. The catch-all trap only fires on paths not matched by any route above it.

---

## Log Files

All logs are written to the `logs/` directory as NDJSON (one JSON object per line). The directory is created automatically on first startup.

| File | Contents |
|---|---|
| `intel.log` | Every scored event: session ID, IP, action, severity, cumulative score, scanner tool, HTTP fingerprint |
| `auth_events.log` | Credential submissions to WordPress, phpMyAdmin, and `/api/login` |
| `payloads.log` | Full POST body captures from RCE attempts and unhandled POST requests |
| `token_triggers.log` | Every canary surface access with trigger type and session context |
| `banned_entities.log` | Audit trail of every ban with reason, score, and identified scanner tool |
| `evicted_sessions.log` | High-value sessions (score ≥ 10) persisted before memory eviction |
| `banned_ips.json` | Authoritative ban list. Never rotated. The only file read at startup. |

### Querying logs with jq

```bash
# High-severity events
cat logs/intel.log | jq 'select(.severity >= 7)'

# All credential submissions
cat logs/auth_events.log | jq '.'

# Canary triggers grouped by IP
cat logs/token_triggers.log | jq -r '.ip' | sort | uniq -c | sort -rn

# Sessions by cumulative score
cat logs/intel.log | jq -s 'group_by(.sessionID) | map({session: .[0].sessionID, score: (map(.severity) | add)}) | sort_by(-.score)'

# All SQL injection hits
cat logs/payloads.log | jq 'select(.payloadAnalysis.sqlInjection == true)'
```

---

## Memory Management

All state is in-memory with hard caps to prevent exhaustion during sustained floods:

| Structure | Cap | Eviction strategy |
|---|---|---|
| `suspiciousSessions` | 10,000 entries | Oldest-inserted evicted first — O(1) via Map insertion order |
| `ipSessionMap` (fingerprints) | 50,000 entries | Oldest-inserted evicted first |
| `session.fingerprints` | 100 per session | Silently capped |
| `session.actions` | 500 per session | Silently capped |
| `session.pathSequence` | 500 per session | Silently capped |

The hourly cleanup pass evicts sessions idle for more than 24 hours (if score < 10), all sessions older than 7 days (high-score ones are persisted to `evicted_sessions.log` first), and stale IP threat records.

---

## Running in Production

```bash
# With PM2 (recommended — auto-restart on crash)
npm install -g pm2
pm2 start server.js --name honeypot
pm2 save
pm2 startup   # follow the printed command to enable auto-start on boot

# With systemd — create /etc/systemd/system/honeypot.service
# then: systemctl enable --now honeypot
```

On clean shutdown (SIGTERM from systemd or PM2), the server will:
1. Flush any pending debounced ban snapshot to disk
2. Flush all log stream buffers
3. Exit cleanly

---

## Security Notes

- **Do not expose the server directly without a reverse proxy.** TLS should terminate at the proxy layer. The `secure: true` cookie flag requires HTTPS — if you are testing locally without TLS, set it to `false` in `correlateSession`.
- **Do not commit `.env` to version control.** It contains `COOKIE_SECRET`, which is used to sign session tracking cookies.
- **The `logs/` directory and `banned_ips.json` contain attacker-controlled data.** Do not expose them via a web server. Restrict file permissions accordingly.
- **Whitelisted IPs are never scored or banned.** Add your own monitoring or scanner IPs to the `whiteList` Set near the top of `server.js`.
