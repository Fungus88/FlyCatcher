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
- **Persistent bans** — the ban list survives restarts via an atomic JSON snapshot. Debounced async writes prevent disk I/O from blocking the event loop during floods.
- **Webhook alerting** — set `ALERT_WEBHOOK_URL` to receive instant out-of-band alerts (Discord, Slack, or any HTTP endpoint) when an IP is banned or a canary token is triggered.
- **Fully configurable** — proxy hop count, ban thresholds, decoy identity, canary IDs, and whitelisted IPs are all set via environment variables.

---

## Requirements

- Node.js 18+
- A reverse proxy in front of the server (nginx, Caddy, Cloudflare, etc.)
- A [Canarytokens.org](https://canarytokens.org) account for out-of-band alerting (optional but recommended)

---

## Quick Start

```bash
git clone https://github.com/fungus88/FlyCatcher.git
cd FlyCatcher
npm install
cp .env.example .env
# Edit .env — at minimum set TRUST_PROXY_HOPS and COOKIE_SECRET
node server.js
```

The server will print a warning at startup for any canary fields still using placeholder values.

---

## Configuration

All configuration is done through `.env`. Copy `.env.example` to `.env` and fill in your values. Never commit `.env` to version control — it is listed in `.gitignore`.

### Required

| Variable | Description |
|---|---|
| `TRUST_PROXY_HOPS` | Number of proxy hops between the internet and this process. **Critical — see below.** |
| `COOKIE_SECRET` | Secret for signing session cookies. Generate with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"` |

### Optional — Strongly Recommended

| Variable | Default | Description |
|---|---|---|
| `APP_NAME` | `quoteboard` | Cover story project name. Used in the WordPress decoy login page, the `.git/config` remote URL, and the CDN URL in the `.env` decoy. Set this to match your frontend's apparent identity. |
| `API_NINJA_KEY` | *(none)* | API key for [api-ninjas.com](https://api-ninjas.com) — powers the real `/api/quote` endpoint. Free tier available. Without it, a hardcoded fallback quote is served instead. |
| `ALERT_WEBHOOK_URL` | *(none)* | HTTP endpoint to POST alerts to when an IP is banned or a canary token is triggered. Works with Discord webhooks, Slack incoming webhooks, or any custom endpoint. |
| `WHITELIST_IPS` | *(none)* | Comma-separated list of IPs that are never scored or banned. Add your own monitoring, uptime checker, or office IP here. Example: `10.0.0.1,203.0.113.5` |

### Ban Thresholds

| Variable | Default | Description |
|---|---|---|
| `SESSION_THRESHOLD` | `25` | Session score at which the IP is banned |
| `IP_THRESHOLD` | `20` | Cumulative IP score at which the IP is banned |

Lower values ban faster and are more aggressive. Raise them if legitimate traffic is being caught.

### Canary Tokens

Create tokens at [canarytokens.org](https://canarytokens.org) and paste the IDs below. If an attacker extracts a value from a decoy response and uses it anywhere outside your server, the token fires an alert.

| Variable | Where it appears in decoy responses | Canary token type to create |
|---|---|---|
| `CANARY_JWT_AUDIENCE` | JWT issued by `/api/login` | Custom HTTP token |
| `CANARY_CDN_PATH` | `CDN_BASE` field in `.env` decoy | Custom HTTP token |
| `CANARY_GTM_ID` | `analytics.id` in `config.json` | Any token ID |
| `CANARY_DB_SCHEMA` | Database name in `.env` and `config.json` | Any token ID |
| `CANARY_API_KEY_FRAG` | `API_NINJA_KEY` field in `.env` decoy | Any token ID |
| `CANARY_AWS_KEY_ID` | AWS key ID in `.env` and `.aws/credentials` | AWS API key token |
| `CANARY_AWS_SECRET` | AWS secret in `.env` and `.aws/credentials` | *(paired with above)* |

If `CANARY_AWS_KEY_ID` and `CANARY_AWS_SECRET` are not set, a random `AKIA…` key pair is generated at startup. It looks realistic but will not produce a Canarytokens.org alert if used.

### Log Rotation

Log rotation limits are set as constants at the top of `server.js` rather than env vars:

```js
const MAX_LOG_BYTES     = 10 * 1024 * 1024;   // 10 MB per file before rotation
const MAX_LOG_ROTATIONS = 3;                   // number of rotated copies to keep
```

Total log ceiling = `MAX_LOG_BYTES × (MAX_LOG_ROTATIONS + 1) × 6 files`. At defaults: **240 MB**.

---

## Proxy Configuration

**This is the most important setting to get right.** The `TRUST_PROXY_HOPS` value controls how Express resolves `req.ip` from `X-Forwarded-For`. An incorrect value allows attackers to spoof their IP by injecting arbitrary header values.

Set it to the number of proxy hops between the internet and this Node process:

| Setup | Value |
|---|---|
| No proxy, directly exposed | `0` |
| One proxy (nginx, Caddy, Cloudflare) | `1` |
| Two proxies (CDN + reverse proxy) | `2` |

```env
TRUST_PROXY_HOPS=1
```

If you see a `[PROXY-WARN]` message in the logs stating that `req.ip` resolved to a private address, the hop count is wrong for your setup — adjust `TRUST_PROXY_HOPS` accordingly.

---

## Threat Scoring

Every suspicious request adds points to two independent counters: **session score** (per browser session) and **IP score** (across all sessions from that IP). When either threshold is crossed, the IP is banned.

| Threshold | Default | Environment variable | Trigger |
|---|---|---|---|
| Session | 25 pts | `SESSION_THRESHOLD` | IP banned immediately |
| IP | 20 pts | `IP_THRESHOLD` | IP banned immediately |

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
| `/quotes.js` canary link followed | 4 |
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
| `/.git/config` | Real git config format with remote URL derived from `APP_NAME` |
| `/config.json` | JSON with canary DB schema name and analytics ID |
| `/wp-login.php` (GET) | WordPress login HTML (site name from `APP_NAME`) |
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
| `/quotes.js` | 404 — hidden canary link in `index.html`, only automated crawlers follow it |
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

All canary accesses are written to `token_triggers.log` in addition to `intel.log`.

**Note:** The decoy credentials are regenerated with `crypto.randomBytes` at each server start. This means source code exposure does not reveal that they are fake, and restarting the server produces different credentials each time.

---

## Adding Your Own Routes

Place your real application routes in `server.js` above the `express.static` call. Example:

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

All logs are written to the project root directory as NDJSON (one JSON object per line). They are created automatically on first write.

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
cat intel.log | jq 'select(.severity >= 7)'

# All credential submissions
cat auth_events.log | jq '.'

# Canary triggers grouped by IP
cat token_triggers.log | jq -r '.ip' | sort | uniq -c | sort -rn

# Sessions by cumulative score
cat intel.log | jq -s 'group_by(.sessionID) | map({session: .[0].sessionID, score: (map(.severity) | add)}) | sort_by(-.score)'

# All SQL injection hits
cat payloads.log | jq 'select(.payloadAnalysis.sqlInjection == true)'
```

---

## Memory Management

All state is in-memory with hard caps to prevent exhaustion during sustained floods:

| Structure | Cap | Eviction strategy |
|---|---|---|
| `suspiciousSessions` | 10,000 entries | Oldest-inserted evicted first — O(1) via Map insertion order |
| `ipSessionMap` (fingerprints) | 50,000 entries | Oldest-inserted evicted first |
| `session.fingerprints` | 50 per session | Silently capped |
| `session.actions` | 100 per session | Silently capped |
| `session.pathSequence` | 100 per session | Silently capped |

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
- **The log files and `banned_ips.json` contain attacker-controlled data.** Do not expose them via a web server. Restrict file permissions accordingly.
- **Whitelisted IPs are never scored or banned.** Add your own monitoring or scanner IPs via the `WHITELIST_IPS` environment variable (comma-separated). Localhost (`127.0.0.1`, `::1`) is always whitelisted.
