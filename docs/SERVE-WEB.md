---
layout: default
title: serve-web
nav_order: 2
---

# serve-web

Serve the web application for browsing and inspecting TLS certificate chains.

## Synopsis

```bash
cert-observatory serve-web [options]
```

## Description

The `serve-web` command starts an HTTP server that provides a web interface for inspecting TLS certificate chains. Users can enter a domain name to retrieve its certificate chain, view decoded certificate details, and inspect raw PEM content.

Features:
- Single-page light and dark interface following the UnitVectorY-Labs design language (cookie-persisted theme toggle)
- Real-time certificate chain retrieval via HTMX
- Two-pane certificate view with raw PEM and decoded certificate details
- Cached results with optional force refresh
- Rate limiting to prevent abuse
- Zero-build-step embedded `uvy.css` / `uvy.js` styling

## Options

| Flag | Default | Description |
|------|---------|-------------|
| `--listen` | `:8080` | Address to listen on (host:port) |
| `--timeout` | `30s` | Timeout for outbound crawl operations |
| `--read-timeout` | `15s` | HTTP server read timeout |
| `--write-timeout` | `60s` | HTTP server write timeout |
| `--idle-timeout` | `120s` | HTTP server idle timeout |
| `--show-version` | `true` | Display application version in the web footer |

See [DATABASE.md](DATABASE.md) for database connection options.

## Environment Variables

| Variable | Default | Description |
|----------|---------|-------------|
| `LISTEN_ADDR` | `:8080` | Server listen address |
| `CRAWL_TIMEOUT` | `30s` | Timeout for TLS crawl operations |
| `SHOW_VERSION` | `true` | Display application version in the web footer (set `false` to omit completely) |

## Examples

```bash
# Start with default settings
cert-observatory serve-web

# Listen on specific port
cert-observatory serve-web --listen :3000

# With database configuration
cert-observatory serve-web --db-host db.example.com --db-user certuser
```

## Frontend Asset Workflow

The web UI embeds the UnitVectorY-Labs design stylesheet (`internal/web/static/css/uvy.css`), shell script (`internal/web/static/js/uvy.js`), and official SVG logo marks (`internal/web/static/img/`) directly alongside `internal/web/static/css/style.css` and `internal/web/static/js/script.js` using Go's `embed` package. No external CSS build step is required.

## Rate Limiting

The server enforces rate limiting to prevent abuse:

- **Standard refresh**: Returns cached data if the last successful crawl was within 23 hours
- **Force refresh**: Allows one forced refresh per 1-hour window when policy permits

Force refresh is only available when server-side policy allows it.

## Security

The web server includes security hardening:

- Input validation and normalization for domain names
- CSRF protection for state-changing operations
- SQL injection prevention via parameterized queries
- XSS prevention via HTML escaping
- Security headers (CSP, X-Content-Type-Options, etc.)
- IP literal blocking to prevent SSRF

## Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Server shut down gracefully |
| Non-zero | Error (database connection failed, port in use, etc.) |

## CA platform distrust warnings

Run [ingest-distrust](INGEST-DISTRUST.md) on a schedule to populate platform distrust
evidence. Distrusted CA nodes retain their certificate-role fill colors and display
an amber outline with a “⚠ Distrusted” label. The outline remains amber when the
node is selected; ⛔ continues to indicate expiration independently. A matching
legend entry and amber certificate overview callout identify the warning.

## ECDSA P-256 deprecation and post-quantum advisory banner

When a scanned certificate chain or active trust path includes a certificate using an
ECDSA P-256 (`secp256r1`) public key, the scan results display an advisory banner
referencing [Google Chrome’s announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)
and [Mozilla’s post-quantum transition announcement](https://blog.mozilla.org/en/mozilla/post-quantum-transition/).

- **CA certificate with ECDSA P-256 key**: Displays a warning banner before March 15, 2027 UTC
  noting Chrome’s upcoming distrust of P-256 CA keys, and automatically switches to a danger
  banner on and after March 15, 2027 UTC.
- **Server certificate with ECDSA P-256 key only**: Displays an informational advisory noting
  the recommendation to migrate server keys away from ECDSA P-256.
- **Mermaid trust path diagram**: Remains unchanged by this banner until any formal distrust
  is recorded through the distrust sources.

Mozilla warnings link to the public OneCRL record and, when provided, the related
Mozilla issue (which may require access). Numeric bug references are expanded into
Bugzilla URLs; invalid links are omitted. CCADB warnings retain the specific
blocked, disabled, or removed action and link to CCADB source information.
Feed freshness is displayed separately. The web server reads stored rules without contacting upstream
services. Missing or stale feeds are identified; absence of a warning does not mean
a certificate is trusted or unrevoked. Leaf certificates are outside this feature's
scope.
