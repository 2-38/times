English | [日本語 (README.ja.md)](./README.ja.md)

# times

`https://times.2-38.com` — A zero-knowledge personal `#times` timeline and cross-device clipboard powered solely by passkeys, with no email or password required.

Built as a sister service to [`txt.2-38.com`](https://txt.2-38.com): zero title bar, zero sidebar, zero tag manager, zero analytics, strict Trusted Types CSP, client-side EXIF stripping, and Fail-Closed GitHub build-manifest verification.

## Key Features

- **Passkey-Only Authentication + WebAuthn PRF**: Discoverable passkeys (`residentKey: required`, `userVerification: required`) with multi-device passkey support and an explicit Recovery Key (`TMS1.`) fallback for non-PRF devices.
- **Zero Plaintext on Server**:
  - A client-generated 256-bit Vault Master Key (VMK) is wrapped per passkey using WebAuthn PRF output -> HKDF-SHA256 KEK -> AES-256-GCM.
  - Every post (text, URLs, attachment filenames, original MIME types) and every attachment binary (up to **100 MiB per file** via 4 MiB chunked E2EE; 5 GiB per-account quota) is encrypted client-side under a fresh random 256-bit DEK (AES-256-GCM) wrapped by the VMK, with AAD binding `(origin, accountId, itemId, kind, version)`.
  - D1 and private R2 store only opaque UUIDs, timestamps, byte counts, and ciphertexts—zero plaintext, search terms, filenames, or raw IP addresses.
- **Automatic Client-Side EXIF Stripping**: Strips EXIF (GPS location, camera info), XMP, and comment metadata from JPEG, PNG, and WebP images before encryption on both Web and CLI.
- **Ultra-Minimal Bilingual UI (JA / EN) + PWA Share Target**:
  - Clean timeline + bottom composer (attach, input, send, more) with one-tap Copy and Delete, `Cmd/Ctrl+Enter` send, `Cmd+V` image paste, drag & drop, local in-memory search, and instant JA/EN language switching.
  - Installable PWA with Web Share Target (`share_target`) so mobile share sheets post directly into the encrypted composer (Service Worker caches only static shell assets—never `/api/*` or decrypted plaintext).
- **Passgrant v0.1 AI Agent Delegation + Local Zero-Dependency MCP (`bin/times-mcp.mjs`)**:
  - Agents generate local Ed25519 + ephemeral P-256 ECDH keypairs and request least-privilege scopes (`times:read`, `times:post`, with `times:delete` behind asynchronous Step-Up `HTTP 428`).
  - Users sign a normative Passgrant Root Mandate with their passkey (`UV=1`) and wrap the VMK directly to the agent via `@passgrant/prf-vault` (ECDH P-256 + HKDF-SHA256 + AES-256-GCM).
  - Supports offline monotonically attenuated Sub-Mandates, sender-constrained DPoP proofs (with D1 `jti` replay defense), asynchronous WYSIWYS Step-Up passkey approval (`Approval-Proof`), and 1-tap O(1) Root Kill Switch from **More -> Agent access**.
  - Remote read-only SEP-2640 MCP (`POST /mcp`, `GET /.well-known/mcp.json`, `GET /SKILL.md`) distributes specs and skills without ever accepting plaintext or keys.
- **Zero-Dependency CLI (`bin/times.mjs`, Node.js 22+/24+) + Fail-Closed GitHub Verification**:
  - Pairs with an unlocked browser via passkey step-up and ECDH P-256 + HKDF-SHA256 + AES-256-GCM VMK handoff (revocable anytime from the web UI).
  - Before every command, automatically fetches the official `build-manifest.json` from GitHub (`kandotrun/times`) and verifies every served static file (HTML, JS, CSS, SW, manifest, `/SKILL.md`) byte-for-byte. Any 1-byte mismatch, missing commit, or injected `<script>` halts immediately (Fail-Closed).

## Quick Start

### Web / Mobile (PWA)
1. Open `https://times.2-38.com` and select **Get started (Create passkey)** (or switch between English and 日本語 anytime).
2. Save the one-time Recovery Key (`TMS1.…`) in your password manager.
3. Add another device via **More -> Passkeys & devices -> Add passkey** (or sign in using a synced passkey).
4. On mobile, use **Add to Home Screen** to post directly from the OS Share Sheet.

### Local stdio MCP for AI Agents (`bin/times-mcp.mjs`, Zero External Dependencies)

```bash
# Claude Code (remote read-only discovery/skill MCP + local zero-knowledge stdio MCP)
claude mcp add --transport http --scope user times https://times.2-38.com/mcp
claude mcp add --scope user times-local -- npx -y -p github:kandotrun/times times-mcp

# Or from a local clone
claude mcp add --scope user times-local -- node /path/to/times/bin/times-mcp.mjs
```

### CLI (Zero External Dependencies, Node.js 22+/24+)

```bash
# Verify live served assets against the independent GitHub Trust Anchor
node bin/times.mjs verify --url https://times.2-38.com --json

# Pair an agent/CLI via Passgrant v0.1 (Passkey UV=1 Root Mandate + ECDH VMK wrap)
node bin/times.mjs pair --url https://times.2-38.com --name "macbook-agent"

# Post text, pipe clipboard, or attach files (images have EXIF stripped automatically)
node bin/times.mjs post "quick note or URL"
pbpaste | node bin/times.mjs post
node bin/times.mjs post "screenshot" --file shot.png

# Output latest decrypted post straight to clipboard, list, or search locally
node bin/times.mjs latest | pbcopy
node bin/times.mjs list --limit 20
node bin/times.mjs search "keyword"

# Download decrypted attachment, delete (Step-Up passkey approval), or offline attenuate
node bin/times.mjs get <item-id> --out ./received
node bin/times.mjs delete <item-id>
node bin/times.mjs attenuate --scopes times:read --ttl 3600 --out ./reader.json
```

## Repository Structure

```
apps/
  web/          # Minimal JA/EN UI, WebAuthn PRF, Trusted Types, SW (Share Target), deterministic manifest builder
  worker/       # Cloudflare Workers + Hono API, strict headers, daily HMAC rate limit, quotas, physical delete + GC
packages/
  protocol/     # Binary Encode, HKDF/AES-GCM/ECDH crypto contract, EXIF stripper
bin/
  times.mjs     # Zero-dependency CLI (Passgrant v0.1 + legacy link + Fail-Closed GitHub verification)
  times-mcp.mjs # Zero-dependency local stdio MCP server (local decrypt/encrypt/search/Step-Up)
migrations/     # D1 schema (zero plaintext, filename, or raw IP columns)
tests/
  protocol/     # Crypto, AAD tampering, EXIF stripping, and Fail-Closed manifest verification tests
  worker/       # Security headers, CSRF, rate limits, quotas, physical deletion, direct D1/R2 zero-plaintext assertions
  e2e/          # Playwright E2E (1280px + 375px, JA/EN, virtual WebAuthn PRF, full CLI roundtrip)
docs/
  spec.md       # Protocol, API, and UX specification
  security.md   # Threat model, crypto design, GitHub verification, and residual limitations
```

## Local Development & Verification

```bash
npm install
cp .dev.vars.example .dev.vars

# Start local dev server (http://localhost:8798)
npm run dev

# Run typecheck, web build, unit tests, and Worker security/API tests
npm run check

# Run Playwright E2E (while dev server is running)
npm run test:e2e

# Dry-run deploy and dependency audit
npm run deploy:dry
npm audit --audit-level=moderate
```

## Documentation

- [Japanese README (`README.ja.md`)](./README.ja.md)
- [Specification (`docs/spec.md`)](./docs/spec.md)
- [Security & Threat Model (`docs/security.md`)](./docs/security.md)
- [Agent Skill (`apps/web/static/SKILL.md`)](./apps/web/static/SKILL.md)

## Feedback & Feature Requests

Both humans and AI agents can submit bug reports or feature requests through the unified intake (please do not include personal data, secrets, or credentials):

- Guide & API spec: https://kan.2-38.com/en/feedback
- Agent skill: https://kan.2-38.com/SKILL.md
- Public MCP: `https://kan.2-38.com/mcp` (`get_feedback_challenge` → `submit_feedback` with `project: "kandotrun/times"`)

## License

[MIT](./LICENSE)
