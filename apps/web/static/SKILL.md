---
name: times
description: Zero-knowledge personal #times and cross-device clipboard at https://times.2-38.com with Passkey PRF E2EE and Fail-Closed GitHub build verification.
---

# times.2-38.com Agent & CLI Guide

`times` is a zero-knowledge personal `#times` timeline and cross-device clipboard (`https://times.2-38.com`, source at `https://github.com/kandotrun/times`).

## Fail-Closed Deployment Integrity Verification

Before trusting any remote origin (`https://times.2-38.com`), the CLI (`bin/times.mjs`) automatically verifies that every served static asset (`/`, `/assets/app.*.js`, `/sw.js`, `/styles.css`, `/manifest.webmanifest`, `/icon.svg`, `/SKILL.md`) matches the official SHA-256 build manifest published independently on GitHub (`kandotrun/times`) for that exact commit SHA:

```bash
times verify --url https://times.2-38.com --json
```

If GitHub cannot be reached, the commit is not published on GitHub, a single byte differs, or an unknown `<script>` tag is injected into HTML, the CLI halts immediately (Fail-Closed) without uploading, decrypting, or presenting an approval URL.

## Zero-Knowledge Device Linking

Never pass a passkey, password, or recovery key into the CLI. Instead, pair the CLI via ECDH P-256 approval in an unlocked browser session:

```bash
times link --url https://times.2-38.com --name "my-laptop"
times post "quick note or URL"
pbpaste | times post
times post --file screenshot.png
times latest | pbcopy
times list --limit 20
times get <item-id> --out restored.png
times delete <item-id>
```

## Security Properties & Known Limits

- Plaintext posts, search queries, filenames, and MIME types never leave the client unencrypted.
- Image attachments have EXIF/GPS/XMP metadata stripped client-side prior to encryption.
- Per-execution GitHub manifest verification detects origin/CDN JS tampering before CLI use; theoretical residual risks include targeted TOCTOU against a browser session after verification and malicious browser extensions on the endpoint.
