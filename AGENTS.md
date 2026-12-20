# AGENTS.md

`times` (`https://times.2-38.com`) — zero-knowledge personal `#times` and cross-device clipboard.

## Hard Rules

1. **Zero plaintext on server**: Never send or persist plaintext text, search terms, filenames, original MIME types, WebAuthn PRF outputs, VMK, DEK, or raw IP addresses to the Worker, D1, or R2.
2. **Strict CSP & Trusted Types**: Never add inline `<script>`, inline `<style>`, `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `eval`, or external CDN assets. All DOM rendering must use pure DOM APIs (`createElement`, `textContent`) and the `times-app` Trusted Types policy.
3. **Minimal UI (`txt.2-38.com` aesthetic)**: Do not add title bars, sidebars, tag managers, or heavy chrome. Keep the unlocked screen to timeline + bottom composer + quiet More menu.
4. **Fail-Closed secrets & verification**: Never commit `.dev.vars` or production secrets. Never weaken Fail-Closed GitHub build-manifest verification for remote origins.
5. **Test gates before push/deploy**:
   - `npm run check`
   - `npm run test:e2e` (against `npm run dev`)
   - `npm run deploy:dry`
   - `npm audit --audit-level=moderate`
