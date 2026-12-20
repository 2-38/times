# セキュリティ設計と脅威モデル

## 1. ゼロ知識保証（サーバー平文ゼロ）

- サーバー（Cloudflare Workers / D1 / 非公開 R2）は以下を **1 バイトも受け取り・保持しません**:
  - 投稿本文（テキスト・URL）・検索クエリ
  - 添付ファイルの平文バイト列・ファイル名・元 MIME タイプ・EXIF/GPS メタデータ
  - WebAuthn PRF 出力・VMK・DEK・復旧キー本体・生 IP アドレス
- サーバー側 DTO サニタイザ（`apps/worker/src/auth/dto.ts`）は WebAuthn の `clientExtensionResults` を強制空オブジェクト化し、仮にクライアントが PRF 出力を送っても処理・保存・ログ出力しません。
- D1 `items`・`attachments` と R2 オブジェクト（`application/octet-stream`、カスタムメタデータ空）に平文・ファイル名・元 MIME タイプが 1 バイトも残らないことを自動テスト（`tests/worker/api.test.ts`）で直接アサーションしています。

## 2. HTTP セキュリティヘッダーとクライアント防御

全レスポンス（Worker 経由および静的 `_headers` 双方）へ以下を強制付与します:

- `Content-Security-Policy`（HTML）:
  `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; connect-src 'self'; worker-src 'self'; manifest-src 'self'; frame-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; require-trusted-types-for 'script'; trusted-types times-app`
- `Content-Security-Policy`（API）: `default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`
- `Strict-Transport-Security: max-age=63072000; includeSubDomains`
- `Cross-Origin-Opener-Policy: same-origin` / `Cross-Origin-Resource-Policy: same-origin`
- `Referrer-Policy: no-referrer` / `X-Content-Type-Options: nosniff` / `X-Frame-Options: DENY`
- `Cache-Control: no-store`（HTML・API）
- `Permissions-Policy`: `publickey-credentials-create=(self), publickey-credentials-get=(self), clipboard-write=(self)` のみ許可し、`camera`, `microphone`, `geolocation`, `usb`, `bluetooth`, `payment`, `display-capture`, `interest-cohort` を全拒否。
- **インライン script/style ゼロ、外部フォント・CDN・アナリティクスゼロ、`innerHTML` ゼロ**。URL リンク化は `https:` / `http:` のみ許可し、`createTextNode` + `createElement("a")` + `rel="noopener noreferrer"` で構築します。

## 3. バックエンド防御・Fail-Closed・物理削除

- **セッションと CSRF**: Web セッションは `__Host-times_session`（`HttpOnly; Secure; SameSite=Strict; Path=/`）。Cookie 書き込みは厳格な `Origin === APP_ORIGIN`・`X-Times-Request: 1`・`Sec-Fetch-Site !== cross-site` を必須とします。CORS プリフライト（`OPTIONS`）は `403` で拒否し、`Access-Control-Allow-Origin` は一切返しません。
- **ホスト制限**: `WEBAUTHN_RP_ID`（`times.2-38.com`）以外のホストおよび `*.workers.dev` は `404` で拒否します。
- **生 IP 非保存の日別 HMAC レート制限**: `HMAC-SHA256(RATE_LIMIT_SECRET, "${YYYY-MM-DD}\n${scope}\n${ip}")` のみ D1 `rate_limits` へ記録します。`RATE_LIMIT_SECRET` 未設定（32 文字未満）の場合は Fail-Closed（`503`）で停止します。
- **クォータ**: アカウント単位（容量上限・件数上限）および全体容量上限（`GLOBAL_MAX_BYTES`）を書き込み前に検証し、ストリームの実バイト数を厳密にカウントします。
- **即時物理削除＋GC 再試行**: 投稿・アカウント削除時に D1 行と R2 暗号文を即時物理削除します。R2 削除が万一失敗した場合は `pending_r2_deletes` へ記録し、Cron GC が削除完了まで再試行します。

## 4. 配信アセットの GitHub 一致検証（Fail-Closed）

### 仕組み
1. ビルド時に配信対象の全静的ファイル（`/`, `/assets/app.<hash>.js`, `/sw.js`, `/styles.css`, `/manifest.webmanifest`, `/icon.svg`, `/SKILL.md`）の SHA-256 とコミット SHA をまとめた決定的な `/.well-known/build-manifest.json` を生成します。
2. 本番オリジン自身が侵害されると `/.well-known/build-manifest.json` も偽造されうるため、**独立した信頼起点（Trust Anchor）として GitHub (`kandotrun/times`)** を採用します。GitHub Actions が検証済みコミットから生成した公式 `build-manifest.json` を GitHub Release (`build-<commit>`) として公開します。
3. CLI (`bin/times.mjs`) は毎回コマンド実行前（`verify` / `link` / `post` / `latest` / `list` / `get` / `delete`）に以下を自動実行します:
   - オリジンから主張されるコミット SHA を取得。
   - GitHub API (`https://api.github.com/repos/kandotrun/times/releases/tags/build-<commit>`) から公式マニフェストを取得。
   - オリジンから配信される全ファイルの実バイト列を直接取得し、公式マニフェストと **1 バイト単位で SHA-256 一致**することを確認。
   - HTML 内に未知の `<script>`・インラインスクリプト・インラインイベントハンドラ・`<iframe>`・`javascript:` URI が注入されていないことを検証。
   - **1 バイトでも不一致、GitHub 未登録コミット、または取得失敗時は即エラー終了（Fail-Closed）**し、暗号化アップロード・復号・承認 URL の提示を一切行いません。
   - `--allow-unverified-local` はループバック（`localhost` / `127.0.0.1`）専用であり、本番 HTTPS オリジンに対して指定した場合は必ず拒否します。

### 防げる脅威
- Cloudflare Worker / CDN / DNS / デプロイ経路が侵害され、配信元サーバーが鍵窃取用の悪意ある JS や HTML へ差し替えられた場合、CLI / エージェントが利用前に即時検知し、暗号文操作やブラウザ承認誘導を完全に遮断できます。

### 残る理論限界（正直な境界）
1. **TOCTOU（Time-of-Check to Time-of-Use）**: CLI が配信一致を確認した直後に、攻撃者が特定のブラウザセッション（User-Agent・IP・Cookie 等で狙い撃ち）だけに対して別 JS を配信する標的型攻撃は、CLI 側の事前検証だけでは理論上 100% は防げません（ブラウザ自身が Subresource Integrity / 拡張署名検証をネイティブ強制しない限り残る Web アプリ共通の限界）。
2. **エンドポイント侵害・悪意あるブラウザ拡張機能**: 復号は端末メモリ上で行われるため、OS レベルのマルウェアやページ DOM/メモリへアクセス可能な悪意あるブラウザ拡張機能が端末に入っている場合、復号済み平文やメモリ上の VMK を保護できません。
3. **GitHub 信頼起点の侵害**: GitHub アカウントまたはリポジトリの書き込み権限自体が乗っ取られて悪意あるコミットと公式 Release が両方公開された場合、GitHub を信頼起点とする照合だけでは防げません（コミット署名・二段階認証・レビューで緩和します）。
4. **メタデータの可視性**: 暗号文のサイズ・投稿時刻・投稿件数・アカウントのアクセス時刻はサーバーへ可視です（内容・ファイル名・検索語は不可視）。
