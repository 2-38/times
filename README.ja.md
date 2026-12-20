[English (README.md)](./README.md) | 日本語

# times

`https://times.2-38.com` は、メールアドレスなしでパスキーだけで使えるゼロ知識の自分用 `#times` 兼デバイス間クリップボードです。

[`txt.2-38.com`](https://txt.2-38.com) の姉妹サービスとして、余計なタイトルバー・サイドバー・タグ管理・設定画面を削ぎ落とした超ミニマルな UI（日本語 / English 切替対応）と、サーバー平文ゼロ・Trusted Types CSP・GitHub 配信一致検証（Fail-Closed）を備えた設計です。

## 主な機能

### メール・パスワード不要のパスキー認証

WebAuthn 発見可能パスキー（`residentKey: required`, `userVerification: required`）のみを使います。複数端末のパスキー追加登録と、PRF 非対応端末向けの明示的な復旧キー（`TMS1.`）フォールバックに対応しています。

### 完全ゼロ知識（サーバー平文ゼロ）と EXIF 自動剥離

端末生成の 256-bit Master Key（VMK）を各パスキーの WebAuthn PRF 出力から HKDF-SHA256 KEK 経由で AES-256-GCM ラップして保管します。各投稿の本文（テキスト・URL）と添付ファイル（1 ファイル最大 100 MiB、4 MiB チャンク分割暗号化・アカウント上限 5 GiB）、ファイル名、MIME タイプは投稿ごとのランダム 256-bit DEK で端末暗号化し、`origin / accountId / itemId / kind / version` を AAD にバインドします。

D1 と非公開 R2 には不透明 ID・タイムスタンプ・バイト数・暗号文のみを保存し、平文・検索語・ファイル名・生 IP は 1 バイトも送信・保存しません。JPEG / PNG / WebP 画像は Web・CLI とも端末側で EXIF（GPS 位置情報等）・XMP・コメントを自動剥離してから暗号化アップロードします。

### 超ミニマルな日英対応 UI と PWA Share Target

タイムラインと下端の入力欄（添付・送信・その他）だけの構成です。ログイン前・ログイン後ともにワンタップで日本語と English を切り替えられます。各投稿のワンタップ「コピー」と削除、`Cmd/Ctrl+Enter` 送信、`Cmd+V` 画像貼り付け、ドラッグ＆ドロップ添付、端末内インクリメンタル検索（メモリ復号済み検索）を備えています。

ホーム画面追加（PWA）に対応しており、スマホの共有メニュー（`share_target`）から直接暗号化投稿できます。Service Worker は静的シェルのみを扱い、API 応答や平文はキャッシュしません。

### Passgrant v0.1 による AI エージェント委任とローカル stdio MCP

AI エージェントはローカルで Ed25519 署名鍵と一時 P-256 ECDH 鍵ペアを生成し、最小権限（既定 `times:read`, `times:post`、`times:delete` は非同期 Step-Up `HTTP 428`）で委任を申請します。ユーザーはブラウザのパスキー（`UV=1`）で Root Mandate に署名し、VMK を `@passgrant/prf-vault` 互換の ECDH P-256 + HKDF-SHA256 + AES-256-GCM でエージェントへ直接ラップして渡します。

オフラインでの権限縮小 Sub-Mandate、DPoP 送信者制約（D1 `jti` リプレイ防御）、非同期 WYSIWYS Step-Up パスキー承認（`Approval-Proof`）、`...` メニューの「AI エージェント連携」からの 1 タップ O(1) 即時失効を備えます。リモート read-only SEP-2640 MCP（`POST /mcp`, `GET /.well-known/mcp.json`, `GET /SKILL.md`）で仕様とスキルを配布しますが、リモート側では平文や鍵を一切受け付けません。

### ゼロ依存 CLI と Fail-Closed GitHub 配信照合

`bin/times.mjs` と `bin/times-mcp.mjs` は外部依存ゼロ（Node.js 22+/24+）で動作します。コマンド実行のたびに、配信元の全静的ファイル（HTML / JS / CSS / SW / Manifest / `/SKILL.md`）の SHA-256 を GitHub（`kandotrun/times` の公式ビルドマニフェスト）と 1 バイト単位で突き合わせ、不一致・未登録・未知 `<script>` 注入があれば即停止（Fail-Closed）します。

## すぐ使い始める

### 1. Web / スマホ（PWA）

`https://times.2-38.com` を開き、「はじめる（パスキーを作成）」をタップします。初回のみ表示される復旧キー（`TMS1.…`）をパスワードマネージャー等へ控えてください。別の端末を追加するときは、既に開いている端末から「その他 → パスキー・端末管理 → パスキーを追加」（または同期パスキーで「パスキーで開く」）を実行します。スマホの共有メニューから直接送りたい場合は、ブラウザメニューから「ホーム画面に追加」を実行してください。

### 2. AI エージェント向けローカル stdio MCP（外部依存ゼロ・Node.js 22+）

```bash
# Claude Code（リモート read-only Discovery/Skill MCP + ローカルゼロ知識 stdio MCP）
claude mcp add --transport http --scope user times https://times.2-38.com/mcp
claude mcp add --scope user times-local -- npx -y -p github:kandotrun/times times-mcp

# ローカルクローン済みの場合
claude mcp add --scope user times-local -- node /path/to/times/bin/times-mcp.mjs
```

### 3. CLI（外部依存ゼロ・Node.js 22+/24+）

```bash
# 配信アセットが GitHub 公式ビルドと一致しているか検証
node bin/times.mjs verify --url https://times.2-38.com --json

# Passgrant v0.1 で委任ペアリング（パスキー UV=1 Root Mandate + ECDH VMK ラップ）
node bin/times.mjs pair --url https://times.2-38.com --name "macbook-agent"

# 投稿・パイプ・ファイル添付（画像は自動で EXIF 剥離して暗号化）
node bin/times.mjs post "メモや URL"
pbpaste | node bin/times.mjs post
node bin/times.mjs post "スクショ" --file shot.png

# 最新投稿を取り出してクリップボードへ・一覧・端末内検索
node bin/times.mjs latest | pbcopy
node bin/times.mjs list --limit 20
node bin/times.mjs search "キーワード"

# 添付取得・削除（Step-Up パスキー承認対応）・サブエージェント向け縮小委任
node bin/times.mjs get <item-id> --out ./received
node bin/times.mjs delete <item-id>
node bin/times.mjs attenuate --scopes times:read --ttl 3600 --out ./reader.json
```

## ローカル開発・検証

```bash
npm install
cp .dev.vars.example .dev.vars

# ローカル起動 (http://localhost:8798)
npm run dev

# 型検査・ビルド・暗号/EXIF/配信検証テスト・Worker 統合テスト
npm run check

# E2E（dev サーバー起動中に別ターミナルで実行）
npm run test:e2e

# デプロイドライラン & 脆弱性監査
npm run deploy:dry
npm audit --audit-level=moderate
```

## 関連文書

| 文書 | パス |
|---|---|
| English README | [`README.md`](./README.md) |
| 設計仕様 | [`docs/spec.md`](./docs/spec.md) |
| セキュリティ設計と脅威モデル | [`docs/security.md`](./docs/security.md) |
| エージェント向けスキル | [`apps/web/static/SKILL.md`](./apps/web/static/SKILL.md) |

## Feedback / 要望・不具合報告

不具合報告や機能要望は、人間・AI エージェントのどちらからでも統一窓口へ送れます（個人情報や API キーなどの秘密情報は含めないでください）。

- 仕様・Web 案内: https://kan.2-38.com/feedback
- AI エージェント向けスキル: https://kan.2-38.com/SKILL.md
- 公開 MCP: `https://kan.2-38.com/mcp`（`get_feedback_challenge` → `submit_feedback`、`project: "kandotrun/times"`）

## ライセンス

[MIT](./LICENSE)
