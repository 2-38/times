[English (README.md)](./README.md) | 日本語

# times

`https://times.2-38.com` — メールアドレスなしで、パスキーだけで使えるゼロ知識の自分用 `#times` 兼デバイス間クリップボード。

[`txt.2-38.com`](https://txt.2-38.com) の姉妹サービスとして、余計なタイトルバー・サイドバー・タグ管理・設定画面を削ぎ落とした超ミニマルな UI（日本語 / English 切替対応）と、サーバー平文ゼロ・Trusted Types CSP・GitHub 配信一致検証（Fail-Closed）を備えた設計です。

## 特長

- **メール・パスワード不要**: WebAuthn 発見可能パスキー（`residentKey: required`, `userVerification: required`）のみ。複数端末のパスキー追加登録と、PRF 非対応端末向けの明示的な復旧キー（`TMS1.`）フォールバックに対応。
- **完全ゼロ知識（サーバー平文ゼロ）**:
  - 端末生成の 256-bit Master Key（VMK）を各パスキーの WebAuthn PRF 出力 → HKDF-SHA256 KEK で AES-256-GCM ラップ保管。
  - 各投稿の本文（テキスト・URL）および添付ファイル（1 ファイル最大 **100 MiB**、4 MiB チャンク分割暗号化対応・アカウント上限 5 GiB）とファイル名・MIME タイプは、投稿ごとのランダム 256-bit DEK（AES-256-GCM）で端末暗号化し、`origin / accountId / itemId / kind / version` を AAD にバインド。
  - D1 と非公開 R2 には不透明 ID・タイムスタンプ・バイト数・暗号文のみを保存し、平文・検索語・ファイル名・生 IP は 1 バイトも送信・保存しません。
- **画像 EXIF 自動剥離**: JPEG / PNG / WebP アップロード時に、端末側（Web / CLI 共通）で EXIF（GPS 位置情報等）・XMP・コメントを自動剥離してから暗号化アップロードします。
- **超ミニマルな日英対応 UI（JA / EN）+ PWA Share Target**:
  - タイムライン＋下端の入力欄（添付・送信・その他）だけの構成。ログイン前・ログイン後ともにワンタップで日本語 / English を切替可能。
  - 各投稿にワンタップ「コピー」と削除、`Cmd/Ctrl+Enter` 送信、`Cmd+V` 画像貼り付け、ドラッグ＆ドロップ添付、端末内インクリメンタル検索（メモリ復号済み検索）。
  - ホーム画面追加（PWA）でスマホ共有メニュー（`share_target`）から直接暗号化投稿可能（Service Worker は静的シェルのみ扱い、API 応答・平文はキャッシュしません）。
- **ゼロ依存 CLI（`bin/times.mjs`、Node.js 22+/24+）+ Fail-Closed GitHub 配信照合**:
  - パスキーや復旧キーを CLI へ渡さず、ブラウザのパスキー確認後に ECDH P-256 + HKDF-SHA256 + AES-256-GCM で VMK を端末公開鍵へ直接ラップして受け渡します。
  - CLI は毎回コマンド実行前に、配信元の全静的ファイル（HTML / JS / CSS / SW / Manifest / `/SKILL.md`）の SHA-256 を GitHub（`kandotrun/times` の公式ビルドマニフェスト）と 1 バイト単位で突き合わせ、不一致・未登録・未知 `<script>` 注入があれば即停止（Fail-Closed）します。

## すぐ使い始める

### 1. Web / スマホ（PWA）
1. `https://times.2-38.com` を開き、「はじめる（パスキーを作成）」をタップ。
2. 初回のみ表示される復旧キー（`TMS1.…`）をパスワードマネージャー等へ控える。
3. スマホ・PC で別の端末を追加する場合は、既に開いている端末から「その他 → パスキー・端末管理 → パスキーを追加」（または同期パスキーで「パスキーで開く」）。
4. スマホの共有メニューから直接送りたい場合は、ブラウザメニューから「ホーム画面に追加」を実行。

### 2. CLI（外部依存ゼロ・Node.js 22+/24+）

```bash
# 配信アセットが GitHub 公式ビルドと一致しているか検証
node bin/times.mjs verify --url https://times.2-38.com --json

# ブラウザのパスキー承認で CLI 端末を連携
node bin/times.mjs link --url https://times.2-38.com --name "macbook"

# 投稿・パイプ・ファイル添付（画像は自動で EXIF 剥離して暗号化）
node bin/times.mjs post "メモや URL"
pbpaste | node bin/times.mjs post
node bin/times.mjs post "スクショ" --file shot.png

# 最新投稿を取り出してクリップボードへ
node bin/times.mjs latest | pbcopy

# 一覧・添付取得・削除
node bin/times.mjs list --limit 20
node bin/times.mjs get <item-id> --out restored.png
node bin/times.mjs delete <item-id>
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

## ドキュメント

- [English README (`README.md`)](./README.md)
- [設計仕様 (`docs/spec.md`)](./docs/spec.md)
- [セキュリティ設計と脅威モデル (`docs/security.md`)](./docs/security.md)
- [エージェント向けスキル (`apps/web/static/SKILL.md`)](./apps/web/static/SKILL.md)

## ライセンス

[MIT](./LICENSE)
