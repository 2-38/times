# times.2-38.com 設計仕様

## 1. 概要と UX 哲学

`times` は [`txt.2-38.com`](https://txt.2-38.com) の姉妹サービスであり、「開いたらすぐ書いて・貼って・ワンタップでコピーできる」超ミニマルな個人用 `#times` 兼デバイス間クリップボードです。

- **引き算の UI**: タイトルバー・サイドバー・タグ管理・装飾ツールバー・カード影を排し、画面は「復号済みタイムライン」と「下端のシンプルな入力欄（添付・送信・その他）」のみで構成します。
- **タイポグラフィと配色**: 白地ライトモード / 墨色ダークモード、等幅フォント＋日本語フォールバック、16px / line-height 1.6、375px iPhone とデスクトップ双方で横はみ出し 0px。
- **その他メニューに集約する控えめな機能**: 端末内インクリメンタル検索、パスキー・CLI 端末管理、CLI 端末承認、ログアウト、アカウント削除。

## 2. 暗号プロトコル (`packages/protocol`)

### 2.1 エンコーディング
すべての HKDF `info` と AEAD `AAD` は決定的な長さプレフィックス付きバイナリ連結 `Encode(f1, f2, ...)`（各フィールド先頭に uint32 BE 長さ、UUID は 16 バイト、整数は uint64 BE、文字列は UTF-8）で構成し、JSON キー順序やロケール依存を排除します。ワイヤー表現はパディングなし base64url です。

### 2.2 鍵階層
1. **VMK（Vault Master Key）**: 登録時にクライアント側 CSPRNG で生成する 256-bit ランダム鍵。平文でサーバーへ送信しません。
2. **パスキー PRF ラップ**:
   - 固定公開入力: `PRF_INPUT_V1 = SHA-256("times.2-38.com/prf-input/v1")`
   - `KEK = HKDF-SHA256(prfOutput, wrapSalt32, Encode("times/v1/passkey-wrap", origin, accountId16, credentialId), 32)`
   - `AAD = Encode("times/v1/vmk-wrap", origin, accountId16, credentialId, "passkey", keyVersion, 1)`
   - `wrappedVmk = AES-256-GCM(KEK, nonce12, VMK, AAD)`
   - 複数端末のパスキー追加時は、メモリ上の VMK を新しいパスキーの PRF 由来 KEK でラップして追加登録します。
3. **復旧キー（`TMS1.`）および PRF 非対応端末フォールバック**:
   - 形式: `TMS1.<accountId16 b64url>.<seed32 b64url>.<checksum4 b64url>`
   - `RecoveryAuth = HKDF-SHA256(seed32, accountId16, Encode("times/v1/recovery-auth", origin), 32)`（サーバーは `SHA-256(RecoveryAuth)` のみ保持し定数時間比較）
   - `RecoveryKEK = HKDF-SHA256(seed32, accountId16, Encode("times/v1/recovery-wrap", origin), 32)`
   - `AAD = Encode("times/v1/vmk-wrap", origin, accountId16, recoveryVersion, "recovery", keyVersion, 1)`
4. **投稿（Item）暗号化**:
   - 投稿ごとにランダム `itemId`（UUIDv4）とランダム 256-bit `DEK` を生成。
   - `DEK` ラップ: `AES-256-GCM(VMK, dekNonce12, DEK, Encode("times/v1/item", origin, accountId16, itemId16, "dek", 1))`
   - 本文ペイロード（`{ v: 1, text, attachments: [{ attachmentId, name, mime, plainBytes, nonce }] }`）: `AES-256-GCM(DEK, bodyNonce12, utf8(json), Encode("times/v1/item", origin, accountId16, itemId16, "body", 1))`
   - 添付ファイル（各 `attachmentId` ごと、最大 100 MiB / 1 ファイル、アカウント上限 5 GiB）:
     - `attKey = HKDF-SHA256(DEK, attachmentId16, Encode("times/v1/attachment-key", origin, accountId16, itemId16, 1), 32)`
     - 4 MiB 以下は単一暗号文（`AES-256-GCM(attKey, attNonce12, plainBytes, Encode("times/v1/item", origin, accountId16, itemId16, "attachment", 1, attachmentId16))`）。
     - 4 MiB 超〜100 MiB は 4 MiB 単位のチャンク分割暗号化（`nonce12 = noncePrefix8 || uint32BE(chunkIndex)`、`AAD = Encode("times/v1/item", origin, accountId16, itemId16, "attachment-chunk", 1, attachmentId16, chunkIndex, chunkCount, totalPlainBytes, chunkPlainBytes)`）で分割アップロードし、Cloudflare Workers 単一ボディ上限を回避します。
5. **画像 EXIF 自動剥離**:
   - JPEG（`APP1..APP15`, `COM` 除去）、PNG（`eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME` 除去）、WebP（`EXIF`, `XMP ` 除去および `VP8X` フラグ解除）を暗号化前に端末側で自動実行します。

### 2.3 CLI ゼロ知識端末連携（ECDH P-256）
1. CLI が ECDH P-256 鍵ペアと 32 バイト `pollSecret` を生成し、`POST /api/v1/devices/link/start` へ公開鍵と `SHA-256(pollSecret)` を送信。サーバーは 5 分期限の 8 文字コード（`XXXX-XXXX`）を発行。
2. 解放済みブラウザが `POST /api/v1/devices/link/inspect` で端末名と公開鍵指紋を確認し、パスキー Step-Up 認証を実行。
3. ブラウザが一時 ECDH P-256 鍵ペアを生成し、共有秘密から `linkKey = HKDF-SHA256(shared, salt32, Encode("times/v1/cli-link-key", origin, accountId16, deviceId16, linkId16), 32)` を導出して VMK を AES-256-GCM ラップ、`POST /api/v1/devices/link/approve` へ送信。
4. CLI が `POST /api/v1/devices/link/poll` で 1 回限り取得。サーバーは取得と同時にラップ済み VMK を D1 から消去し、端末スコープの Bearer トークンを発行。CLI は VMK を復号し `0600` で保存。

## 3. API エンドポイント

| Method & Path | 役割 |
| --- | --- |
| `GET /api/health`, `/api/v1/health` | ヘルスチェック（秘密設定未構成時は `503` Fail-Closed） |
| `POST /api/v1/auth/register/options`, `/register/verify`, `/bootstrap` | パスキー登録・アカウント有効化 |
| `POST /api/v1/auth/login/options`, `/login/verify` | 発見可能パスキー認証 |
| `POST /api/v1/auth/recovery/login` | 復旧キー認証（PRF 非対応端末フォールバック兼用） |
| `POST /api/v1/auth/stepup/options`, `/stepup/verify` | 重要操作前の再認証（5 分有効） |
| `GET/DELETE /api/v1/session` | セッション確認・ログアウト |
| `GET/POST/DELETE /api/v1/passkeys*`, `PUT /api/v1/recovery` | パスキー追加/失効・復旧キー再発行 |
| `POST /api/v1/devices/link/{start,inspect,approve,poll}`, `GET/DELETE /api/v1/devices*` | CLI 端末連携・一覧・即時失効 |
| `GET/POST /api/v1/items`, `GET/DELETE /api/v1/items/:id` | 暗号化投稿の一覧・作成・取得・即時物理削除 |
| `PUT/GET /api/v1/attachments/:id` | 非公開 R2 への不透明暗号文アップロード・取得 |
| `DELETE /api/v1/account` | Step-Up 確認後の全データ即時物理削除 |

## 4. PWA と Share Target

- `manifest.webmanifest` に `share_target`（`POST /share-target`, `multipart/form-data`, `title` / `text` / `url` / `files`）を定義。
- `sw.js` は静的シェル（CSS / SVG / manifest / ハッシュ済み JS）のみをキャッシュし、`/api/*` や復号済み平文は一切キャッシュしません。`POST /share-target` は Service Worker メモリ内だけで受け取り、解放後のクライアントへ 1 回限り受け渡して即時破棄します。

## 5. 配信アセットの GitHub 一致検証（Fail-Closed）

- ビルド時に配信対象の全静的ファイル（`/`, `/assets/app.<hash>.js`, `/sw.js`, `/styles.css`, `/manifest.webmanifest`, `/icon.svg`, `/SKILL.md`）の SHA-256 とコミット SHA をまとめた決定的な `/.well-known/build-manifest.json` を生成します。
- GitHub Actions は `main` の検証通過後に該当コミットの `build-manifest.json` を GitHub Release (`build-<commit>`) として公開します。
- CLI (`bin/times.mjs`) は毎回コマンド実行前に GitHub API から公式マニフェストを取得し、配信元の実バイト列 SHA-256 および HTML `<script>` 整合性を突き合わせ、1 バイトでも不一致なら即停止します。
