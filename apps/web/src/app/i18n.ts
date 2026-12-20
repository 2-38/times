/**
 * Lightweight bilingual (JA / EN) dictionary for times.2-38.com.
 *
 * - Default language: Japanese if `navigator.language` starts with `ja` (or is unset);
 *   English otherwise.
 * - Persists ONLY the 2-letter UI locale (`"ja"` | `"en"`) in localStorage.
 *   No plaintext, keys, or session info is ever stored in localStorage.
 */

export type Lang = "ja" | "en";

const STORAGE_KEY = "times_lang";

export interface Messages {
  switchLangLabel: string;
  searchPlaceholder: string;
  searchAria: string;
  close: string;
  timelineAria: string;
  loadMore: string;
  emptyTimeline: string;
  emptySearch: string;
  dropOverlay: string;
  attach: string;
  composerPlaceholder: string;
  composerAria: string;
  sendTitle: string;
  sendAria: string;
  more: string;
  moreMenuAria: string;
  menuSearch: string;
  menuDevices: string;
  menuAgents: string;
  menuCliLink: string;
  menuLogout: string;
  menuDeleteAccount: string;
  gateWelcomeTitle: string;
  gateWelcomeBody: string;
  gateRegister: string;
  gateLogin: string;
  gateLockedTitle: string;
  gateLockedBody: string;
  gateUnlock: string;
  gateLogout: string;
  gateNoPrfTitle: string;
  gateNoPrfBody: string;
  gateRetryPasskey: string;
  gateRecoverySummary: string;
  gateRecoveryLabel: string;
  gateRecoverySubmit: string;
  gateWebAuthnUnavailable: string;
  statusCreatingPasskey: string;
  statusCheckingPasskey: string;
  statusCheckingRecovery: string;
  errEnterRecovery: string;
  errWebAuthnCancelled: string;
  errWebAuthnUnsupported: string;
  errWebAuthnFailed: string;
  errWebAuthnCreateIncomplete: string;
  errWebAuthnAssertIncomplete: string;
  errQuota: string;
  errRateLimited: string;
  errNotFound: string;
  errGeneric: string;
  copy: string;
  delete: string;
  copiedToast: string;
  copiedFilenameToast: string;
  copyFailedToast: string;
  deletedToast: string;
  decryptAttachmentFailed: string;
  removeStagedAria: (name: string) => string;
  maxAttachmentsToast: (max: number) => string;
  fileTooLargeToast: (name: string, maxLabel: string) => string;
  maxCharsToast: (max: number) => string;
  pastedFilesToast: (count: number) => string;
  uploadingProgressToast: (done: number, total: number) => string;
  sharedLoadedToast: string;
  recoveryModalTitle: string;
  recoveryModalDescPrf: string;
  recoveryModalDescNoPrf: string;
  recoveryCopiedToast: string;
  devicesDialogTitle: string;
  passkeysHeading: string;
  prfSupported: string;
  prfUnsupported: string;
  revoke: string;
  passkeyRevokedToast: string;
  passkeyAddedToast: string;
  cliDevicesHeading: string;
  noCliDevices: string;
  fingerprintLabel: (fp: string) => string;
  cliRevokedToast: string;
  addPasskey: string;
  rotateRecovery: string;
  recoveryRotatedDesc: string;
  cliLinkDialogTitle: string;
  cliLinkDialogBody: string;
  cliLinkCodeLabel: string;
  cliLinkApproveBtn: string;
  cliLinkCancelBtn: string;
  cliLinkEnterCode: string;
  cliLinkInspecting: string;
  cliLinkInspected: (name: string, fp: string) => string;
  cliLinkApprovedToast: (name: string) => string;
  deleteAccountTitle: string;
  deleteAccountBody: string;
  deleteAccountConfirm: string;
  accountDeletedToast: string;
  // Passgrant Agent Access & Approvals
  agentsDialogTitle: string;
  agentsPendingApprovalsHeading: string;
  agentsActiveHeading: string;
  agentsNone: string;
  agentsRevokeNow: string;
  agentsRevokedToast: (name: string) => string;
  agentsInspectHeading: string;
  agentsInspectPlaceholder: string;
  agentsInspectBtn: string;
  agentsReviewBtn: string;
  agentsExpiresLabel: (ts: string) => string;
  agentsLastUsedLabel: (ts: string) => string;
  agentsNeverUsed: string;
  agentsDepthLabel: (maxDepth: number) => string;
  agentsDelegateGateNotice: string;
  agentsApproveGateNotice: string;
  pgVcodeLabel: string;
  pgDelegateTitle: string;
  pgDelegateBody: string;
  pgAgentNameLabel: string;
  pgAgentKeyLabel: string;
  pgDirectScopesLabel: string;
  pgStepUpScopesLabel: string;
  pgExpiryLabel: string;
  pgMaxDepthLabel: string;
  pgApproveWithPasskey: string;
  pgReject: string;
  pgDelegateApprovedToast: (name: string) => string;
  pgDelegateRejectedToast: string;
  pgStepUpTitle: string;
  pgStepUpBody: string;
  pgActionLabel: string;
  pgTargetLabel: string;
  pgDigestLabel: string;
  pgEmergencyRevoke: string;
  pgStepUpApprovedToast: string;
  pgStepUpRejectedToast: string;
  pgStepUpRevokedToast: string;
  pgAlreadyDecided: (status: string) => string;
}

const JA: Messages = {
  switchLangLabel: "English",
  searchPlaceholder: "端末内で検索…",
  searchAria: "端末内で検索",
  close: "閉じる",
  timelineAria: "タイムライン",
  loadMore: "前の投稿を読み込む",
  emptyTimeline: "まだ投稿はありません。下の欄から書くか、画像を貼り付けてください。",
  emptySearch: "一致する投稿はありません。",
  dropOverlay: "ファイルをドロップして添付",
  attach: "添付",
  composerPlaceholder: "メモ・URL・画像",
  composerAria: "投稿を入力",
  sendTitle: "送信 (Cmd/Ctrl+Enter)",
  sendAria: "送信",
  more: "その他",
  moreMenuAria: "その他の操作",
  menuSearch: "端末内で検索",
  menuDevices: "パスキー・端末管理",
  menuAgents: "AI エージェント連携",
  menuCliLink: "CLI 端末を承認",
  menuLogout: "ログアウト",
  menuDeleteAccount: "アカウントを削除",
  gateWelcomeTitle: "メールアドレスなしで、自分だけの #times を。",
  gateWelcomeBody:
    "パスキーで暗号化された、あなた専用のタイムライン兼クリップボードです。本文も添付ファイルも端末で暗号化され、サーバーには暗号文だけが保存されます。",
  gateRegister: "はじめる（パスキーを作成）",
  gateLogin: "パスキーで開く",
  gateLockedTitle: "パスキーでロック解除",
  gateLockedBody:
    "鍵はメモリ内のみに保持されます。パスキーで確認してタイムラインを復号します。",
  gateUnlock: "パスキーで開く",
  gateLogout: "ログアウト",
  gateNoPrfTitle: "この端末ではパスキーの暗号化機能 (PRF) が利用できません",
  gateNoPrfBody:
    "セキュリティのため平文はサーバーへ保存していません。下の「復旧キーで開く」に TMS1 復旧キーを入力して復号してください。",
  gateRetryPasskey: "別のパスキーでやり直す",
  gateRecoverySummary: "復旧キーで開く（PRF 非対応端末向け）",
  gateRecoveryLabel: "復旧キー (TMS1.…)",
  gateRecoverySubmit: "復旧キーで開く",
  gateWebAuthnUnavailable: "このブラウザでは WebAuthn パスキーが利用できません。",
  statusCreatingPasskey: "パスキーを作成しています…",
  statusCheckingPasskey: "パスキーを確認しています…",
  statusCheckingRecovery: "復旧キーを検証しています…",
  errEnterRecovery: "復旧キーを入力してください。",
  errWebAuthnCancelled: "パスキーの操作が取り消されました。",
  errWebAuthnUnsupported: "この環境ではパスキーを利用できません。",
  errWebAuthnFailed: "パスキーの操作に失敗しました。",
  errWebAuthnCreateIncomplete: "パスキーの作成が完了しませんでした。",
  errWebAuthnAssertIncomplete: "パスキーの確認が完了しませんでした。",
  errQuota: "保存容量または件数の上限に達しています。",
  errRateLimited: "しばらく時間をおいてから再試行してください。",
  errNotFound: "対象が見つかりませんでした。",
  errGeneric: "処理に失敗しました。",
  copy: "コピー",
  delete: "削除",
  copiedToast: "コピーしました",
  copiedFilenameToast: "ファイル名をコピーしました",
  copyFailedToast: "コピーできませんでした",
  deletedToast: "削除しました",
  decryptAttachmentFailed: "添付ファイルの復号に失敗しました",
  removeStagedAria: (name) => `${name} を取り消す`,
  maxAttachmentsToast: (max) => `添付は1投稿あたり最大 ${max} 件までです`,
  fileTooLargeToast: (name, maxLabel) => `${name} は上限 (${maxLabel}) を超えています`,
  maxCharsToast: (max) => `本文は最大 ${max} 文字までです`,
  pastedFilesToast: (count) => `${count} 件のファイルを添付欄に追加しました`,
  uploadingProgressToast: (done, total) => `暗号化アップロード中… (${done}/${total})`,
  sharedLoadedToast: "共有内容を入力欄に読み込みました",
  recoveryModalTitle: "復旧キーを控えてください",
  recoveryModalDescPrf:
    "この復旧キーは端末をすべて失くしたときや、PRF 非対応端末から開くときに使います。二度と表示されないため安全な場所へ控えてください。",
  recoveryModalDescNoPrf:
    "この端末は WebAuthn PRF 非対応のため、次回以降はこの復旧キーで復号します。必ず安全な場所へ控えてください。",
  recoveryCopiedToast: "復旧キーをコピーしました",
  devicesDialogTitle: "パスキー・端末管理",
  passkeysHeading: "登録済みパスキー",
  prfSupported: "PRF対応",
  prfUnsupported: "PRFなし",
  revoke: "失効",
  passkeyRevokedToast: "パスキーを解除しました",
  passkeyAddedToast: "パスキーを追加しました",
  cliDevicesHeading: "連携済み CLI 端末",
  noCliDevices: "連携済みの CLI 端末はありません。",
  fingerprintLabel: (fp) => `指紋 ${fp}`,
  cliRevokedToast: "CLI 端末を失効しました",
  addPasskey: "パスキーを追加",
  rotateRecovery: "復旧キー再発行",
  recoveryRotatedDesc: "新しい復旧キーを発行しました。以前の復旧キーは無効になります。",
  cliLinkDialogTitle: "CLI 端末を承認",
  cliLinkDialogBody:
    "端末側で `times link` を実行して表示されたコードを入力してください。鍵は ECDH 暗号化で端末へ直接受け渡されます。",
  cliLinkCodeLabel: "連携コード (例: ABCD-EFGH)",
  cliLinkApproveBtn: "確認して承認",
  cliLinkCancelBtn: "キャンセル",
  cliLinkEnterCode: "コードを入力してください。",
  cliLinkInspecting: "端末情報を確認しています…",
  cliLinkInspected: (name, fp) => `端末名: ${name} / 指紋: ${fp} — パスキーで承認します…`,
  cliLinkApprovedToast: (name) => `${name} を承認しました`,
  deleteAccountTitle: "アカウントを削除",
  deleteAccountBody:
    "すべての暗号化済み投稿・添付ファイル・パスキー・CLI 端末連携をサーバーから即時物理削除します。この操作は元に戻せません。",
  deleteAccountConfirm: "パスキー確認して削除",
  accountDeletedToast: "アカウントを削除しました",
  agentsDialogTitle: "AI エージェント連携",
  agentsPendingApprovalsHeading: "承認待ちの高リスク操作",
  agentsActiveHeading: "有効な委任 (Passgrant)",
  agentsNone: "連携中の AI エージェントはありません。",
  agentsRevokeNow: "即時失効",
  agentsRevokedToast: (name) => `${name} と配下のサブエージェントを即時失効しました`,
  agentsInspectHeading: "確認コードで委任を承認",
  agentsInspectPlaceholder: "XXXX-XXXX または dlg_...",
  agentsInspectBtn: "確認",
  agentsReviewBtn: "確認する",
  agentsExpiresLabel: (ts) => `期限 ${ts}`,
  agentsLastUsedLabel: (ts) => `最終利用 ${ts}`,
  agentsNeverUsed: "未使用",
  agentsDepthLabel: (d) => `子委任 最大${d}段`,
  agentsDelegateGateNotice: "AI エージェントの委任リクエストがあります。パスキーで開いて確認してください。",
  agentsApproveGateNotice: "AI エージェントからの高リスク操作の承認リクエストがあります。パスキーで開いて確認してください。",
  pgVcodeLabel: "確認コード",
  pgDelegateTitle: "AI エージェントへの委任を承認",
  pgDelegateBody:
    "確認コードがエージェント側の表示と一致しているか確認してください。承認するとパスキー (UV=1) で署名し、Vault 鍵を ECDH 暗号化で直接受け渡します。",
  pgAgentNameLabel: "エージェント名",
  pgAgentKeyLabel: "公開鍵フィンガープリント (JKT)",
  pgDirectScopesLabel: "通常権限",
  pgStepUpScopesLabel: "毎回パスキー承認が必要な権限 (Step-Up)",
  pgExpiryLabel: "有効期限（自動延長なし）",
  pgMaxDepthLabel: "サブエージェント縮小委任",
  pgApproveWithPasskey: "パスキーで承認",
  pgReject: "拒否",
  pgDelegateApprovedToast: (name) => `${name} への委任を承認しました`,
  pgDelegateRejectedToast: "委任リクエストを拒否しました",
  pgStepUpTitle: "高リスク操作をパスキー承認",
  pgStepUpBody:
    "確認コードと操作内容が意図したものと一致しているか確認してください。パスキー (UV=1) で署名すると 1 回限り実行されます。",
  pgActionLabel: "操作内容",
  pgTargetLabel: "対象リソース",
  pgDigestLabel: "署名対象ダイジェスト (actionDigest)",
  pgEmergencyRevoke: "拒否してエージェントを即時失効",
  pgStepUpApprovedToast: "操作を承認しました",
  pgStepUpRejectedToast: "操作を拒否しました",
  pgStepUpRevokedToast: "操作を拒否し、エージェントを即時失効しました",
  pgAlreadyDecided: (status) => `このリクエストは処理済みです (${status})`,
};

const EN: Messages = {
  switchLangLabel: "日本語",
  searchPlaceholder: "Search locally…",
  searchAria: "Search locally",
  close: "Close",
  timelineAria: "Timeline",
  loadMore: "Load older items",
  emptyTimeline: "No posts yet. Type below or paste an image to get started.",
  emptySearch: "No matching items.",
  dropOverlay: "Drop files to attach",
  attach: "Attach",
  composerPlaceholder: "Note, URL, or file",
  composerAria: "Compose item",
  sendTitle: "Send (Cmd/Ctrl+Enter)",
  sendAria: "Send",
  more: "More",
  moreMenuAria: "More actions",
  menuSearch: "Local search",
  menuDevices: "Passkeys & devices",
  menuAgents: "Agent access",
  menuCliLink: "Approve CLI device",
  menuLogout: "Sign out",
  menuDeleteAccount: "Delete account",
  gateWelcomeTitle: "Your zero-knowledge #times, with just a passkey.",
  gateWelcomeBody:
    "An end-to-end encrypted personal timeline and cross-device clipboard with no email or password. Text and attachments are encrypted on your device; the server stores ciphertext only.",
  gateRegister: "Get started (Create passkey)",
  gateLogin: "Sign in with passkey",
  gateLockedTitle: "Unlock with passkey",
  gateLockedBody:
    "Encryption keys live only in memory. Verify your passkey to decrypt your timeline.",
  gateUnlock: "Unlock with passkey",
  gateLogout: "Sign out",
  gateNoPrfTitle: "Passkey encryption (PRF) is unavailable on this device",
  gateNoPrfBody:
    "Plaintext is never stored on the server. Enter your TMS1 recovery key below to decrypt your vault.",
  gateRetryPasskey: "Try another passkey",
  gateRecoverySummary: "Unlock with recovery key (for non-PRF devices)",
  gateRecoveryLabel: "Recovery key (TMS1.…)",
  gateRecoverySubmit: "Unlock with recovery key",
  gateWebAuthnUnavailable: "WebAuthn passkeys are not available in this browser.",
  statusCreatingPasskey: "Creating passkey…",
  statusCheckingPasskey: "Verifying passkey…",
  statusCheckingRecovery: "Verifying recovery key…",
  errEnterRecovery: "Enter your recovery key.",
  errWebAuthnCancelled: "Passkey operation was cancelled.",
  errWebAuthnUnsupported: "Passkeys are not supported in this environment.",
  errWebAuthnFailed: "Passkey operation failed.",
  errWebAuthnCreateIncomplete: "Passkey creation did not complete.",
  errWebAuthnAssertIncomplete: "Passkey verification did not complete.",
  errQuota: "Storage or item quota exceeded.",
  errRateLimited: "Too many requests. Please wait a moment and try again.",
  errNotFound: "Not found.",
  errGeneric: "Something went wrong.",
  copy: "Copy",
  delete: "Delete",
  copiedToast: "Copied",
  copiedFilenameToast: "Filename copied",
  copyFailedToast: "Could not copy",
  deletedToast: "Deleted",
  decryptAttachmentFailed: "Failed to decrypt attachment",
  removeStagedAria: (name) => `Remove ${name}`,
  maxAttachmentsToast: (max) => `Up to ${max} attachments per post`,
  fileTooLargeToast: (name, maxLabel) => `${name} exceeds limit (${maxLabel})`,
  maxCharsToast: (max) => `Text limit is ${max} characters`,
  pastedFilesToast: (count) => `Added ${count} file(s) to composer`,
  uploadingProgressToast: (done, total) => `Encrypting & uploading… (${done}/${total})`,
  sharedLoadedToast: "Loaded shared content into composer",
  recoveryModalTitle: "Save your recovery key",
  recoveryModalDescPrf:
    "Use this key if you lose all passkeys or open from a non-PRF device. It will not be shown again—store it safely.",
  recoveryModalDescNoPrf:
    "WebAuthn PRF is unavailable on this device, so you will unlock with this recovery key next time. Store it safely.",
  recoveryCopiedToast: "Recovery key copied",
  devicesDialogTitle: "Passkeys & devices",
  passkeysHeading: "Registered passkeys",
  prfSupported: "PRF enabled",
  prfUnsupported: "No PRF",
  revoke: "Revoke",
  passkeyRevokedToast: "Passkey revoked",
  passkeyAddedToast: "Passkey added",
  cliDevicesHeading: "Linked CLI devices",
  noCliDevices: "No CLI devices linked.",
  fingerprintLabel: (fp) => `Fingerprint ${fp}`,
  cliRevokedToast: "CLI device revoked",
  addPasskey: "Add passkey",
  rotateRecovery: "Rotate recovery key",
  recoveryRotatedDesc: "A new recovery key has been issued. Previous recovery keys are invalidated.",
  cliLinkDialogTitle: "Approve CLI device",
  cliLinkDialogBody:
    "Enter the code shown by `times link` on your terminal. Your vault key is wrapped directly to the device via ECDH.",
  cliLinkCodeLabel: "Pairing code (e.g. ABCD-EFGH)",
  cliLinkApproveBtn: "Verify & approve",
  cliLinkCancelBtn: "Cancel",
  cliLinkEnterCode: "Enter the pairing code.",
  cliLinkInspecting: "Inspecting device…",
  cliLinkInspected: (name, fp) => `Device: ${name} / Fingerprint: ${fp} — confirming with passkey…`,
  cliLinkApprovedToast: (name) => `Approved ${name}`,
  deleteAccountTitle: "Delete account",
  deleteAccountBody:
    "All encrypted items, attachments, passkeys, and linked CLI devices will be physically deleted immediately. This cannot be undone.",
  deleteAccountConfirm: "Confirm with passkey & delete",
  accountDeletedToast: "Account deleted",
  agentsDialogTitle: "Agent access",
  agentsPendingApprovalsHeading: "Pending high-risk approvals",
  agentsActiveHeading: "Active delegations (Passgrant)",
  agentsNone: "No AI agents are currently delegated.",
  agentsRevokeNow: "Revoke",
  agentsRevokedToast: (name) => `Immediately revoked ${name} and all sub-agents`,
  agentsInspectHeading: "Approve delegation by code",
  agentsInspectPlaceholder: "XXXX-XXXX or dlg_...",
  agentsInspectBtn: "Inspect",
  agentsReviewBtn: "Review",
  agentsExpiresLabel: (ts) => `Expires ${ts}`,
  agentsLastUsedLabel: (ts) => `Last used ${ts}`,
  agentsNeverUsed: "Never used",
  agentsDepthLabel: (d) => `Max sub-depth ${d}`,
  agentsDelegateGateNotice: "An AI agent delegation request is waiting. Unlock with your passkey to review.",
  agentsApproveGateNotice: "A high-risk agent approval request is waiting. Unlock with your passkey to review.",
  pgVcodeLabel: "Verification code",
  pgDelegateTitle: "Approve AI agent delegation",
  pgDelegateBody:
    "Confirm the verification code matches your agent terminal. Approving signs a Root Mandate with your passkey (UV=1) and wraps your vault key directly via ECDH.",
  pgAgentNameLabel: "Agent name",
  pgAgentKeyLabel: "Agent key thumbprint (JKT)",
  pgDirectScopesLabel: "Direct scopes",
  pgStepUpScopesLabel: "Step-up scopes (passkey required each time)",
  pgExpiryLabel: "Expires (no auto-renewal)",
  pgMaxDepthLabel: "Sub-agent attenuation depth",
  pgApproveWithPasskey: "Approve with passkey",
  pgReject: "Reject",
  pgDelegateApprovedToast: (name) => `Approved delegation for ${name}`,
  pgDelegateRejectedToast: "Delegation request rejected",
  pgStepUpTitle: "Approve high-risk action",
  pgStepUpBody:
    "Confirm the verification code and target match your intent. Signing with your passkey (UV=1) issues a single-use Approval-Proof.",
  pgActionLabel: "Action",
  pgTargetLabel: "Resource",
  pgDigestLabel: "Action digest (WYSIWYS challenge)",
  pgEmergencyRevoke: "Reject & revoke agent now",
  pgStepUpApprovedToast: "Action approved",
  pgStepUpRejectedToast: "Action rejected",
  pgStepUpRevokedToast: "Action rejected and agent immediately revoked",
  pgAlreadyDecided: (status) => `This request has already been finalized (${status})`,
};

const DICT: Record<Lang, Messages> = { ja: JA, en: EN };

let currentLang: Lang = detectInitialLang();

function detectInitialLang(): Lang {
  try {
    const saved = localStorage.getItem(STORAGE_KEY);
    if (saved === "ja" || saved === "en") return saved;
  } catch {
    // Storage unavailable
  }
  if (typeof navigator !== "undefined" && typeof navigator.language === "string" && navigator.language.trim()) {
    return navigator.language.toLowerCase().startsWith("ja") ? "ja" : "en";
  }
  return "ja";
}

export function getLang(): Lang {
  return currentLang;
}

export function t(): Messages {
  return DICT[currentLang];
}

export function setLang(lang: Lang): void {
  currentLang = lang;
  document.documentElement.lang = lang;
  try {
    localStorage.setItem(STORAGE_KEY, lang);
  } catch {
    // Ignore storage errors in private mode
  }
}

export function toggleLang(): Lang {
  const next: Lang = currentLang === "ja" ? "en" : "ja";
  setLang(next);
  return next;
}
