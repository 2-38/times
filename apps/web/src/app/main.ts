/**
 * Main UI controller for times.2-38.com.
 *
 * Ultra-minimal #times + cross-device clipboard modeled on txt.2-38.com:
 * - Bilingual JA / EN with one-tap toggle before and after sign-in.
 * - Passkey + PRF registration/login + explicit Recovery Key fallback.
 * - Zero-knowledge timeline with one-tap copy, image paste/drop/attach (with
 *   automatic EXIF stripping), local decrypted incremental search, passkey &
 *   CLI device management, and CLI ECDH pairing approval.
 * - 100% Trusted-Types-safe DOM construction (no innerHTML / inline scripts).
 */

import { fromBase64Url, toBase64Url } from "../../../../packages/protocol/src/base64url.ts";
import {
  deriveRecoveryAuth,
  formatRecoveryKey,
  parseRecoveryKey,
  randomBytes,
  unwrapVmkWithPasskey,
  unwrapVmkWithRecovery,
  wrapVmkForCli,
  wrapVmkWithPasskey,
  wrapVmkWithRecovery,
} from "../../../../packages/protocol/src/crypto.ts";
import {
  KEY_BYTES,
  MAX_ATTACHMENTS_PER_ITEM,
  MAX_ATTACHMENT_PLAIN_BYTES,
  MAX_ITEM_TEXT_CHARS,
} from "../../../../packages/protocol/src/limits.ts";
import { wrapSecretForEcdhRecipient } from "../../../../packages/protocol/src/passgrant/prf-vault.ts";
import { api, ApiClientError, type PassgrantDelegationInfo } from "./api.ts";
import { getLang, t, toggleLang } from "./i18n.ts";
import { clearElement, formatBytes, formatTimestamp, renderLinkedText } from "./render.ts";
import { trustedServiceWorkerUrl } from "./trusted-types.ts";
import { VaultState, type DecryptedItem } from "./vault.ts";
import {
  assertPasskeyForPassgrant,
  assertPasskeyWithPrf,
  createPasskeyWithPrf,
  isWebAuthnAvailable,
  WebAuthnClientError,
} from "./webauthn.ts";

// DOM elements
const appEl = document.getElementById("app") as HTMLElement;
const gateEl = document.getElementById("gate") as HTMLElement;
const gateLangToggleBtn = document.getElementById("gate-lang-toggle") as HTMLButtonElement;
const gateTitleEl = document.getElementById("gate-title") as HTMLElement;
const gateBodyEl = document.getElementById("gate-body") as HTMLElement;
const gateActionsEl = document.getElementById("gate-actions") as HTMLElement;
const gateDetailsEl = document.getElementById("gate-details") as HTMLDetailsElement;
const gateRecoverySummaryEl = document.getElementById("gate-recovery-summary") as HTMLElement;
const gateRecoveryLabelEl = document.getElementById("gate-recovery-label") as HTMLElement;
const gateFootnoteEl = document.getElementById("gate-footnote") as HTMLElement;
const recoveryInputEl = document.getElementById("recovery-input") as HTMLTextAreaElement;
const recoverySubmitEl = document.getElementById("recovery-submit") as HTMLButtonElement;

const searchBarEl = document.getElementById("search-bar") as HTMLElement;
const searchInputEl = document.getElementById("search-input") as HTMLInputElement;
const searchCloseEl = document.getElementById("search-close") as HTMLButtonElement;
const timelineWrapEl = document.getElementById("timeline-wrap") as HTMLElement;
const loadMoreBtn = document.getElementById("load-more") as HTMLButtonElement;
const emptyStateEl = document.getElementById("empty-state") as HTMLElement;
const timelineEl = document.getElementById("timeline") as HTMLOListElement;
const dropOverlayEl = document.getElementById("drop-overlay") as HTMLElement;
const dropOverlaySpan = dropOverlayEl.querySelector("span") as HTMLElement;

const composerEl = document.getElementById("composer") as HTMLElement;
const composerStatusEl = document.getElementById("composer-status") as HTMLElement;
const stagedFilesEl = document.getElementById("staged-files") as HTMLElement;
const composerGrowEl = document.getElementById("composer-grow") as HTMLElement;
const attachBtn = document.getElementById("attach-button") as HTMLButtonElement;
const fileInputEl = document.getElementById("file-input") as HTMLInputElement;
const composerInputEl = document.getElementById("composer-input") as HTMLTextAreaElement;
const sendBtn = document.getElementById("send-button") as HTMLButtonElement;
const moreBtn = document.getElementById("more-button") as HTMLButtonElement;

const moreMenuDialog = document.getElementById("more-menu") as HTMLDialogElement;
const menuSearchBtn = document.getElementById("menu-search") as HTMLButtonElement;
const menuDevicesBtn = document.getElementById("menu-devices") as HTMLButtonElement;
const menuAgentsBtn = document.getElementById("menu-agents") as HTMLButtonElement;
const menuCliLinkBtn = document.getElementById("menu-cli-link") as HTMLButtonElement;
const menuLangBtn = document.getElementById("menu-lang") as HTMLButtonElement;
const menuLogoutBtn = document.getElementById("menu-logout") as HTMLButtonElement;
const menuDeleteAccountBtn = document.getElementById("menu-delete-account") as HTMLButtonElement;

const dialogEl = document.getElementById("dialog") as HTMLDialogElement;
const dialogTitleEl = document.getElementById("dialog-title") as HTMLElement;
const dialogBodyEl = document.getElementById("dialog-body") as HTMLElement;
const dialogActionsEl = document.getElementById("dialog-actions") as HTMLElement;
const toastEl = document.getElementById("toast") as HTMLElement;

// Application state (in-memory only)
let vault: VaultState | null = null;
let currentGateMode: "welcome" | "locked" | "no-prf" = "welcome";
let items: DecryptedItem[] = []; // oldest -> newest
let hasMoreOlder = false;
let stagedFiles: File[] = [];
let searchQuery = "";
let sending = false;
let toastTimer: number | null = null;
let pendingLinkCode: string | null = null;
let pendingShareToken: string | null = null;
let pendingDelegationId: string | null = null;
let pendingApprovalId: string | null = null;
let pollTimer: number | null = null;
let pinToBottom = true;
let programmaticScrollUntil = 0;

const INLINE_IMAGE_MIMES = new Set([
  "image/jpeg",
  "image/png",
  "image/webp",
  "image/gif",
  "image/avif",
  "image/bmp",
]);

const objectUrls = new Map<string, string>();
const decryptedBlobs = new Map<string, Blob>();

function isNearBottom(thresholdPx = 80): boolean {
  const doc = document.documentElement;
  return doc.scrollHeight - (window.scrollY + window.innerHeight) <= thresholdPx;
}

function scrollToBottomNow(): void {
  if (appEl.hidden) return;
  programmaticScrollUntil = Date.now() + 200;
  const apply = () => {
    const doc = document.documentElement;
    window.scrollTo({ top: Math.max(0, doc.scrollHeight - window.innerHeight), behavior: "instant" });
  };
  apply();
  requestAnimationFrame(() => {
    apply();
    requestAnimationFrame(apply);
  });
}

function applyStaticLocale(): void {
  const m = t();
  document.documentElement.lang = getLang();

  gateLangToggleBtn.textContent = m.switchLangLabel;
  gateRecoverySummaryEl.textContent = m.gateRecoverySummary;
  gateRecoveryLabelEl.textContent = m.gateRecoveryLabel;
  recoverySubmitEl.textContent = m.gateRecoverySubmit;

  searchInputEl.placeholder = m.searchPlaceholder;
  searchInputEl.setAttribute("aria-label", m.searchAria);
  searchCloseEl.textContent = m.close;
  timelineWrapEl.setAttribute("aria-label", m.timelineAria);
  loadMoreBtn.textContent = m.loadMore;
  dropOverlaySpan.textContent = m.dropOverlay;

  attachBtn.title = m.attach;
  attachBtn.setAttribute("aria-label", m.attach);
  composerInputEl.placeholder = m.composerPlaceholder;
  composerInputEl.setAttribute("aria-label", m.composerAria);
  sendBtn.title = m.sendTitle;
  sendBtn.setAttribute("aria-label", m.sendAria);
  moreBtn.title = m.more;
  moreBtn.setAttribute("aria-label", m.more);

  moreMenuDialog.setAttribute("aria-label", m.moreMenuAria);
  menuSearchBtn.textContent = m.menuSearch;
  menuDevicesBtn.textContent = m.menuDevices;
  menuAgentsBtn.textContent = m.menuAgents;
  menuCliLinkBtn.textContent = m.menuCliLink;
  menuLangBtn.textContent = m.switchLangLabel;
  menuLogoutBtn.textContent = m.menuLogout;
  menuDeleteAccountBtn.textContent = m.menuDeleteAccount;
}

function handleToggleLanguage(): void {
  toggleLang();
  applyStaticLocale();
  if (vault) {
    renderTimeline();
    renderStagedFiles();
  } else {
    showGate(currentGateMode);
  }
}

function setComposerStatus(message: string): void {
  composerStatusEl.textContent = message;
  composerStatusEl.hidden = message.length === 0;
}

function showToast(message: string): void {
  toastEl.textContent = message;
  toastEl.hidden = false;
  if (toastTimer !== null) window.clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => {
    toastEl.hidden = true;
    toastTimer = null;
  }, 2400);
}

function setGateFootnote(message: string, isError = false): void {
  gateFootnoteEl.textContent = message;
  if (isError) {
    gateFootnoteEl.dataset.state = "error";
  } else {
    delete gateFootnoteEl.dataset.state;
  }
}

function revokeAllObjectUrls(): void {
  for (const url of objectUrls.values()) {
    URL.revokeObjectURL(url);
  }
  objectUrls.clear();
  decryptedBlobs.clear();
}

function openDialog(
  title: string,
  buildBody: (container: HTMLElement) => void,
  actions: Array<{
    label: string;
    variant?: "primary" | "secondary" | "danger";
    onClick: () => void | Promise<void>;
  }>,
): void {
  dialogTitleEl.textContent = title;
  clearElement(dialogBodyEl);
  clearElement(dialogActionsEl);
  buildBody(dialogBodyEl);
  for (const act of actions) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className =
      act.variant === "secondary"
        ? "button secondary"
        : act.variant === "danger"
          ? "button danger"
          : "button";
    btn.textContent = act.label;
    btn.addEventListener("click", () => {
      void act.onClick();
    });
    dialogActionsEl.appendChild(btn);
  }
  if (!dialogEl.open) dialogEl.showModal();
  dialogEl.scrollTop = 0;
}

function closeDialog(): void {
  if (dialogEl.open) dialogEl.close();
}

function makeButton(
  label: string,
  onClick: () => void | Promise<void>,
  variant: "primary" | "secondary" = "primary",
): HTMLButtonElement {
  const btn = document.createElement("button");
  btn.type = "button";
  btn.className = variant === "secondary" ? "button secondary" : "button";
  btn.textContent = label;
  btn.addEventListener("click", () => {
    void onClick();
  });
  return btn;
}

function showGate(mode: "welcome" | "locked" | "no-prf"): void {
  currentGateMode = mode;
  const m = t();
  if (pollTimer !== null) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
  appEl.hidden = true;
  gateEl.hidden = false;
  clearElement(gateActionsEl);
  if (pendingDelegationId) {
    setGateFootnote(m.agentsDelegateGateNotice);
  } else if (pendingApprovalId) {
    setGateFootnote(m.agentsApproveGateNotice);
  } else {
    setGateFootnote("");
  }

  if (mode === "no-prf") {
    gateTitleEl.textContent = m.gateNoPrfTitle;
    gateBodyEl.textContent = m.gateNoPrfBody;
    gateDetailsEl.open = true;
    gateActionsEl.appendChild(
      makeButton(m.gateRetryPasskey, () => handlePasskeyLogin(), "secondary"),
    );
    return;
  }

  if (mode === "locked") {
    gateTitleEl.textContent = m.gateLockedTitle;
    gateBodyEl.textContent = m.gateLockedBody;
    gateDetailsEl.open = false;
    gateActionsEl.appendChild(makeButton(m.gateUnlock, () => handlePasskeyLogin(), "primary"));
    gateActionsEl.appendChild(makeButton(m.gateLogout, () => handleLogout(false), "secondary"));
    return;
  }

  gateTitleEl.textContent = m.gateWelcomeTitle;
  gateBodyEl.textContent = m.gateWelcomeBody;
  gateDetailsEl.open = false;

  if (isWebAuthnAvailable()) {
    gateActionsEl.appendChild(makeButton(m.gateRegister, () => handleRegister(), "primary"));
    gateActionsEl.appendChild(makeButton(m.gateLogin, () => handlePasskeyLogin(), "secondary"));
  } else {
    setGateFootnote(m.gateWebAuthnUnavailable, true);
  }
}

/* ------------------------------------------------------------------ */
/* Registration, Login & Recovery Flows                                */
/* ------------------------------------------------------------------ */

async function handleRegister(): Promise<void> {
  setGateFootnote(t().statusCreatingPasskey);
  try {
    const { accountId, options } = await api.registerOptions();
    const created = await createPasskeyWithPrf(options);
    const verified = await api.registerVerify(created.dto, navigator.platform || "Web");

    const vmk = randomBytes(KEY_BYTES);
    const recoverySeed = randomBytes(KEY_BYTES);
    const recoveryKeyText = await formatRecoveryKey(accountId, recoverySeed);
    const recWrapped = await wrapVmkWithRecovery({
      vmk,
      seed: recoverySeed,
      origin: location.origin,
      accountId,
      recoveryVersion: 1,
      keyVersion: verified.keyVersion,
    });

    let passkeyEnvelope: { wrapSalt: string; nonce: string; wrappedVmk: string } | null = null;
    if (created.prfOutput) {
      const wrapped = await wrapVmkWithPasskey({
        vmk,
        prfOutput: created.prfOutput,
        origin: location.origin,
        accountId,
        credentialId: created.credentialIdRaw,
        keyVersion: verified.keyVersion,
      });
      passkeyEnvelope = {
        wrapSalt: toBase64Url(wrapped.wrapSalt),
        nonce: toBase64Url(wrapped.nonce),
        wrappedVmk: toBase64Url(wrapped.wrappedVmk),
      };
    }

    await api.bootstrap({
      credentialId: verified.credentialId,
      passkeyEnvelope,
      recoveryEnvelope: {
        authHash: toBase64Url(recWrapped.authHash),
        nonce: toBase64Url(recWrapped.nonce),
        wrappedVmk: toBase64Url(recWrapped.wrappedVmk),
      },
    });

    const activeVault = new VaultState(accountId, verified.keyVersion, vmk);
    vmk.fill(0);
    recoverySeed.fill(0);
    await enterUnlockedApp(activeVault);

    showRecoveryKeyModal(
      recoveryKeyText,
      created.prfOutput ? t().recoveryModalDescPrf : t().recoveryModalDescNoPrf,
    );
  } catch (error) {
    setGateFootnote(friendlyError(error), true);
  }
}

async function handlePasskeyLogin(): Promise<void> {
  setGateFootnote(t().statusCheckingPasskey);
  try {
    const { options } = await api.loginOptions();
    const asserted = await assertPasskeyWithPrf(options);
    const verified = await api.loginVerify(asserted.dto);

    if (!asserted.prfOutput || !verified.envelope) {
      showGate("no-prf");
      return;
    }

    const vmk = await unwrapVmkWithPasskey({
      prfOutput: asserted.prfOutput,
      wrapSalt: fromBase64Url(verified.envelope.wrapSalt),
      nonce: fromBase64Url(verified.envelope.nonce),
      wrappedVmk: fromBase64Url(verified.envelope.wrappedVmk),
      origin: location.origin,
      accountId: verified.accountId,
      credentialId: asserted.credentialIdRaw,
      keyVersion: verified.envelope.keyVersion,
    });

    const activeVault = new VaultState(verified.accountId, verified.keyVersion, vmk);
    vmk.fill(0);
    await enterUnlockedApp(activeVault);
  } catch (error) {
    setGateFootnote(friendlyError(error), true);
  }
}

async function handleRecoveryLogin(): Promise<void> {
  const raw = recoveryInputEl.value.trim();
  if (!raw) {
    setGateFootnote(t().errEnterRecovery, true);
    return;
  }
  setGateFootnote(t().statusCheckingRecovery);
  try {
    const { accountId, seed } = await parseRecoveryKey(raw);
    const authToken = await deriveRecoveryAuth(seed, location.origin, accountId);
    const res = await api.recoveryLogin(accountId, toBase64Url(authToken));
    const vmk = await unwrapVmkWithRecovery({
      seed,
      origin: location.origin,
      accountId,
      recoveryVersion: res.recoveryEnvelope.recoveryVersion,
      keyVersion: res.recoveryEnvelope.keyVersion,
      nonce: fromBase64Url(res.recoveryEnvelope.nonce),
      wrappedVmk: fromBase64Url(res.recoveryEnvelope.wrappedVmk),
    });
    seed.fill(0);
    recoveryInputEl.value = "";
    const activeVault = new VaultState(res.accountId, res.keyVersion, vmk);
    vmk.fill(0);
    await enterUnlockedApp(activeVault);
  } catch (error) {
    setGateFootnote(friendlyError(error), true);
  }
}

async function ensureStepUp(): Promise<void> {
  const { options } = await api.stepupOptions();
  const asserted = await assertPasskeyWithPrf(options);
  await api.stepupVerify(asserted.dto);
}

function showRecoveryKeyModal(recoveryKeyText: string, description: string): void {
  const m = t();
  openDialog(
    m.recoveryModalTitle,
    (body) => {
      const p = document.createElement("p");
      p.textContent = description;
      const pre = document.createElement("pre");
      pre.textContent = recoveryKeyText;
      body.append(p, pre);
    },
    [
      {
        label: m.copy,
        variant: "primary",
        onClick: async () => {
          await copyText(recoveryKeyText);
          showToast(t().recoveryCopiedToast);
        },
      },
      {
        label: m.close,
        variant: "secondary",
        onClick: () => closeDialog(),
      },
    ],
  );
}

/* ------------------------------------------------------------------ */
/* Unlocked App & Timeline                                             */
/* ------------------------------------------------------------------ */

async function enterUnlockedApp(activeVault: VaultState): Promise<void> {
  vault?.clear();
  vault = activeVault;
  items = [];
  pinToBottom = true;
  revokeAllObjectUrls();
  gateEl.hidden = true;
  appEl.hidden = false;
  setComposerStatus("");
  syncComposerHeight();

  await refreshTimeline({ scrollToBottom: true });

  if (pendingShareToken) {
    const token = pendingShareToken;
    pendingShareToken = null;
    await consumePendingShare(token);
  }

  if (pendingLinkCode) {
    const code = pendingLinkCode;
    pendingLinkCode = null;
    openCliLinkDialog(code);
  }

  if (pendingDelegationId) {
    const dlgId = pendingDelegationId;
    pendingDelegationId = null;
    void openDelegationById(dlgId);
  } else if (pendingApprovalId) {
    const aprId = pendingApprovalId;
    pendingApprovalId = null;
    void openStepUpApprovalDialog(aprId);
  }

  if (pollTimer !== null) window.clearInterval(pollTimer);
  pollTimer = window.setInterval(() => {
    if (!document.hidden && vault) {
      void refreshTimeline({ scrollToBottom: false });
    }
  }, 15_000);
}

async function refreshTimeline(options: { scrollToBottom: boolean; before?: number }): Promise<void> {
  if (!vault) return;
  try {
    const prevScrollHeight = document.documentElement.scrollHeight;
    const prevLastId = items[items.length - 1]?.id ?? null;

    const res = await api.listItems({ limit: 50, before: options.before });
    const decrypted: DecryptedItem[] = [];
    for (const dto of res.items) {
      try {
        decrypted.push(await vault.decryptItem(dto));
      } catch {
        // Skip undecryptable items
      }
    }

    if (options.before) {
      pinToBottom = false;
      const existingIds = new Set(items.map((i) => i.id));
      const older = decrypted.reverse().filter((i) => !existingIds.has(i.id));
      items = [...older, ...items];
      hasMoreOlder = res.items.length === 50;
      renderTimeline();
      const delta = document.documentElement.scrollHeight - prevScrollHeight;
      if (delta > 0) {
        programmaticScrollUntil = Date.now() + 200;
        window.scrollBy(0, delta);
      }
      return;
    }

    const incoming = decrypted.reverse();
    const map = new Map<string, DecryptedItem>();
    for (const item of items) map.set(item.id, item);
    for (const item of incoming) map.set(item.id, item);
    if (incoming.length > 0 || res.items.length === 0) {
      const latestIds = new Set(incoming.map((i) => i.id));
      const oldestFetchedTime = incoming[0]?.createdAt ?? 0;
      for (const [id, existing] of map.entries()) {
        if (existing.createdAt >= oldestFetchedTime && !latestIds.has(id)) {
          map.delete(id);
        }
      }
    }
    items = Array.from(map.values()).sort(
      (a, b) => a.createdAt - b.createdAt || a.id.localeCompare(b.id),
    );
    if (items.length <= 50) {
      hasMoreOlder = res.items.length === 50;
    }

    renderTimeline();
    const nextLastId = items[items.length - 1]?.id ?? null;
    if (options.scrollToBottom) {
      pinToBottom = true;
      scrollToBottomNow();
    } else if (pinToBottom && nextLastId !== prevLastId) {
      scrollToBottomNow();
    }
  } catch (error) {
    if (error instanceof ApiClientError && error.status === 401) {
      await handleLogout(false);
    }
  }
}

function renderTimeline(): void {
  const m = t();
  clearElement(timelineEl);
  loadMoreBtn.hidden = !hasMoreOlder || searchQuery.length > 0;

  const q = searchQuery.trim().toLowerCase();
  const visible = q
    ? items.filter(
        (item) =>
          item.text.toLowerCase().includes(q) ||
          item.attachments.some((a) => a.name.toLowerCase().includes(q)),
      )
    : items;

  emptyStateEl.hidden = visible.length > 0;
  emptyStateEl.textContent = q ? m.emptySearch : m.emptyTimeline;

  for (const item of visible) {
    timelineEl.appendChild(buildItemElement(item));
  }
}

function buildItemElement(item: DecryptedItem): HTMLLIElement {
  const m = t();
  const li = document.createElement("li");
  li.className = "item";
  li.dataset.itemId = item.id;

  const metaRow = document.createElement("div");
  metaRow.className = "item-meta";

  const timeEl = document.createElement("time");
  timeEl.className = "item-time";
  timeEl.dateTime = new Date(item.createdAt).toISOString();
  timeEl.textContent = formatTimestamp(item.createdAt);

  const actionsEl = document.createElement("div");
  actionsEl.className = "item-actions";

  const copyBtn = document.createElement("button");
  copyBtn.type = "button";
  copyBtn.className = "item-action copy";
  copyBtn.textContent = m.copy;
  copyBtn.addEventListener("click", () => {
    void copyItem(item);
  });

  const delBtn = document.createElement("button");
  delBtn.type = "button";
  delBtn.className = "item-action delete";
  delBtn.textContent = m.delete;
  delBtn.addEventListener("click", () => {
    void handleDeleteItem(item.id);
  });

  actionsEl.append(copyBtn, delBtn);
  metaRow.append(timeEl, actionsEl);
  li.appendChild(metaRow);

  if (item.text.length > 0) {
    const p = document.createElement("p");
    p.className = "item-text";
    renderLinkedText(p, item.text);
    li.appendChild(p);
  }

  if (item.attachments.length > 0) {
    const attContainer = document.createElement("div");
    attContainer.className = "item-attachments";

    for (const att of item.attachments) {
      if (INLINE_IMAGE_MIMES.has(att.mime.toLowerCase())) {
        const wrap = document.createElement("div");
        wrap.className = "att-image-wrap";

        const img = document.createElement("img");
        img.className = "att-image";
        img.alt = att.name;
        img.loading = "lazy";
        img.addEventListener("load", () => {
          if (pinToBottom) scrollToBottomNow();
        });

        const cachedUrl = objectUrls.get(att.attachmentId);
        if (cachedUrl) {
          img.src = cachedUrl;
        } else {
          void loadAttachmentBlob(item, att).then((blob) => {
            if (!blob) return;
            const url = objectUrls.get(att.attachmentId) ?? URL.createObjectURL(blob);
            objectUrls.set(att.attachmentId, url);
            img.src = url;
          });
        }

        const saveBtn = document.createElement("button");
        saveBtn.type = "button";
        saveBtn.className = "att-chip";
        const nameSpan = document.createElement("span");
        nameSpan.className = "att-chip-name";
        nameSpan.textContent = att.name;
        const sizeSpan = document.createElement("span");
        sizeSpan.className = "att-chip-size";
        sizeSpan.textContent = formatBytes(att.plainBytes);
        saveBtn.append(nameSpan, sizeSpan);
        saveBtn.addEventListener("click", () => {
          void downloadDecryptedAttachment(item, att);
        });

        wrap.append(img, saveBtn);
        attContainer.appendChild(wrap);
      } else {
        const btn = document.createElement("button");
        btn.type = "button";
        btn.className = "att-chip";
        const nameSpan = document.createElement("span");
        nameSpan.className = "att-chip-name";
        nameSpan.textContent = att.name;
        const sizeSpan = document.createElement("span");
        sizeSpan.className = "att-chip-size";
        sizeSpan.textContent = formatBytes(att.plainBytes);
        btn.append(nameSpan, sizeSpan);
        btn.addEventListener("click", () => {
          void downloadDecryptedAttachment(item, att);
        });
        attContainer.appendChild(btn);
      }
    }

    li.appendChild(attContainer);
  }

  return li;
}

async function loadAttachmentBlob(
  item: DecryptedItem,
  att: DecryptedItem["attachments"][number],
): Promise<Blob | null> {
  if (!vault) return null;
  const cached = decryptedBlobs.get(att.attachmentId);
  if (cached) return cached;
  try {
    const blob = await vault.decryptAttachmentToBlob(
      item,
      att,
      (id) => api.downloadAttachment(id),
      (id, idx) => api.downloadAttachmentChunk(id, idx),
    );
    decryptedBlobs.set(att.attachmentId, blob);
    return blob;
  } catch {
    return null;
  }
}

async function downloadDecryptedAttachment(
  item: DecryptedItem,
  att: DecryptedItem["attachments"][number],
): Promise<void> {
  const blob = await loadAttachmentBlob(item, att);
  if (!blob) {
    showToast(t().decryptAttachmentFailed);
    return;
  }
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = att.name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

async function copyText(text: string): Promise<void> {
  if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
    await navigator.clipboard.writeText(text);
    return;
  }
  const ta = document.createElement("textarea");
  ta.value = text;
  ta.className = "visually-hidden";
  document.body.appendChild(ta);
  ta.select();
  document.execCommand("copy");
  ta.remove();
}

async function copyItem(item: DecryptedItem): Promise<void> {
  try {
    if (item.text.length > 0) {
      await copyText(item.text);
      showToast(t().copiedToast);
      return;
    }
    const first = item.attachments[0];
    if (first) {
      await copyText(first.name);
      showToast(t().copiedFilenameToast);
    }
  } catch {
    showToast(t().copyFailedToast);
  }
}

async function handleDeleteItem(id: string): Promise<void> {
  try {
    await api.deleteItem(id);
    const existing = items.find((i) => i.id === id);
    if (existing) {
      for (const att of existing.attachments) {
        const url = objectUrls.get(att.attachmentId);
        if (url) {
          URL.revokeObjectURL(url);
          objectUrls.delete(att.attachmentId);
        }
        decryptedBlobs.delete(att.attachmentId);
      }
    }
    items = items.filter((i) => i.id !== id);
    renderTimeline();
    showToast(t().deletedToast);
  } catch (error) {
    showToast(friendlyError(error));
  }
}

/* ------------------------------------------------------------------ */
/* Composer, File Staging, Paste, Drag & Drop, Share Target            */
/* ------------------------------------------------------------------ */

function syncComposerHeight(): void {
  composerGrowEl.dataset.replicatedValue = composerInputEl.value;
  if (composerInputEl.scrollHeight <= composerInputEl.clientHeight + 2) {
    composerInputEl.scrollTop = 0;
  }
}

function renderStagedFiles(): void {
  const m = t();
  clearElement(stagedFilesEl);
  stagedFilesEl.hidden = stagedFiles.length === 0;
  for (let i = 0; i < stagedFiles.length; i++) {
    const file = stagedFiles[i] as File;
    const chip = document.createElement("span");
    chip.className = "staged-chip";

    const name = document.createElement("span");
    name.className = "staged-chip-name";
    name.textContent = file.name;

    const size = document.createElement("span");
    size.className = "staged-chip-size";
    size.textContent = formatBytes(file.size);

    const rm = document.createElement("button");
    rm.type = "button";
    rm.className = "staged-chip-remove";
    rm.setAttribute("aria-label", m.removeStagedAria(file.name));
    rm.textContent = "×";
    rm.addEventListener("click", () => {
      stagedFiles.splice(i, 1);
      renderStagedFiles();
    });

    chip.append(name, size, rm);
    stagedFilesEl.appendChild(chip);
  }
}

function addFilesToStage(incoming: FileList | File[]): void {
  const m = t();
  for (const file of Array.from(incoming)) {
    if (stagedFiles.length >= MAX_ATTACHMENTS_PER_ITEM) {
      showToast(m.maxAttachmentsToast(MAX_ATTACHMENTS_PER_ITEM));
      break;
    }
    if (file.size === 0) continue;
    if (file.size > MAX_ATTACHMENT_PLAIN_BYTES) {
      showToast(m.fileTooLargeToast(file.name, formatBytes(MAX_ATTACHMENT_PLAIN_BYTES)));
      continue;
    }
    stagedFiles.push(file);
  }
  renderStagedFiles();
}

async function handleSend(): Promise<void> {
  if (!vault || sending) return;
  const text = composerInputEl.value.trimEnd();
  if (text.length === 0 && stagedFiles.length === 0) return;
  if (text.length > MAX_ITEM_TEXT_CHARS) {
    showToast(t().maxCharsToast(MAX_ITEM_TEXT_CHARS));
    return;
  }

  sending = true;
  sendBtn.disabled = true;
  try {
    const filesToSend = stagedFiles.slice();
    const prepared = await vault.encryptAndUploadNewItem(text, filesToSend, {
      uploadSingle: (attId, itemId, cipher) => api.uploadAttachment(attId, itemId, cipher),
      uploadChunk: (attId, itemId, idx, count, cipher) =>
        api.uploadAttachmentChunk(attId, itemId, idx, count, cipher),
      onProgress: (done, total) => {
        if (total > 1) setComposerStatus(t().uploadingProgressToast(done, total));
      },
    });

    const created = await api.createItem(prepared.bodyEnvelope);

    items.push({
      id: created.item.id,
      createdAt: created.item.createdAt,
      text: prepared.payload.text,
      attachments: prepared.payload.attachments,
      dek: prepared.dek,
      formatVersion: created.item.formatVersion,
    });

    composerInputEl.value = "";
    syncComposerHeight();
    stagedFiles = [];
    renderStagedFiles();
    pinToBottom = true;
    renderTimeline();
    scrollToBottomNow();
  } catch (error) {
    showToast(friendlyError(error));
  } finally {
    setComposerStatus("");
    sending = false;
    sendBtn.disabled = false;
    composerInputEl.focus();
  }
}

async function consumePendingShare(token: string): Promise<void> {
  if (!("serviceWorker" in navigator)) return;
  const reg = await navigator.serviceWorker.ready.catch(() => null);
  const controller = navigator.serviceWorker.controller ?? reg?.active;
  if (!controller) return;

  const shared = await new Promise<{
    text: string;
    files: Array<{ name: string; type: string; buffer: ArrayBuffer }>;
  } | null>((resolve) => {
    const channel = new MessageChannel();
    const timer = window.setTimeout(() => resolve(null), 2000);
    channel.port1.onmessage = (e) => {
      window.clearTimeout(timer);
      resolve(e.data ?? null);
    };
    controller.postMessage({ type: "TAKE_SHARE", token }, [channel.port2]);
  });

  if (!shared) return;
  if (shared.text) {
    composerInputEl.value = composerInputEl.value
      ? `${composerInputEl.value}\n${shared.text}`
      : shared.text;
    syncComposerHeight();
  }
  if (shared.files.length > 0) {
    addFilesToStage(
      shared.files.map((f) => new File([f.buffer], f.name, { type: f.type })),
    );
  }
  showToast(t().sharedLoadedToast);
}

/* ------------------------------------------------------------------ */
/* More Menu: Search, Passkeys & Devices, CLI Approval, Logout, Delete */
/* ------------------------------------------------------------------ */

function toggleSearch(open: boolean): void {
  searchBarEl.hidden = !open;
  if (open) {
    searchInputEl.focus();
  } else {
    searchQuery = "";
    searchInputEl.value = "";
    renderTimeline();
  }
}

async function openDevicesDialog(): Promise<void> {
  if (!vault) return;
  const m = t();
  try {
    const [pkRes, devRes] = await Promise.all([api.listPasskeys(), api.listDevices()]);
    openDialog(
      m.devicesDialogTitle,
      (body) => {
        const pkSec = document.createElement("div");
        pkSec.className = "list-section";
        const pkHeading = document.createElement("h3");
        pkHeading.textContent = m.passkeysHeading;
        pkSec.appendChild(pkHeading);

        for (const pk of pkRes.passkeys) {
          const row = document.createElement("div");
          row.className = "list-row";
          const info = document.createElement("div");
          info.className = "list-row-info";
          const title = document.createElement("div");
          title.textContent = pk.label || "Passkey";
          const sub = document.createElement("div");
          sub.className = "muted";
          sub.textContent = `${pk.hasPrfEnvelope ? m.prfSupported : m.prfUnsupported} · ${formatTimestamp(pk.createdAt)}`;
          info.append(title, sub);
          row.appendChild(info);

          if (pkRes.passkeys.length > 1) {
            const revokeBtn = document.createElement("button");
            revokeBtn.type = "button";
            revokeBtn.className = "item-action delete";
            revokeBtn.textContent = m.revoke;
            revokeBtn.addEventListener("click", async () => {
              try {
                await ensureStepUp();
                await api.deletePasskey(pk.credentialId);
                showToast(t().passkeyRevokedToast);
                await openDevicesDialog();
              } catch (error) {
                showToast(friendlyError(error));
              }
            });
            row.appendChild(revokeBtn);
          }
          pkSec.appendChild(row);
        }
        body.appendChild(pkSec);

        const devSec = document.createElement("div");
        devSec.className = "list-section";
        const devHeading = document.createElement("h3");
        devHeading.textContent = m.cliDevicesHeading;
        devSec.appendChild(devHeading);

        if (devRes.devices.length === 0) {
          const none = document.createElement("p");
          none.className = "muted";
          none.textContent = m.noCliDevices;
          devSec.appendChild(none);
        } else {
          for (const dev of devRes.devices) {
            const row = document.createElement("div");
            row.className = "list-row";
            const info = document.createElement("div");
            info.className = "list-row-info";
            const title = document.createElement("div");
            title.textContent = dev.name;
            const sub = document.createElement("div");
            sub.className = "muted";
            sub.textContent = `${m.fingerprintLabel(dev.fingerprint)} · ${formatTimestamp(dev.createdAt)}`;
            info.append(title, sub);

            const revokeBtn = document.createElement("button");
            revokeBtn.type = "button";
            revokeBtn.className = "item-action delete";
            revokeBtn.textContent = m.revoke;
            revokeBtn.addEventListener("click", async () => {
              try {
                await api.deleteDevice(dev.id);
                showToast(t().cliRevokedToast);
                await openDevicesDialog();
              } catch (error) {
                showToast(friendlyError(error));
              }
            });

            row.append(info, revokeBtn);
            devSec.appendChild(row);
          }
        }
        body.appendChild(devSec);
      },
      [
        {
          label: m.addPasskey,
          variant: "primary",
          onClick: () => handleAddPasskey(),
        },
        {
          label: m.rotateRecovery,
          variant: "secondary",
          onClick: () => handleRotateRecovery(),
        },
        {
          label: m.close,
          variant: "secondary",
          onClick: () => closeDialog(),
        },
      ],
    );
  } catch (error) {
    showToast(friendlyError(error));
  }
}

async function handleAddPasskey(): Promise<void> {
  if (!vault) return;
  try {
    await ensureStepUp();
    const { options } = await api.addPasskeyOptions();
    const created = await createPasskeyWithPrf(options);

    let passkeyEnvelope: { wrapSalt: string; nonce: string; wrappedVmk: string } | null = null;
    if (created.prfOutput) {
      const vmk = vault.getVmkCopy();
      try {
        const wrapped = await wrapVmkWithPasskey({
          vmk,
          prfOutput: created.prfOutput,
          origin: location.origin,
          accountId: vault.accountId,
          credentialId: created.credentialIdRaw,
          keyVersion: vault.keyVersion,
        });
        passkeyEnvelope = {
          wrapSalt: toBase64Url(wrapped.wrapSalt),
          nonce: toBase64Url(wrapped.nonce),
          wrappedVmk: toBase64Url(wrapped.wrappedVmk),
        };
      } finally {
        vmk.fill(0);
      }
    }

    await api.addPasskeyVerify({
      response: created.dto,
      label: navigator.platform || "Passkey",
      passkeyEnvelope,
    });
    showToast(t().passkeyAddedToast);
    await openDevicesDialog();
  } catch (error) {
    showToast(friendlyError(error));
  }
}

async function handleRotateRecovery(): Promise<void> {
  if (!vault) return;
  try {
    await ensureStepUp();
    const meta = await api.getRecoveryMeta();
    const nextVersion = meta.recoveryVersion + 1;
    const seed = randomBytes(KEY_BYTES);
    const vmk = vault.getVmkCopy();
    try {
      const wrapped = await wrapVmkWithRecovery({
        vmk,
        seed,
        origin: location.origin,
        accountId: vault.accountId,
        recoveryVersion: nextVersion,
        keyVersion: vault.keyVersion,
      });
      await api.rotateRecovery({
        authHash: toBase64Url(wrapped.authHash),
        nonce: toBase64Url(wrapped.nonce),
        wrappedVmk: toBase64Url(wrapped.wrappedVmk),
      });
      const formatted = await formatRecoveryKey(vault.accountId, seed);
      showRecoveryKeyModal(formatted, t().recoveryRotatedDesc);
    } finally {
      vmk.fill(0);
      seed.fill(0);
    }
  } catch (error) {
    showToast(friendlyError(error));
  }
}

function buildVcodeBox(code: string): HTMLElement {
  const box = document.createElement("div");
  box.className = "pg-vcode-box";
  const label = document.createElement("span");
  label.className = "pg-vcode-label";
  label.textContent = t().pgVcodeLabel;
  const val = document.createElement("div");
  val.className = "pg-vcode-value";
  val.id = "pg-verification-code";
  val.textContent = code;
  box.append(label, val);
  return box;
}

function buildScopeBadges(scopes: string[], stepUpScopes: string[]): HTMLElement {
  const wrap = document.createElement("div");
  wrap.className = "pg-badges";
  for (const s of scopes) {
    const b = document.createElement("span");
    b.className = "pg-badge";
    b.textContent = s;
    wrap.appendChild(b);
  }
  for (const s of stepUpScopes) {
    const b = document.createElement("span");
    b.className = "pg-badge pg-badge-stepup";
    b.textContent = `${s} (step-up)`;
    wrap.appendChild(b);
  }
  return wrap;
}

function buildKvRow(key: string, value: string | HTMLElement, mono = false): HTMLElement {
  const row = document.createElement("div");
  row.className = "pg-kv-row";
  const k = document.createElement("div");
  k.className = "pg-kv-key";
  k.textContent = key;
  row.appendChild(k);
  if (typeof value === "string") {
    const v = document.createElement("div");
    v.className = mono ? "pg-kv-val mono" : "pg-kv-val";
    v.textContent = value;
    row.appendChild(v);
  } else {
    row.appendChild(value);
  }
  return row;
}

async function openAgentsDialog(): Promise<void> {
  if (!vault) return;
  const m = t();
  try {
    const data = await api.listPassgrantMandates();
    let codeInput: HTMLInputElement;
    openDialog(
      m.agentsDialogTitle,
      (body) => {
        if (data.pendingApprovals.length > 0) {
          const aprSec = document.createElement("div");
          aprSec.className = "list-section";
          const aprHeading = document.createElement("h3");
          aprHeading.textContent = m.agentsPendingApprovalsHeading;
          aprSec.appendChild(aprHeading);

          for (const apr of data.pendingApprovals) {
            const row = document.createElement("div");
            row.className = "list-row pg-agent-row";
            const info = document.createElement("div");
            info.className = "pg-agent-meta";
            const title = document.createElement("div");
            title.className = "pg-agent-title";
            title.textContent = `${apr.summary.title} (${apr.verificationCode})`;
            const sub = document.createElement("div");
            sub.className = "muted";
            sub.textContent = `${apr.agentName} · ${m.agentsExpiresLabel(formatTimestamp(apr.expiresAt * 1000))}`;
            info.append(title, sub);

            const reviewBtn = document.createElement("button");
            reviewBtn.type = "button";
            reviewBtn.className = "item-action";
            reviewBtn.textContent = m.agentsReviewBtn;
            reviewBtn.addEventListener("click", () => {
              void openStepUpApprovalDialog(apr.approvalId);
            });

            row.append(info, reviewBtn);
            aprSec.appendChild(row);
          }
          body.appendChild(aprSec);
        }

        const manSec = document.createElement("div");
        manSec.className = "list-section";
        const manHeading = document.createElement("h3");
        manHeading.textContent = m.agentsActiveHeading;
        manSec.appendChild(manHeading);

        if (data.mandates.length === 0) {
          const none = document.createElement("p");
          none.className = "muted";
          none.textContent = m.agentsNone;
          manSec.appendChild(none);
        } else {
          for (const man of data.mandates) {
            const row = document.createElement("div");
            row.className = "list-row pg-agent-row";
            row.dataset.mandateId = man.mandateId;

            const info = document.createElement("div");
            info.className = "pg-agent-meta";
            const title = document.createElement("div");
            title.className = "pg-agent-title";
            title.textContent = man.agentName;

            const badges = buildScopeBadges(man.scopes, man.stepUpScopes);

            const sub = document.createElement("div");
            sub.className = "muted";
            const lastUsed = man.lastUsedAt
              ? m.agentsLastUsedLabel(formatTimestamp(man.lastUsedAt))
              : m.agentsNeverUsed;
            sub.textContent = `${m.agentsExpiresLabel(formatTimestamp(man.expiresAt * 1000))} · ${lastUsed} · ${m.agentsDepthLabel(man.maxDepth)}`;

            info.append(title, badges, sub);

            const revokeBtn = document.createElement("button");
            revokeBtn.type = "button";
            revokeBtn.className = "item-action delete";
            revokeBtn.dataset.revokeMandate = man.mandateId;
            revokeBtn.textContent = m.agentsRevokeNow;
            revokeBtn.addEventListener("click", async () => {
              try {
                await api.revokePassgrantMandate(man.mandateId);
                showToast(t().agentsRevokedToast(man.agentName));
                await openAgentsDialog();
              } catch (error) {
                showToast(friendlyError(error));
              }
            });

            row.append(info, revokeBtn);
            manSec.appendChild(row);
          }
        }
        body.appendChild(manSec);

        const inspectSec = document.createElement("div");
        inspectSec.className = "list-section";
        const inspectHeading = document.createElement("h3");
        inspectHeading.textContent = m.agentsInspectHeading;
        const form = document.createElement("div");
        form.className = "pg-inline-form";
        codeInput = document.createElement("input");
        codeInput.type = "text";
        codeInput.id = "pg-inspect-code-input";
        codeInput.placeholder = m.agentsInspectPlaceholder;
        codeInput.autocomplete = "off";
        codeInput.spellcheck = false;
        const inspectBtn = document.createElement("button");
        inspectBtn.type = "button";
        inspectBtn.className = "text-button";
        inspectBtn.textContent = m.agentsInspectBtn;
        inspectBtn.addEventListener("click", async () => {
          const val = codeInput.value.trim();
          if (!val) return;
          try {
            const info = await api.inspectPassgrantDelegation(val);
            openDelegationApprovalDialog(info);
          } catch (error) {
            showToast(friendlyError(error));
          }
        });
        form.append(codeInput, inspectBtn);
        inspectSec.append(inspectHeading, form);
        body.appendChild(inspectSec);
      },
      [
        {
          label: m.close,
          variant: "secondary",
          onClick: () => closeDialog(),
        },
      ],
    );
  } catch (error) {
    showToast(friendlyError(error));
  }
}

async function openDelegationById(delegationId: string): Promise<void> {
  if (!vault) return;
  try {
    const info = await api.getPassgrantDelegation(delegationId);
    openDelegationApprovalDialog(info);
  } catch (error) {
    showToast(friendlyError(error));
  }
}

function openDelegationApprovalDialog(info: PassgrantDelegationInfo): void {
  if (!vault) return;
  const m = t();
  let statusEl: HTMLElement;
  let busy = false;

  openDialog(
    m.pgDelegateTitle,
    (body) => {
      const p = document.createElement("p");
      p.textContent = m.pgDelegateBody;

      const vcode = buildVcodeBox(info.verificationCode);

      const kv = document.createElement("div");
      kv.className = "pg-kv";
      kv.append(
        buildKvRow(m.pgAgentNameLabel, info.agentName),
        buildKvRow(m.pgAgentKeyLabel, info.agentJkt, true),
        buildKvRow(m.pgDirectScopesLabel, buildScopeBadges(info.scopes, [])),
        buildKvRow(m.pgStepUpScopesLabel, buildScopeBadges([], info.stepUpScopes)),
        buildKvRow(
          m.pgExpiryLabel,
          formatTimestamp(Date.now() + info.ttlSeconds * 1000),
        ),
        buildKvRow(m.pgMaxDepthLabel, m.agentsDepthLabel(info.maxDepth)),
      );

      statusEl = document.createElement("p");
      statusEl.className = "muted";
      statusEl.id = "pg-delegate-status";

      body.append(p, vcode, kv, statusEl);
    },
    [
      {
        label: m.pgApproveWithPasskey,
        variant: "primary",
        onClick: async () => {
          if (!vault || busy) return;
          busy = true;
          try {
            statusEl.textContent = t().statusCheckingPasskey;
            const prepared = await api.preparePassgrantDelegation(info.delegationId);
            const assertion = await assertPasskeyForPassgrant(prepared.webauthnOptions);

            const vmk = vault.getVmkCopy();
            try {
              const wrappedVmkEnvelope = await wrapSecretForEcdhRecipient({
                recipientPublicKeyRaw: prepared.ecdhPublicKeyRaw,
                plaintext: vmk,
                context: prepared.wrapContext,
              });
              await api.approvePassgrantDelegation(info.delegationId, {
                payload: prepared.payload,
                assertion,
                wrappedVmkEnvelope,
                keyVersion: vault.keyVersion,
              });
            } finally {
              vmk.fill(0);
            }

            closeDialog();
            showToast(t().pgDelegateApprovedToast(info.agentName));
          } catch (error) {
            statusEl.textContent = friendlyError(error);
          } finally {
            busy = false;
          }
        },
      },
      {
        label: m.pgReject,
        variant: "secondary",
        onClick: async () => {
          if (busy) return;
          busy = true;
          try {
            await api.rejectPassgrantDelegation(info.delegationId);
            closeDialog();
            showToast(t().pgDelegateRejectedToast);
          } catch (error) {
            statusEl.textContent = friendlyError(error);
          } finally {
            busy = false;
          }
        },
      },
    ],
  );
}

async function openStepUpApprovalDialog(approvalId: string): Promise<void> {
  if (!vault) return;
  const m = t();
  try {
    const detail = await api.getPassgrantApproval(approvalId);
    if (detail.status !== "pending") {
      showToast(m.pgAlreadyDecided(detail.status));
      return;
    }

    let statusEl: HTMLElement;
    let busy = false;

    openDialog(
      m.pgStepUpTitle,
      (body) => {
        const p = document.createElement("p");
        p.textContent = m.pgStepUpBody;

        const vcode = buildVcodeBox(detail.verificationCode);

        const kv = document.createElement("div");
        kv.className = "pg-kv";
        kv.append(
          buildKvRow(m.pgAgentNameLabel, detail.agentName),
          buildKvRow(m.pgActionLabel, detail.summary.title),
        );
        if (detail.summary.description) {
          kv.appendChild(buildKvRow(m.pgTargetLabel, detail.summary.description));
        }
        if (Array.isArray(detail.summary.fields)) {
          for (const field of detail.summary.fields) {
            kv.appendChild(buildKvRow(field.label, field.value, true));
          }
        }
        kv.append(
          buildKvRow(m.pgDigestLabel, detail.actionDigest, true),
          buildKvRow(m.pgExpiryLabel, formatTimestamp(detail.expiresAt * 1000)),
        );

        statusEl = document.createElement("p");
        statusEl.className = "muted";
        statusEl.id = "pg-stepup-status";

        body.append(p, vcode, kv, statusEl);
      },
      [
        {
          label: m.pgApproveWithPasskey,
          variant: "primary",
          onClick: async () => {
            if (busy) return;
            busy = true;
            try {
              statusEl.textContent = t().statusCheckingPasskey;
              const assertion = await assertPasskeyForPassgrant(detail.webauthnOptions);
              await api.decidePassgrantApproval(detail.approvalId, {
                decision: "approve",
                assertion,
              });
              closeDialog();
              showToast(t().pgStepUpApprovedToast);
              void refreshTimeline({ scrollToBottom: false });
            } catch (error) {
              statusEl.textContent = friendlyError(error);
            } finally {
              busy = false;
            }
          },
        },
        {
          label: m.pgReject,
          variant: "secondary",
          onClick: async () => {
            if (busy) return;
            busy = true;
            try {
              await api.decidePassgrantApproval(detail.approvalId, { decision: "reject" });
              closeDialog();
              showToast(t().pgStepUpRejectedToast);
            } catch (error) {
              statusEl.textContent = friendlyError(error);
            } finally {
              busy = false;
            }
          },
        },
        {
          label: m.pgEmergencyRevoke,
          variant: "danger",
          onClick: async () => {
            if (busy) return;
            busy = true;
            try {
              await api.decidePassgrantApproval(detail.approvalId, {
                decision: "reject",
                revokeMandate: true,
              });
              closeDialog();
              showToast(t().pgStepUpRevokedToast);
            } catch (error) {
              statusEl.textContent = friendlyError(error);
            } finally {
              busy = false;
            }
          },
        },
      ],
    );
  } catch (error) {
    showToast(friendlyError(error));
  }
}

function openCliLinkDialog(initialCode = ""): void {
  if (!vault) return;
  const m = t();
  let codeInput: HTMLInputElement;
  let statusEl: HTMLElement;
  let inspected: {
    userCode: string;
    linkId: string;
    deviceId: string;
    deviceName: string;
    publicKeyJwk: Parameters<typeof wrapVmkForCli>[0]["cliPublicKeyJwk"];
    fingerprint: string;
  } | null = null;

  openDialog(
    m.cliLinkDialogTitle,
    (body) => {
      const p = document.createElement("p");
      p.textContent = m.cliLinkDialogBody;

      const label = document.createElement("label");
      label.className = "field";
      const span = document.createElement("span");
      span.textContent = m.cliLinkCodeLabel;
      codeInput = document.createElement("input");
      codeInput.type = "text";
      codeInput.id = "cli-link-code-input";
      codeInput.value = initialCode;
      codeInput.placeholder = "XXXX-XXXX";
      codeInput.autocomplete = "off";
      codeInput.spellcheck = false;
      label.append(span, codeInput);

      statusEl = document.createElement("p");
      statusEl.className = "muted";
      statusEl.id = "cli-link-status";

      body.append(p, label, statusEl);
    },
    [
      {
        label: m.cliLinkApproveBtn,
        variant: "primary",
        onClick: async () => {
          if (!vault) return;
          const code = codeInput.value.trim();
          if (!code) {
            statusEl.textContent = t().cliLinkEnterCode;
            return;
          }
          try {
            if (!inspected || inspected.userCode !== code) {
              statusEl.textContent = t().cliLinkInspecting;
              const info = await api.inspectCliLink(code);
              inspected = { ...info, userCode: code };
              statusEl.textContent = t().cliLinkInspected(info.deviceName, info.fingerprint);
            }
            await ensureStepUp();

            const vmk = vault.getVmkCopy();
            try {
              const wrapped = await wrapVmkForCli({
                vmk,
                cliPublicKeyJwk: inspected.publicKeyJwk,
                origin: location.origin,
                accountId: vault.accountId,
                deviceId: inspected.deviceId,
                linkId: inspected.linkId,
                keyVersion: vault.keyVersion,
              });
              await api.approveCliLink({
                userCode: inspected.userCode,
                ephemeralPublicKeyJwk: wrapped.ephemeralPublicKeyJwk,
                salt: toBase64Url(wrapped.salt),
                nonce: toBase64Url(wrapped.nonce),
                wrappedVmk: toBase64Url(wrapped.wrappedVmk),
                keyVersion: vault.keyVersion,
              });
            } finally {
              vmk.fill(0);
            }

            closeDialog();
            showToast(t().cliLinkApprovedToast(inspected.deviceName));
          } catch (error) {
            statusEl.textContent = friendlyError(error);
          }
        },
      },
      {
        label: m.cliLinkCancelBtn,
        variant: "secondary",
        onClick: () => closeDialog(),
      },
    ],
  );
}

async function handleLogout(callApi = true): Promise<void> {
  if (callApi) {
    await api.logout().catch(() => {});
  }
  vault?.clear();
  vault = null;
  items = [];
  stagedFiles = [];
  composerInputEl.value = "";
  syncComposerHeight();
  setComposerStatus("");
  renderStagedFiles();
  searchQuery = "";
  searchBarEl.hidden = true;
  revokeAllObjectUrls();
  showGate("welcome");
}

function openDeleteAccountDialog(): void {
  const m = t();
  openDialog(
    m.deleteAccountTitle,
    (body) => {
      const p = document.createElement("p");
      p.textContent = m.deleteAccountBody;
      body.appendChild(p);
    },
    [
      {
        label: m.deleteAccountConfirm,
        variant: "danger",
        onClick: async () => {
          try {
            await ensureStepUp();
            await api.deleteAccount();
            closeDialog();
            await handleLogout(false);
            showToast(t().accountDeletedToast);
          } catch (error) {
            showToast(friendlyError(error));
          }
        },
      },
      {
        label: m.cliLinkCancelBtn,
        variant: "secondary",
        onClick: () => closeDialog(),
      },
    ],
  );
}

function friendlyError(error: unknown): string {
  const m = t();
  if (error instanceof WebAuthnClientError) return error.message;
  if (error instanceof ApiClientError) {
    if (error.code === "QUOTA_EXCEEDED") return m.errQuota;
    if (error.code === "RATE_LIMITED") return m.errRateLimited;
    if (error.code === "NOT_FOUND") return m.errNotFound;
    return error.message;
  }
  return (error as Error)?.message ?? m.errGeneric;
}

/* ------------------------------------------------------------------ */
/* Event Wiring & Bootstrap                                            */
/* ------------------------------------------------------------------ */

gateLangToggleBtn.addEventListener("click", () => handleToggleLanguage());

composerInputEl.addEventListener("input", () => syncComposerHeight());
composerInputEl.addEventListener("compositionupdate", () => syncComposerHeight());
composerInputEl.addEventListener("compositionend", () => syncComposerHeight());

composerInputEl.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key === "Enter") {
    event.preventDefault();
    void handleSend();
  }
});

document.addEventListener("paste", (event) => {
  if (!vault) return;
  const dt = event.clipboardData;
  if (!dt) return;
  const pastedFiles: File[] = [];
  for (const item of Array.from(dt.items)) {
    if (item.kind === "file") {
      const file = item.getAsFile();
      if (file) pastedFiles.push(file);
    }
  }
  if (pastedFiles.length > 0) {
    event.preventDefault();
    addFilesToStage(pastedFiles);
    showToast(t().pastedFilesToast(pastedFiles.length));
  }
});

let dragDepth = 0;
document.addEventListener("dragenter", (event) => {
  if (!vault) return;
  if (event.dataTransfer?.types.includes("Files")) {
    dragDepth++;
    dropOverlayEl.hidden = false;
  }
});
document.addEventListener("dragover", (event) => {
  if (!vault) return;
  if (event.dataTransfer?.types.includes("Files")) {
    event.preventDefault();
  }
});
document.addEventListener("dragleave", () => {
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) dropOverlayEl.hidden = true;
});
document.addEventListener("drop", (event) => {
  dragDepth = 0;
  dropOverlayEl.hidden = true;
  if (!vault) return;
  if (event.dataTransfer?.files?.length) {
    event.preventDefault();
    addFilesToStage(event.dataTransfer.files);
  }
});

attachBtn.addEventListener("click", () => fileInputEl.click());
fileInputEl.addEventListener("change", () => {
  if (fileInputEl.files) addFilesToStage(fileInputEl.files);
  fileInputEl.value = "";
});

sendBtn.addEventListener("click", () => void handleSend());

loadMoreBtn.addEventListener("click", () => {
  const oldest = items[0];
  if (oldest) {
    void refreshTimeline({ scrollToBottom: false, before: oldest.createdAt });
  }
});

moreBtn.addEventListener("click", () => {
  moreBtn.setAttribute("aria-expanded", "true");
  moreMenuDialog.showModal();
});
moreMenuDialog.addEventListener("close", () => {
  moreBtn.setAttribute("aria-expanded", "false");
});
moreMenuDialog.addEventListener("click", (event) => {
  if (event.target === moreMenuDialog) moreMenuDialog.close();
});

menuSearchBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  toggleSearch(true);
});
menuDevicesBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  void openDevicesDialog();
});
menuAgentsBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  void openAgentsDialog();
});
menuCliLinkBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  openCliLinkDialog();
});
menuLangBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  handleToggleLanguage();
});
menuLogoutBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  void handleLogout(true);
});
menuDeleteAccountBtn.addEventListener("click", () => {
  moreMenuDialog.close();
  openDeleteAccountDialog();
});

searchInputEl.addEventListener("input", () => {
  searchQuery = searchInputEl.value;
  renderTimeline();
});
searchCloseEl.addEventListener("click", () => toggleSearch(false));

recoverySubmitEl.addEventListener("click", () => void handleRecoveryLogin());

document.addEventListener("keydown", (event) => {
  if (!vault) return;
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    toggleSearch(searchBarEl.hidden);
  }
});

// Track user scroll intent: stay pinned to newest bottom item unless user scrolled up
window.addEventListener(
  "scroll",
  () => {
    if (appEl.hidden || Date.now() < programmaticScrollUntil) return;
    pinToBottom = isNearBottom(80);
  },
  { passive: true },
);

// Follow timeline & composer height changes only while pinned to bottom
if (typeof ResizeObserver !== "undefined") {
  const observer = new ResizeObserver(() => {
    if (pinToBottom && !appEl.hidden && items.length > 0) {
      scrollToBottomNow();
    }
  });
  observer.observe(timelineEl);
  observer.observe(composerEl);
}

window.addEventListener("pagehide", () => {
  revokeAllObjectUrls();
});

async function bootstrap(): Promise<void> {
  applyStaticLocale();

  const params = new URLSearchParams(location.search);
  if (params.has("link")) {
    pendingLinkCode = params.get("link");
    params.delete("link");
  }
  if (params.has("share")) {
    pendingShareToken = params.get("share");
    params.delete("share");
  }
  if (params.has("delegate")) {
    pendingDelegationId = params.get("delegate");
    params.delete("delegate");
  }
  if (params.has("approve")) {
    pendingApprovalId = params.get("approve");
    params.delete("approve");
  }
  if (location.search) {
    const clean = params.toString();
    history.replaceState(null, "", clean ? `/?${clean}` : "/");
  }

  if ("serviceWorker" in navigator) {
    navigator.serviceWorker.register(trustedServiceWorkerUrl()).catch(() => {});
  }

  try {
    const session = await api.getSession();
    if (session.authenticated && session.scope === "active") {
      showGate("locked");
      return;
    }
  } catch {
    // Unauthenticated
  }
  showGate("welcome");
}

void bootstrap();
