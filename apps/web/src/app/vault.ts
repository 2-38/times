/**
 * In-memory zero-knowledge vault for the web client.
 *
 * VMK, DEKs, and decrypted payloads live strictly in memory and are cleared on
 * lock/logout/unload — never persisted to localStorage, sessionStorage, or caches.
 */

import { fromBase64Url, toBase64Url } from "../../../../packages/protocol/src/base64url.ts";
import {
  decryptAttachment,
  decryptItemBody,
  encryptAttachment,
  encryptItemBody,
  randomBytes,
  unwrapItemDek,
  wrapItemDek,
  type AttachmentMeta,
  type ItemPayloadV1,
} from "../../../../packages/protocol/src/crypto.ts";
import { stripImageMetadata } from "../../../../packages/protocol/src/exif.ts";
import { FORMAT_VERSION, KEY_BYTES } from "../../../../packages/protocol/src/limits.ts";
import type { EncryptedItemDto } from "./api.ts";

export interface DecryptedItem {
  id: string;
  createdAt: number;
  text: string;
  attachments: AttachmentMeta[];
  dek: Uint8Array;
  formatVersion: number;
}

export class VaultState {
  accountId: string;
  keyVersion: number;
  private vmk: Uint8Array;

  constructor(accountId: string, keyVersion: number, vmk: Uint8Array) {
    if (vmk.byteLength !== KEY_BYTES) throw new RangeError("VMK must be 32 bytes");
    this.accountId = accountId;
    this.keyVersion = keyVersion;
    this.vmk = vmk.slice();
  }

  getVmkCopy(): Uint8Array {
    return this.vmk.slice();
  }

  clear(): void {
    this.vmk.fill(0);
  }

  private origin(): string {
    return location.origin;
  }

  async encryptNewItem(
    text: string,
    files: File[],
  ): Promise<{
    itemId: string;
    dek: Uint8Array;
    payload: ItemPayloadV1;
    bodyEnvelope: {
      id: string;
      formatVersion: number;
      keyVersion: number;
      dekNonce: string;
      wrappedDek: string;
      bodyNonce: string;
      bodyCiphertext: string;
      attachmentIds: string[];
    };
    encryptedAttachments: Array<{ attachmentId: string; ciphertext: Uint8Array }>;
  }> {
    const itemId = crypto.randomUUID();
    const dek = randomBytes(KEY_BYTES);
    const ctx = {
      origin: this.origin(),
      accountId: this.accountId,
      itemId,
      version: FORMAT_VERSION,
    };

    const attachmentsMeta: AttachmentMeta[] = [];
    const encryptedAttachments: Array<{ attachmentId: string; ciphertext: Uint8Array }> = [];

    for (const file of files) {
      const attachmentId = crypto.randomUUID();
      const rawBytes = new Uint8Array(await file.arrayBuffer());
      // Always strip EXIF/GPS/XMP metadata from images before encryption
      const sanitized = stripImageMetadata(rawBytes);
      const plainBytes = sanitized.bytes;

      const enc = await encryptAttachment(dek, plainBytes, ctx, attachmentId);
      attachmentsMeta.push({
        attachmentId,
        name: file.name || "attachment",
        mime: file.type || "application/octet-stream",
        plainBytes: plainBytes.byteLength,
        nonce: toBase64Url(enc.nonce),
      });
      encryptedAttachments.push({ attachmentId, ciphertext: enc.ciphertext });
    }

    const payload: ItemPayloadV1 = {
      v: 1,
      text,
      attachments: attachmentsMeta,
    };

    const [wrappedDek, encryptedBody] = await Promise.all([
      wrapItemDek(this.vmk, dek, ctx),
      encryptItemBody(dek, payload, ctx),
    ]);

    return {
      itemId,
      dek,
      payload,
      bodyEnvelope: {
        id: itemId,
        formatVersion: FORMAT_VERSION,
        keyVersion: this.keyVersion,
        dekNonce: toBase64Url(wrappedDek.nonce),
        wrappedDek: toBase64Url(wrappedDek.wrappedDek),
        bodyNonce: toBase64Url(encryptedBody.nonce),
        bodyCiphertext: toBase64Url(encryptedBody.ciphertext),
        attachmentIds: attachmentsMeta.map((a) => a.attachmentId),
      },
      encryptedAttachments,
    };
  }

  async decryptItem(dto: EncryptedItemDto): Promise<DecryptedItem> {
    const ctx = {
      origin: this.origin(),
      accountId: this.accountId,
      itemId: dto.id,
      version: dto.formatVersion,
    };
    const dek = await unwrapItemDek(
      this.vmk,
      fromBase64Url(dto.dekNonce),
      fromBase64Url(dto.wrappedDek),
      ctx,
    );
    const payload = await decryptItemBody(
      dek,
      fromBase64Url(dto.bodyNonce),
      fromBase64Url(dto.bodyCiphertext),
      ctx,
    );
    return {
      id: dto.id,
      createdAt: dto.createdAt,
      text: payload.text,
      attachments: payload.attachments,
      dek,
      formatVersion: dto.formatVersion,
    };
  }

  async decryptAttachmentBytes(
    item: DecryptedItem,
    meta: AttachmentMeta,
    ciphertext: Uint8Array,
  ): Promise<Uint8Array> {
    const ctx = {
      origin: this.origin(),
      accountId: this.accountId,
      itemId: item.id,
      version: item.formatVersion,
    };
    return decryptAttachment(item.dek, fromBase64Url(meta.nonce), ciphertext, ctx, meta.attachmentId);
  }
}
