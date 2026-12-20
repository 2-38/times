/**
 * In-memory zero-knowledge vault for the web client.
 *
 * - VMK, DEKs, and decrypted payloads live strictly in memory (never persisted).
 * - Attachments <= 4 MiB use a single encrypted PUT; attachments > 4 MiB up to
 *   100 MiB are streamed and encrypted in 4 MiB chunks (zero-copy slicing for
 *   non-image files, binary EXIF stripping for JPEG/PNG/WebP images).
 */

import { fromBase64Url, toBase64Url } from "../../../../packages/protocol/src/base64url.ts";
import {
  decryptAttachment,
  decryptAttachmentChunk,
  decryptItemBody,
  encryptAttachment,
  encryptAttachmentChunk,
  encryptItemBody,
  randomBytes,
  unwrapItemDek,
  wrapItemDek,
  type AttachmentMeta,
  type ItemPayloadV1,
} from "../../../../packages/protocol/src/crypto.ts";
import { detectImageFormat, stripImageMetadata } from "../../../../packages/protocol/src/exif.ts";
import {
  ATTACHMENT_CHUNK_PLAIN_BYTES,
  FORMAT_VERSION,
  KEY_BYTES,
  NONCE_PREFIX_BYTES,
} from "../../../../packages/protocol/src/limits.ts";
import type { EncryptedItemDto } from "./api.ts";

export interface DecryptedItem {
  id: string;
  createdAt: number;
  text: string;
  attachments: AttachmentMeta[];
  dek: Uint8Array;
  formatVersion: number;
}

export interface AttachmentUploadCallbacks {
  uploadSingle: (attachmentId: string, itemId: string, ciphertext: Uint8Array) => Promise<void>;
  uploadChunk: (
    attachmentId: string,
    itemId: string,
    chunkIndex: number,
    chunkCount: number,
    ciphertext: Uint8Array,
  ) => Promise<void>;
  onProgress?: (completed: number, total: number) => void;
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

  /**
   * Encrypts and streams all attachments (<= 4 MiB single-PUT, > 4 MiB in 4 MiB chunks)
   * then returns the encrypted item body envelope ready for POST /api/v1/items.
   */
  async encryptAndUploadNewItem(
    text: string,
    files: File[],
    callbacks: AttachmentUploadCallbacks,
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

    for (const file of files) {
      const attachmentId = crypto.randomUUID();
      const head = new Uint8Array(await file.slice(0, 12).arrayBuffer());
      const imgFmt = detectImageFormat(head);

      if (imgFmt !== "other") {
        // Image (JPEG/PNG/WebP): strip EXIF/GPS/XMP before encrypting
        const rawBytes = new Uint8Array(await file.arrayBuffer());
        const sanitized = stripImageMetadata(rawBytes);
        const plainBytes = sanitized.bytes;
        const totalPlainBytes = plainBytes.byteLength;

        if (totalPlainBytes <= ATTACHMENT_CHUNK_PLAIN_BYTES) {
          const enc = await encryptAttachment(dek, plainBytes, ctx, attachmentId);
          await callbacks.uploadSingle(attachmentId, itemId, enc.ciphertext);
          attachmentsMeta.push({
            attachmentId,
            name: file.name || "attachment",
            mime: file.type || "application/octet-stream",
            plainBytes: totalPlainBytes,
            nonce: toBase64Url(enc.nonce),
          });
        } else {
          const chunkCount = Math.ceil(totalPlainBytes / ATTACHMENT_CHUNK_PLAIN_BYTES);
          const noncePrefix = randomBytes(NONCE_PREFIX_BYTES);
          for (let i = 0; i < chunkCount; i++) {
            const start = i * ATTACHMENT_CHUNK_PLAIN_BYTES;
            const end = Math.min(totalPlainBytes, start + ATTACHMENT_CHUNK_PLAIN_BYTES);
            const chunkCipher = await encryptAttachmentChunk({
              dek,
              ctx,
              attachmentId,
              noncePrefix,
              chunkIndex: i,
              chunkCount,
              totalPlainBytes,
              chunkPlain: plainBytes.subarray(start, end),
            });
            await callbacks.uploadChunk(attachmentId, itemId, i, chunkCount, chunkCipher);
            callbacks.onProgress?.(i + 1, chunkCount);
          }
          attachmentsMeta.push({
            attachmentId,
            name: file.name || "attachment",
            mime: file.type || "application/octet-stream",
            plainBytes: totalPlainBytes,
            nonce: toBase64Url(noncePrefix),
            chunkBytes: ATTACHMENT_CHUNK_PLAIN_BYTES,
            chunkCount,
          });
        }
      } else {
        // Non-image binary: stream in 4 MiB File.slice() chunks to keep peak memory low up to 100 MiB
        const totalPlainBytes = file.size;
        if (totalPlainBytes <= ATTACHMENT_CHUNK_PLAIN_BYTES) {
          const plainBytes = new Uint8Array(await file.arrayBuffer());
          const enc = await encryptAttachment(dek, plainBytes, ctx, attachmentId);
          await callbacks.uploadSingle(attachmentId, itemId, enc.ciphertext);
          attachmentsMeta.push({
            attachmentId,
            name: file.name || "attachment",
            mime: file.type || "application/octet-stream",
            plainBytes: totalPlainBytes,
            nonce: toBase64Url(enc.nonce),
          });
        } else {
          const chunkCount = Math.ceil(totalPlainBytes / ATTACHMENT_CHUNK_PLAIN_BYTES);
          const noncePrefix = randomBytes(NONCE_PREFIX_BYTES);
          for (let i = 0; i < chunkCount; i++) {
            const start = i * ATTACHMENT_CHUNK_PLAIN_BYTES;
            const end = Math.min(totalPlainBytes, start + ATTACHMENT_CHUNK_PLAIN_BYTES);
            const chunkPlain = new Uint8Array(await file.slice(start, end).arrayBuffer());
            const chunkCipher = await encryptAttachmentChunk({
              dek,
              ctx,
              attachmentId,
              noncePrefix,
              chunkIndex: i,
              chunkCount,
              totalPlainBytes,
              chunkPlain,
            });
            await callbacks.uploadChunk(attachmentId, itemId, i, chunkCount, chunkCipher);
            callbacks.onProgress?.(i + 1, chunkCount);
          }
          attachmentsMeta.push({
            attachmentId,
            name: file.name || "attachment",
            mime: file.type || "application/octet-stream",
            plainBytes: totalPlainBytes,
            nonce: toBase64Url(noncePrefix),
            chunkBytes: ATTACHMENT_CHUNK_PLAIN_BYTES,
            chunkCount,
          });
        }
      }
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

  async decryptAttachmentToBlob(
    item: DecryptedItem,
    meta: AttachmentMeta,
    downloadSingle: (attachmentId: string) => Promise<Uint8Array>,
    downloadChunk: (attachmentId: string, chunkIndex: number) => Promise<Uint8Array>,
  ): Promise<Blob> {
    const ctx = {
      origin: this.origin(),
      accountId: this.accountId,
      itemId: item.id,
      version: item.formatVersion,
    };
    if (meta.chunkCount && meta.chunkCount > 0) {
      const noncePrefix = fromBase64Url(meta.nonce);
      const parts: BlobPart[] = [];
      for (let i = 0; i < meta.chunkCount; i++) {
        const chunkCipher = await downloadChunk(meta.attachmentId, i);
        const plain = await decryptAttachmentChunk({
          dek: item.dek,
          ctx,
          attachmentId: meta.attachmentId,
          noncePrefix,
          chunkIndex: i,
          chunkCount: meta.chunkCount,
          totalPlainBytes: meta.plainBytes,
          chunkCipher,
        });
        parts.push(plain as BlobPart);
      }
      return new Blob(parts, { type: meta.mime || "application/octet-stream" });
    }
    const cipher = await downloadSingle(meta.attachmentId);
    const plain = await decryptAttachment(
      item.dek,
      fromBase64Url(meta.nonce),
      cipher,
      ctx,
      meta.attachmentId,
    );
    return new Blob([plain as BlobPart], { type: meta.mime || "application/octet-stream" });
  }
}
