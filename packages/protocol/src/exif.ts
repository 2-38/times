/**
 * Client-side binary EXIF / XMP / IPTC / text-chunk metadata stripper.
 *
 * Works identically in browsers, Web Workers, and Node.js CLI with zero external
 * dependencies. Strips GPS coordinates, camera metadata, comments, and XMP/EXIF
 * blocks from JPEG, PNG, and WebP images before client-side encryption.
 */

import { concat } from "./encode.ts";

export type ImageFormat = "jpeg" | "png" | "webp" | "other";

export interface StripResult {
  bytes: Uint8Array;
  stripped: boolean;
  format: ImageFormat;
}

const PNG_SIG = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function matchesAt(buf: Uint8Array, offset: number, sig: Uint8Array): boolean {
  if (buf.byteLength < offset + sig.byteLength) return false;
  for (let i = 0; i < sig.byteLength; i++) {
    if (buf[offset + i] !== sig[i]) return false;
  }
  return true;
}

function asciiAt(buf: Uint8Array, offset: number, len: number): string {
  let out = "";
  for (let i = 0; i < len; i++) {
    out += String.fromCharCode(buf[offset + i] ?? 0);
  }
  return out;
}

export function detectImageFormat(bytes: Uint8Array): ImageFormat {
  if (bytes.byteLength >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return "jpeg";
  }
  if (matchesAt(bytes, 0, PNG_SIG)) {
    return "png";
  }
  if (
    bytes.byteLength >= 12 &&
    asciiAt(bytes, 0, 4) === "RIFF" &&
    asciiAt(bytes, 8, 4) === "WEBP"
  ) {
    return "webp";
  }
  return "other";
}

/**
 * Strips EXIF (APP1), XMP (APP1), IPTC (APP13), FlashPix/ICC/other APP2..APP15,
 * and COM (0xFE) segments from a JPEG stream while keeping JFIF (APP0), SOF,
 * DHT, DQT, DRI, and the compressed entropy-coded scan (SOS..EOI).
 */
function stripJpeg(bytes: Uint8Array): { bytes: Uint8Array; stripped: boolean } {
  const parts: Uint8Array[] = [bytes.subarray(0, 2)]; // SOI
  let offset = 2;
  let stripped = false;

  while (offset + 1 < bytes.byteLength) {
    // Skip any fill 0xFF bytes before marker
    while (offset < bytes.byteLength && bytes[offset] === 0xff) {
      offset++;
    }
    if (offset >= bytes.byteLength) break;
    const marker = bytes[offset] as number;
    offset++;

    // EOI (0xD9) or standalone markers RST0..RST7 (0xD0..0xD7), TEM (0x01)
    if (marker === 0xd9) {
      parts.push(new Uint8Array([0xff, 0xd9]));
      break;
    }
    if ((marker >= 0xd0 && marker <= 0xd7) || marker === 0x01) {
      parts.push(new Uint8Array([0xff, marker]));
      continue;
    }

    if (offset + 1 >= bytes.byteLength) break;
    const segLen = ((bytes[offset] as number) << 8) | (bytes[offset + 1] as number);
    if (segLen < 2 || offset + segLen > bytes.byteLength) {
      // Malformed length: fail safe by copying remainder untouched
      return { bytes, stripped: false };
    }

    // SOS (0xDA): copy SOS header and entire entropy-coded scan through EOI
    if (marker === 0xda) {
      parts.push(new Uint8Array([0xff, 0xda]), bytes.subarray(offset));
      break;
    }

    // Strip APP1..APP15 (0xE1..0xEF: EXIF, XMP, ICC, IPTC, Adobe) and COM (0xFE)
    const isMetadataSegment = (marker >= 0xe1 && marker <= 0xef) || marker === 0xfe;
    if (isMetadataSegment) {
      stripped = true;
    } else {
      parts.push(new Uint8Array([0xff, marker]), bytes.subarray(offset, offset + segLen));
    }
    offset += segLen;
  }

  return { bytes: stripped ? concat(...parts) : bytes, stripped };
}

/**
 * Strips PNG metadata chunks (`eXIf`, `tEXt`, `zTXt`, `iTXt`, `tIME`) while
 * preserving all pixel and color-critical chunks.
 */
const PNG_STRIP_CHUNKS = new Set(["eXIf", "tEXt", "zTXt", "iTXt", "tIME"]);

function stripPng(bytes: Uint8Array): { bytes: Uint8Array; stripped: boolean } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const parts: Uint8Array[] = [bytes.subarray(0, 8)];
  let offset = 8;
  let stripped = false;

  while (offset + 12 <= bytes.byteLength) {
    const length = view.getUint32(offset, false);
    const type = asciiAt(bytes, offset + 4, 4);
    const chunkTotal = 12 + length;
    if (offset + chunkTotal > bytes.byteLength) {
      return { bytes, stripped: false };
    }
    if (PNG_STRIP_CHUNKS.has(type)) {
      stripped = true;
    } else {
      parts.push(bytes.subarray(offset, offset + chunkTotal));
    }
    offset += chunkTotal;
    if (type === "IEND") break;
  }

  return { bytes: stripped ? concat(...parts) : bytes, stripped };
}

/**
 * Strips WebP RIFF `EXIF` and `XMP ` chunks, clears EXIF/XMP flags in `VP8X`,
 * and recomputes the RIFF payload size.
 */
const WEBP_STRIP_CHUNKS = new Set(["EXIF", "XMP "]);

function stripWebp(bytes: Uint8Array): { bytes: Uint8Array; stripped: boolean } {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const chunks: Uint8Array[] = [];
  let offset = 12;
  let stripped = false;

  while (offset + 8 <= bytes.byteLength) {
    const fourcc = asciiAt(bytes, offset, 4);
    const size = view.getUint32(offset + 4, true);
    const paddedSize = size + (size % 2);
    const chunkTotal = 8 + paddedSize;
    if (offset + chunkTotal > bytes.byteLength) {
      return { bytes, stripped: false };
    }
    if (WEBP_STRIP_CHUNKS.has(fourcc)) {
      stripped = true;
    } else if (fourcc === "VP8X" && size >= 10) {
      // Clear EXIF (bit 3 = 0x08) and XMP (bit 2 = 0x04) feature flags in VP8X
      const copy = bytes.slice(offset, offset + chunkTotal);
      const flags = copy[8] as number;
      if ((flags & 0x0c) !== 0) {
        copy[8] = flags & ~0x0c;
        stripped = true;
      }
      chunks.push(copy);
    } else {
      chunks.push(bytes.subarray(offset, offset + chunkTotal));
    }
    offset += chunkTotal;
  }

  if (!stripped) return { bytes, stripped: false };

  const body = concat(...chunks);
  const header = new Uint8Array(12);
  header.set([0x52, 0x49, 0x46, 0x46], 0); // RIFF
  new DataView(header.buffer).setUint32(4, 4 + body.byteLength, true);
  header.set([0x57, 0x45, 0x42, 0x50], 8); // WEBP
  return { bytes: concat(header, body), stripped: true };
}

/**
 * Strips EXIF/GPS/XMP/IPTC metadata from JPEG, PNG, and WebP image buffers.
 * Non-image binary files are returned untouched.
 */
export function stripImageMetadata(bytes: Uint8Array): StripResult {
  const format = detectImageFormat(bytes);
  if (format === "jpeg") {
    const res = stripJpeg(bytes);
    return { ...res, format };
  }
  if (format === "png") {
    const res = stripPng(bytes);
    return { ...res, format };
  }
  if (format === "webp") {
    const res = stripWebp(bytes);
    return { ...res, format };
  }
  return { bytes, stripped: false, format: "other" };
}
