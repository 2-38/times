import { describe, expect, it } from "vitest";
import { concat } from "../../packages/protocol/src/encode.ts";
import { stripImageMetadata } from "../../packages/protocol/src/exif.ts";
import { stripImageMetadata as cliStripImageMetadata } from "../../bin/times.mjs";

const enc = new TextEncoder();

function buildJpegWithExif(): Uint8Array {
  const soi = new Uint8Array([0xff, 0xd8]);
  // APP0 (JFIF) — must be preserved
  const app0Data = new Uint8Array([0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00]);
  const app0 = concat(
    new Uint8Array([0xff, 0xe0, 0x00, app0Data.byteLength + 2]),
    app0Data,
  );
  // APP1 (EXIF with GPS coordinates & camera model) — must be stripped
  const exifPayload = enc.encode("Exif\0\0GPS_LAT_35.6812_LON_139.7671_iPhone16Pro");
  const app1 = concat(
    new Uint8Array([0xff, 0xe1, (exifPayload.byteLength + 2) >> 8, (exifPayload.byteLength + 2) & 0xff]),
    exifPayload,
  );
  // COM comment — must be stripped
  const comPayload = enc.encode("SECRET_CAMERA_COMMENT");
  const com = concat(
    new Uint8Array([0xff, 0xfe, 0x00, comPayload.byteLength + 2]),
    comPayload,
  );
  // SOS + scan data + EOI — must be preserved verbatim
  const sos = new Uint8Array([0xff, 0xda, 0x00, 0x04, 0x11, 0x22, 0xaa, 0xbb, 0xff, 0xd9]);
  return concat(soi, app0, app1, com, sos);
}

function pngChunk(type: string, data: Uint8Array): Uint8Array {
  const header = new Uint8Array(8);
  new DataView(header.buffer).setUint32(0, data.byteLength, false);
  header.set(enc.encode(type), 4);
  const crc = new Uint8Array([0xde, 0xad, 0xbe, 0xef]);
  return concat(header, data, crc);
}

function buildPngWithMetadata(): Uint8Array {
  const sig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = pngChunk("IHDR", new Uint8Array(13));
  const exif = pngChunk("eXIf", enc.encode("EXIF_GPS_TOKYO_STATION"));
  const text = pngChunk("tEXt", enc.encode("Author\0SecretPhotographer"));
  const idat = pngChunk("IDAT", new Uint8Array([1, 2, 3, 4]));
  const iend = pngChunk("IEND", new Uint8Array(0));
  return concat(sig, ihdr, exif, text, idat, iend);
}

function webpChunk(fourcc: string, payload: Uint8Array): Uint8Array {
  const header = new Uint8Array(8);
  header.set(enc.encode(fourcc), 0);
  new DataView(header.buffer).setUint32(4, payload.byteLength, true);
  const pad = payload.byteLength % 2 === 1 ? new Uint8Array([0]) : new Uint8Array(0);
  return concat(header, payload, pad);
}

function buildWebpWithExif(): Uint8Array {
  const vp8xPayload = new Uint8Array(10);
  vp8xPayload[0] = 0x0c; // EXIF + XMP bits set
  const vp8x = webpChunk("VP8X", vp8xPayload);
  const vp8 = webpChunk("VP8 ", new Uint8Array([0x30, 0x01, 0x00, 0x9d]));
  const exif = webpChunk("EXIF", enc.encode("WEBP_GPS_SECRET_LOCATION"));
  const xmp = webpChunk("XMP ", enc.encode("<xmp>PRIVATE_AUTHOR</xmp>"));
  const body = concat(vp8x, vp8, exif, xmp);
  const header = new Uint8Array(12);
  header.set(enc.encode("RIFF"), 0);
  new DataView(header.buffer).setUint32(4, 4 + body.byteLength, true);
  header.set(enc.encode("WEBP"), 8);
  return concat(header, body);
}

describe("client-side EXIF/GPS/XMP metadata stripping", () => {
  it("strips APP1 EXIF/GPS and COM segments from JPEG while preserving scan data", () => {
    const raw = buildJpegWithExif();
    const res = stripImageMetadata(raw);
    const cliRes = cliStripImageMetadata(raw);

    expect(res.format).toBe("jpeg");
    expect(res.stripped).toBe(true);
    expect(cliRes.bytes).toEqual(res.bytes);

    const decoded = new TextDecoder("latin1").decode(res.bytes);
    expect(decoded).not.toContain("Exif");
    expect(decoded).not.toContain("GPS_LAT");
    expect(decoded).not.toContain("iPhone16Pro");
    expect(decoded).not.toContain("SECRET_CAMERA_COMMENT");
    expect(decoded).toContain("JFIF");
    expect(res.bytes[0]).toBe(0xff);
    expect(res.bytes[1]).toBe(0xd8);
    expect(res.bytes[res.bytes.byteLength - 2]).toBe(0xff);
    expect(res.bytes[res.bytes.byteLength - 1]).toBe(0xd9);
  });

  it("strips eXIf and tEXt chunks from PNG while preserving IHDR/IDAT/IEND", () => {
    const raw = buildPngWithMetadata();
    const res = stripImageMetadata(raw);
    const cliRes = cliStripImageMetadata(raw);

    expect(res.format).toBe("png");
    expect(res.stripped).toBe(true);
    expect(cliRes.bytes).toEqual(res.bytes);

    const decoded = new TextDecoder("latin1").decode(res.bytes);
    expect(decoded).not.toContain("EXIF_GPS_TOKYO_STATION");
    expect(decoded).not.toContain("SecretPhotographer");
    expect(decoded).toContain("IHDR");
    expect(decoded).toContain("IDAT");
    expect(decoded).toContain("IEND");
  });

  it("strips EXIF/XMP chunks and clears VP8X flags in WebP", () => {
    const raw = buildWebpWithExif();
    const res = stripImageMetadata(raw);
    const cliRes = cliStripImageMetadata(raw);

    expect(res.format).toBe("webp");
    expect(res.stripped).toBe(true);
    expect(cliRes.bytes).toEqual(res.bytes);

    const decoded = new TextDecoder("latin1").decode(res.bytes);
    expect(decoded).not.toContain("WEBP_GPS_SECRET_LOCATION");
    expect(decoded).not.toContain("PRIVATE_AUTHOR");
    // VP8X flags byte at offset 12 + 8 = 20 should have EXIF/XMP bits cleared
    expect(res.bytes[20]).toBe(0);
    // RIFF header size matches new payload length
    const riffSize = new DataView(res.bytes.buffer, res.bytes.byteOffset).getUint32(4, true);
    expect(riffSize).toBe(res.bytes.byteLength - 8);
  });

  it("leaves non-image binaries untouched", () => {
    const pdf = enc.encode("%PDF-1.7\nhello");
    const res = stripImageMetadata(pdf);
    expect(res.format).toBe("other");
    expect(res.stripped).toBe(false);
    expect(res.bytes).toEqual(pdf);
  });
});
