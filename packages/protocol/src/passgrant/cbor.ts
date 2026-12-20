/**
 * Minimal RFC 8949 CBOR decoder for COSE_Key & WebAuthn parsing.
 * Zero external dependencies. Supports definite-length major types 0..7.
 */

export type CborValue =
  | number
  | bigint
  | boolean
  | null
  | Uint8Array
  | string
  | CborValue[]
  | Map<CborValue, CborValue>;

const decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false });

export function decodeCbor(data: Uint8Array): { value: CborValue; bytesRead: number } {
  const result = decodeItem(data, 0);
  return { value: result.value, bytesRead: result.offset };
}

export function decodeCborExact(data: Uint8Array): CborValue {
  const { value, bytesRead } = decodeCbor(data);
  if (bytesRead !== data.length) {
    throw new Error(`Trailing CBOR bytes: read ${bytesRead} of ${data.length}`);
  }
  return value;
}

function decodeItem(data: Uint8Array, offset: number): { value: CborValue; offset: number } {
  if (offset >= data.length) {
    throw new Error("Unexpected end of CBOR input");
  }
  const initial = data[offset] as number;
  const majorType = initial >> 5;
  const additional = initial & 0x1f;
  let pos = offset + 1;

  const readLength = (): number => {
    if (additional < 24) return additional;
    if (additional === 24) {
      if (pos + 1 > data.length) throw new Error("Truncated CBOR uint8");
      const val = data[pos] as number;
      pos += 1;
      return val;
    }
    if (additional === 25) {
      if (pos + 2 > data.length) throw new Error("Truncated CBOR uint16");
      const val = ((data[pos] as number) << 8) | (data[pos + 1] as number);
      pos += 2;
      return val;
    }
    if (additional === 26) {
      if (pos + 4 > data.length) throw new Error("Truncated CBOR uint32");
      const val =
        (((data[pos] as number) << 24) |
          ((data[pos + 1] as number) << 16) |
          ((data[pos + 2] as number) << 8) |
          (data[pos + 3] as number)) >>>
        0;
      pos += 4;
      return val;
    }
    if (additional === 27) {
      if (pos + 8 > data.length) throw new Error("Truncated CBOR uint64");
      const hi =
        (((data[pos] as number) << 24) |
          ((data[pos + 1] as number) << 16) |
          ((data[pos + 2] as number) << 8) |
          (data[pos + 3] as number)) >>>
        0;
      const lo =
        (((data[pos + 4] as number) << 24) |
          ((data[pos + 5] as number) << 16) |
          ((data[pos + 6] as number) << 8) |
          (data[pos + 7] as number)) >>>
        0;
      pos += 8;
      const num = hi * 0x100000000 + lo;
      if (!Number.isSafeInteger(num)) {
        throw new Error("CBOR integer exceeds safe JS integer range");
      }
      return num;
    }
    throw new Error(`Unsupported CBOR additional info: ${additional}`);
  };

  switch (majorType) {
    case 0: {
      const value = readLength();
      return { value, offset: pos };
    }
    case 1: {
      const n = readLength();
      return { value: -1 - n, offset: pos };
    }
    case 2: {
      const len = readLength();
      if (pos + len > data.length) throw new Error("Truncated CBOR byte string");
      const bytes = data.slice(pos, pos + len);
      return { value: bytes, offset: pos + len };
    }
    case 3: {
      const len = readLength();
      if (pos + len > data.length) throw new Error("Truncated CBOR text string");
      const text = decoder.decode(data.subarray(pos, pos + len));
      return { value: text, offset: pos + len };
    }
    case 4: {
      const len = readLength();
      const arr: CborValue[] = [];
      for (let i = 0; i < len; i++) {
        const item = decodeItem(data, pos);
        arr.push(item.value);
        pos = item.offset;
      }
      return { value: arr, offset: pos };
    }
    case 5: {
      const len = readLength();
      const map = new Map<CborValue, CborValue>();
      for (let i = 0; i < len; i++) {
        const k = decodeItem(data, pos);
        pos = k.offset;
        const v = decodeItem(data, pos);
        pos = v.offset;
        map.set(k.value, v.value);
      }
      return { value: map, offset: pos };
    }
    case 6: {
      readLength();
      return decodeItem(data, pos);
    }
    case 7: {
      if (additional === 20) return { value: false, offset: pos };
      if (additional === 21) return { value: true, offset: pos };
      if (additional === 22 || additional === 23) return { value: null, offset: pos };
      throw new Error(`Unsupported CBOR simple/float value: ${additional}`);
    }
    default:
      throw new Error(`Invalid CBOR major type: ${majorType}`);
  }
}
