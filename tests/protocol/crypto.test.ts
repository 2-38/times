import { describe, expect, it } from "vitest";
import {
  decryptAttachment,
  decryptAttachmentChunk,
  decryptItemBody,
  deriveRecoveryAuth,
  encryptAttachment,
  encryptAttachmentChunk,
  encryptItemBody,
  formatRecoveryKey,
  generateLinkKeyPair,
  parseRecoveryKey,
  randomBytes,
  unwrapItemDek,
  unwrapVmkForCli,
  unwrapVmkWithPasskey,
  unwrapVmkWithRecovery,
  wrapItemDek,
  wrapVmkForCli,
  wrapVmkWithPasskey,
  wrapVmkWithRecovery,
} from "../../packages/protocol/src/index.ts";

const ORIGIN = "https://times.2-38.com";
const ACCOUNT_ID = "11111111-2222-4333-8444-555555555555";
const ITEM_ID = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const ATT_ID = "99999999-8888-4777-8666-555555555555";

describe("passkey PRF VMK wrapping & multi-passkey restore", () => {
  it("wraps and restores the exact same VMK across multiple independent passkeys", async () => {
    const vmk = randomBytes(32);

    const credA = randomBytes(32);
    const prfA = randomBytes(32);
    const envA = await wrapVmkWithPasskey({
      vmk,
      prfOutput: prfA,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      credentialId: credA,
      keyVersion: 1,
    });

    const credB = randomBytes(32);
    const prfB = randomBytes(32);
    const envB = await wrapVmkWithPasskey({
      vmk,
      prfOutput: prfB,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      credentialId: credB,
      keyVersion: 1,
    });

    const restoredA = await unwrapVmkWithPasskey({
      prfOutput: prfA,
      wrapSalt: envA.wrapSalt,
      nonce: envA.nonce,
      wrappedVmk: envA.wrappedVmk,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      credentialId: credA,
      keyVersion: 1,
    });

    const restoredB = await unwrapVmkWithPasskey({
      prfOutput: prfB,
      wrapSalt: envB.wrapSalt,
      nonce: envB.nonce,
      wrappedVmk: envB.wrappedVmk,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      credentialId: credB,
      keyVersion: 1,
    });

    expect(restoredA).toEqual(vmk);
    expect(restoredB).toEqual(vmk);

    // Cross-origin, cross-account, or cross-credential unwrap must fail
    await expect(
      unwrapVmkWithPasskey({
        prfOutput: prfA,
        wrapSalt: envA.wrapSalt,
        nonce: envA.nonce,
        wrappedVmk: envA.wrappedVmk,
        origin: "https://evil.example",
        accountId: ACCOUNT_ID,
        credentialId: credA,
        keyVersion: 1,
      }),
    ).rejects.toThrow();

    await expect(
      unwrapVmkWithPasskey({
        prfOutput: prfA,
        wrapSalt: envA.wrapSalt,
        nonce: envA.nonce,
        wrappedVmk: envA.wrappedVmk,
        origin: ORIGIN,
        accountId: ACCOUNT_ID,
        credentialId: credB,
        keyVersion: 1,
      }),
    ).rejects.toThrow();
  });
});

describe("recovery key (TMS1) & PRF fallback", () => {
  it("formats, parses, authenticates, and unwraps VMK; rejects tampered checksums", async () => {
    const vmk = randomBytes(32);
    const seed = randomBytes(32);
    const formatted = await formatRecoveryKey(ACCOUNT_ID, seed);
    expect(formatted.startsWith("TMS1.")).toBe(true);

    const parsed = await parseRecoveryKey(formatted);
    expect(parsed.accountId).toBe(ACCOUNT_ID);
    expect(parsed.seed).toEqual(seed);

    const wrapped = await wrapVmkWithRecovery({
      vmk,
      seed,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      recoveryVersion: 1,
      keyVersion: 1,
    });

    const authAgain = await deriveRecoveryAuth(parsed.seed, ORIGIN, parsed.accountId);
    expect(authAgain).toEqual(wrapped.authToken);

    const restored = await unwrapVmkWithRecovery({
      seed: parsed.seed,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      recoveryVersion: 1,
      keyVersion: 1,
      nonce: wrapped.nonce,
      wrappedVmk: wrapped.wrappedVmk,
    });
    expect(restored).toEqual(vmk);

    // Tampered checksum rejected (flip first char of checksum segment so real checksum bits change)
    const segs = formatted.split(".");
    const cs = segs[3]!;
    const badCs = (cs.startsWith("A") ? "B" : "A") + cs.slice(1);
    const bad = `${segs[0]}.${segs[1]}.${segs[2]}.${badCs}`;
    await expect(parseRecoveryKey(bad)).rejects.toThrow(/checksum|non-canonical/i);
  });
});

describe("item DEK + body + attachment encryption with full AAD binding", () => {
  it("encrypts/decrypts round-trip and rejects any AAD or ciphertext tampering", async () => {
    const vmk = randomBytes(32);
    const dek = randomBytes(32);
    const ctx = { origin: ORIGIN, accountId: ACCOUNT_ID, itemId: ITEM_ID, version: 1 };

    const wrapped = await wrapItemDek(vmk, dek, ctx);
    const body = await encryptItemBody(
      dek,
      {
        v: 1,
        text: "秘密のメモ https://example.com",
        attachments: [],
      },
      ctx,
    );
    const attPlain = new TextEncoder().encode("secret binary payload");
    const attEnc = await encryptAttachment(dek, attPlain, ctx, ATT_ID);

    // Happy path
    const unwrappedDek = await unwrapItemDek(vmk, wrapped.nonce, wrapped.wrappedDek, ctx);
    expect(unwrappedDek).toEqual(dek);
    const decBody = await decryptItemBody(unwrappedDek, body.nonce, body.ciphertext, ctx);
    expect(decBody.text).toBe("秘密のメモ https://example.com");
    const decAtt = await decryptAttachment(unwrappedDek, attEnc.nonce, attEnc.ciphertext, ctx, ATT_ID);
    expect(decAtt).toEqual(attPlain);

    // Tampered origin AAD
    await expect(
      unwrapItemDek(vmk, wrapped.nonce, wrapped.wrappedDek, { ...ctx, origin: "https://other.2-38.com" }),
    ).rejects.toThrow();

    // Tampered accountId AAD
    await expect(
      decryptItemBody(dek, body.nonce, body.ciphertext, {
        ...ctx,
        accountId: "22222222-2222-4333-8444-555555555555",
      }),
    ).rejects.toThrow();

    // Tampered itemId AAD
    await expect(
      decryptItemBody(dek, body.nonce, body.ciphertext, {
        ...ctx,
        itemId: "bbbbbbbb-bbbb-4ccc-8ddd-eeeeeeeeeeee",
      }),
    ).rejects.toThrow();

    // Tampered version AAD
    await expect(
      decryptItemBody(dek, body.nonce, body.ciphertext, { ...ctx, version: 2 }),
    ).rejects.toThrow();

    // Tampered attachmentId AAD
    await expect(
      decryptAttachment(
        dek,
        attEnc.nonce,
        attEnc.ciphertext,
        ctx,
        "12345678-8888-4777-8666-555555555555",
      ),
    ).rejects.toThrow();

    // 1-bit flip in ciphertext
    const flipped = body.ciphertext.slice();
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;
    await expect(decryptItemBody(dek, body.nonce, flipped, ctx)).rejects.toThrow();

    // Chunked attachment encryption (for > 4 MiB up to 100 MiB) + reorder/truncation rejection
    const noncePrefix = randomBytes(8);
    const chunk0Plain = new TextEncoder().encode("CHUNK_ZERO_BYTES");
    const chunk1Plain = new TextEncoder().encode("CHUNK_ONE_BYTES!");
    const totalPlainBytes = chunk0Plain.byteLength + chunk1Plain.byteLength;
    const chunk0Cipher = await encryptAttachmentChunk({
      dek,
      ctx,
      attachmentId: ATT_ID,
      noncePrefix,
      chunkIndex: 0,
      chunkCount: 2,
      totalPlainBytes,
      chunkPlain: chunk0Plain,
    });
    const chunk1Cipher = await encryptAttachmentChunk({
      dek,
      ctx,
      attachmentId: ATT_ID,
      noncePrefix,
      chunkIndex: 1,
      chunkCount: 2,
      totalPlainBytes,
      chunkPlain: chunk1Plain,
    });

    const dec0 = await decryptAttachmentChunk({
      dek,
      ctx,
      attachmentId: ATT_ID,
      noncePrefix,
      chunkIndex: 0,
      chunkCount: 2,
      totalPlainBytes,
      chunkCipher: chunk0Cipher,
    });
    const dec1 = await decryptAttachmentChunk({
      dek,
      ctx,
      attachmentId: ATT_ID,
      noncePrefix,
      chunkIndex: 1,
      chunkCount: 2,
      totalPlainBytes,
      chunkCipher: chunk1Cipher,
    });
    expect(dec0).toEqual(chunk0Plain);
    expect(dec1).toEqual(chunk1Plain);

    // Swapping chunk 0 into position 1 must fail AAD/nonce authentication
    await expect(
      decryptAttachmentChunk({
        dek,
        ctx,
        attachmentId: ATT_ID,
        noncePrefix,
        chunkIndex: 1,
        chunkCount: 2,
        totalPlainBytes,
        chunkCipher: chunk0Cipher,
      }),
    ).rejects.toThrow();

    // Wrong chunkCount (truncation attempt) must fail
    await expect(
      decryptAttachmentChunk({
        dek,
        ctx,
        attachmentId: ATT_ID,
        noncePrefix,
        chunkIndex: 0,
        chunkCount: 1,
        totalPlainBytes,
        chunkCipher: chunk0Cipher,
      }),
    ).rejects.toThrow();
  });
});

describe("CLI ECDH P-256 + HKDF + AES-GCM VMK handoff", () => {
  it("transfers VMK end-to-end without revealing it to intermediaries and rejects AAD tampering", async () => {
    const vmk = randomBytes(32);
    const cliKeys = await generateLinkKeyPair();
    const attackerKeys = await generateLinkKeyPair();
    const deviceId = "33333333-4444-4555-8666-777777777777";
    const linkId = deviceId;

    const envelope = await wrapVmkForCli({
      vmk,
      cliPublicKeyJwk: cliKeys.publicKeyJwk,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      deviceId,
      linkId,
      keyVersion: 1,
    });

    const restored = await unwrapVmkForCli({
      cliPrivateKey: cliKeys.privateKey,
      ephemeralPublicKeyJwk: envelope.ephemeralPublicKeyJwk,
      salt: envelope.salt,
      nonce: envelope.nonce,
      wrappedVmk: envelope.wrappedVmk,
      origin: ORIGIN,
      accountId: ACCOUNT_ID,
      deviceId,
      linkId,
      keyVersion: 1,
    });
    expect(restored).toEqual(vmk);

    // Wrong private key rejected
    await expect(
      unwrapVmkForCli({
        cliPrivateKey: attackerKeys.privateKey,
        ephemeralPublicKeyJwk: envelope.ephemeralPublicKeyJwk,
        salt: envelope.salt,
        nonce: envelope.nonce,
        wrappedVmk: envelope.wrappedVmk,
        origin: ORIGIN,
        accountId: ACCOUNT_ID,
        deviceId,
        linkId,
        keyVersion: 1,
      }),
    ).rejects.toThrow();

    // Wrong origin AAD rejected
    await expect(
      unwrapVmkForCli({
        cliPrivateKey: cliKeys.privateKey,
        ephemeralPublicKeyJwk: envelope.ephemeralPublicKeyJwk,
        salt: envelope.salt,
        nonce: envelope.nonce,
        wrappedVmk: envelope.wrappedVmk,
        origin: "https://spoof.example",
        accountId: ACCOUNT_ID,
        deviceId,
        linkId,
        keyVersion: 1,
      }),
    ).rejects.toThrow();
  });
});
