import { env, SELF } from "cloudflare:test";
import { describe, expect, it } from "vitest";
import type { Env } from "../../apps/worker/src/types.ts";
import {
  computeActionDigest,
  createDpopProof,
  encodeMandateChainHeader,
  encryptAttachment,
  encryptItemBody,
  fromBase64Url,
  generateAgentKeyPair,
  generateEcdhPairingKeyPair,
  issueSubMandate,
  p1363ToDer,
  randomBytes,
  sha256,
  toBase64Url,
  unwrapSecretFromEcdhEnvelope,
  wrapItemDek,
  wrapSecretForEcdhRecipient,
  wrapVmkWithRecovery,
  type RootMandateEnvelope,
  type WebAuthnAssertionPayload,
} from "../../packages/protocol/src/index.ts";

const ORIGIN = "https://times.2-38.com";
const RP_ID = "times.2-38.com";
const testEnv = env as unknown as Env;

/** Minimal CBOR encoder for an ES256 (-7) P-256 COSE_Key map {1:2, 3:-7, -1:1, -2:x, -3:y}. */
function encodeEs256CoseKey(x: Uint8Array, y: Uint8Array): Uint8Array {
  const parts = [
    new Uint8Array([0xa5]), // map(5)
    new Uint8Array([0x01, 0x02]), // 1: 2 (EC2)
    new Uint8Array([0x03, 0x26]), // 3: -7 (ES256)
    new Uint8Array([0x20, 0x01]), // -1: 1 (P-256)
    new Uint8Array([0x21, 0x58, 0x20]), // -2: bytes(32)
    x,
    new Uint8Array([0x22, 0x58, 0x20]), // -3: bytes(32)
    y,
  ];
  const total = parts.reduce((sum, p) => sum + p.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.byteLength;
  }
  return out;
}

async function createSeededPasskeyAccount(): Promise<{
  accountId: string;
  vmk: Uint8Array;
  cookie: string;
  credentialId: string;
  signAssertion: (challenge: string, opts?: { uv?: boolean; origin?: string }) => Promise<WebAuthnAssertionPayload>;
}> {
  const accountId = crypto.randomUUID();
  const userHandle = randomBytes(32);
  const vmk = randomBytes(32);
  const recoverySeed = randomBytes(32);
  const recWrapped = await wrapVmkWithRecovery({
    vmk,
    seed: recoverySeed,
    origin: ORIGIN,
    accountId,
    recoveryVersion: 1,
    keyVersion: 1,
  });

  // Real ES256 WebAuthn keypair
  const pkPair = (await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  const pubJwk = (await crypto.subtle.exportKey("jwk", pkPair.publicKey)) as JsonWebKey;
  const coseKey = encodeEs256CoseKey(fromBase64Url(pubJwk.x!), fromBase64Url(pubJwk.y!));
  const credentialId = toBase64Url(randomBytes(32));

  const now = Date.now();
  await testEnv.DB.batch([
    testEnv.DB.prepare(
      `INSERT INTO accounts (id, user_handle, display_label, status, auth_epoch, key_version, created_at, activated_at)
       VALUES (?1, ?2, 'times-PG', 'active', 0, 1, ?3, ?3)`,
    ).bind(accountId, userHandle.buffer, now),
    testEnv.DB.prepare(
      `INSERT INTO storage_usage (account_id, used_bytes, item_count, max_bytes, max_items)
       VALUES (?1, 0, 0, ?2, ?3)`,
    ).bind(accountId, 1024 * 1024 * 10, 50),
    testEnv.DB.prepare(
      `INSERT INTO credentials (credential_id, account_id, public_key, counter, transports, backup_eligible, backup_state, device_type, label, status, created_at)
       VALUES (?1, ?2, ?3, 0, '["internal"]', 1, 1, 'multiDevice', 'Test Passkey', 'active', ?4)`,
    ).bind(credentialId, accountId, coseKey.buffer, now),
    testEnv.DB.prepare(
      `INSERT INTO recovery (account_id, recovery_version, key_version, auth_hash32, nonce, wrapped_key, created_at)
       VALUES (?1, 1, 1, ?2, ?3, ?4, ?5)`,
    ).bind(
      accountId,
      recWrapped.authHash.buffer,
      recWrapped.nonce.buffer,
      recWrapped.wrappedVmk.buffer,
      now,
    ),
  ]);

  const loginRes = await SELF.fetch(`${ORIGIN}/api/v1/auth/recovery/login`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      origin: ORIGIN,
      "x-times-request": "1",
      "cf-connecting-ip": "203.0.113.55",
    },
    body: JSON.stringify({ accountId, authToken: toBase64Url(recWrapped.authToken) }),
  });
  expect(loginRes.status).toBe(200);
  const cookie = (loginRes.headers.get("set-cookie") ?? "").split(";")[0] ?? "";

  let counter = 0;
  const rpIdHash = await sha256(new TextEncoder().encode(RP_ID));

  const signAssertion = async (
    challenge: string,
    opts?: { uv?: boolean; origin?: string },
  ): Promise<WebAuthnAssertionPayload> => {
    counter += 1;
    const clientData = JSON.stringify({
      type: "webauthn.get",
      challenge,
      origin: opts?.origin ?? ORIGIN,
      crossOrigin: false,
    });
    const clientDataBytes = new TextEncoder().encode(clientData);
    const clientDataHash = await sha256(clientDataBytes);

    const authData = new Uint8Array(37);
    authData.set(rpIdHash, 0);
    authData[32] = opts?.uv === false ? 0x01 : 0x05; // UP=1, UV=1 (or UV=0)
    new DataView(authData.buffer).setUint32(33, counter, false);

    const signedData = new Uint8Array(authData.byteLength + clientDataHash.byteLength);
    signedData.set(authData, 0);
    signedData.set(clientDataHash, authData.byteLength);

    const rawSig = new Uint8Array(
      await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pkPair.privateKey, signedData),
    );
    const derSig = p1363ToDer(rawSig);

    return {
      credentialId,
      clientDataJSON: toBase64Url(clientDataBytes),
      authenticatorData: toBase64Url(authData),
      signature: toBase64Url(derSig),
    };
  };

  return { accountId, vmk, cookie, credentialId, signAssertion };
}

describe("Passgrant v0.1 Worker integration (Delegation, DPoP, Attenuation, Step-Up 428, Kill Switch, Remote MCP)", () => {
  it("runs full delegation -> DPoP read/post -> replay defense -> offline attenuation -> Step-Up 428 -> O(1) Kill Switch", async () => {
    const owner = await createSeededPasskeyAccount();
    const rootKeys = await generateAgentKeyPair("Ed25519");
    const ecdhKeys = await generateEcdhPairingKeyPair();
    const pollSecret = randomBytes(32);
    const pollSecretHash = await sha256(pollSecret);

    // 1. Agent starts delegation request
    const startRes = await SELF.fetch(`${ORIGIN}/api/agent/delegations/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "cf-connecting-ip": "198.51.100.10",
      },
      body: JSON.stringify({
        agentName: "WorkerTestAgent",
        agentPublicKey: rootKeys.publicJwk,
        ecdhPublicKeyRaw: ecdhKeys.publicKeyRaw,
        pollSecretHash: toBase64Url(pollSecretHash),
        scopes: ["times:read", "times:post"],
        stepUpScopes: ["times:delete"],
        maxDepth: 1,
        ttlSeconds: 86400,
      }),
    });
    expect(startRes.status).toBe(201);
    const started = (await startRes.json()) as {
      delegationId: string;
      verificationCode: string;
      approvalUrl: string;
    };
    expect(started.delegationId).toMatch(/^dlg_/);
    expect(started.verificationCode).toMatch(/^[2-9A-HJ-NP-Z]{4}-[2-9A-HJ-NP-Z]{4}$/);

    // 2. Browser inspects & prepares Root Mandate
    const inspectRes = await SELF.fetch(
      `${ORIGIN}/api/v1/passgrant/delegations/${started.delegationId}`,
      { headers: { cookie: owner.cookie, "x-times-request": "1" } },
    );
    expect(inspectRes.status).toBe(200);

    const prepRes = await SELF.fetch(
      `${ORIGIN}/api/v1/passgrant/delegations/${started.delegationId}/prepare`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: owner.cookie,
          origin: ORIGIN,
          "x-times-request": "1",
        },
        body: "{}",
      },
    );
    expect(prepRes.status).toBe(200);
    const prepared = (await prepRes.json()) as {
      payload: RootMandateEnvelope["payload"];
      challenge: string;
      wrapContext: string;
      ecdhPublicKeyRaw: string;
    };

    const wrappedVmkEnvelope = await wrapSecretForEcdhRecipient({
      recipientPublicKeyRaw: prepared.ecdhPublicKeyRaw,
      plaintext: owner.vmk,
      context: prepared.wrapContext,
    });

    // Reject UV=0 assertion on Root Mandate approval!
    const uv0Assertion = await owner.signAssertion(prepared.challenge, { uv: false });
    const uv0Res = await SELF.fetch(
      `${ORIGIN}/api/v1/passgrant/delegations/${started.delegationId}/approve`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: owner.cookie,
          origin: ORIGIN,
          "x-times-request": "1",
        },
        body: JSON.stringify({
          payload: prepared.payload,
          assertion: uv0Assertion,
          wrappedVmkEnvelope,
          keyVersion: 1,
        }),
      },
    );
    expect(uv0Res.status).toBe(403);

    // Approve with real UV=1 Passkey assertion
    const uv1Assertion = await owner.signAssertion(prepared.challenge, { uv: true });
    const approveRes = await SELF.fetch(
      `${ORIGIN}/api/v1/passgrant/delegations/${started.delegationId}/approve`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: owner.cookie,
          origin: ORIGIN,
          "x-times-request": "1",
        },
        body: JSON.stringify({
          payload: prepared.payload,
          assertion: uv1Assertion,
          wrappedVmkEnvelope,
          keyVersion: 1,
        }),
      },
    );
    expect(approveRes.status).toBe(200);

    // 3. Agent polls once -> receives Root Mandate + ECDH-wrapped VMK (erased in D1 after pickup!)
    const pollRes = await SELF.fetch(`${ORIGIN}/api/agent/delegations/poll`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.10" },
      body: JSON.stringify({
        delegationId: started.delegationId,
        pollSecret: toBase64Url(pollSecret),
      }),
    });
    expect(pollRes.status).toBe(200);
    const polled = (await pollRes.json()) as {
      status: string;
      accountId: string;
      rootMandate: RootMandateEnvelope;
      wrappedVmkEnvelope: typeof wrappedVmkEnvelope;
    };
    expect(polled.status).toBe("approved");
    const unwrappedVmk = await unwrapSecretFromEcdhEnvelope({
      recipientPrivateKey: ecdhKeys.privateKey,
      envelope: polled.wrappedVmkEnvelope,
      expectedContext: prepared.wrapContext,
    });
    expect(toBase64Url(unwrappedVmk)).toBe(toBase64Url(owner.vmk));

    // Second poll fails (one-time pickup!) & D1 erased wrapped VMK
    const pollAgain = await SELF.fetch(`${ORIGIN}/api/agent/delegations/poll`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.10" },
      body: JSON.stringify({
        delegationId: started.delegationId,
        pollSecret: toBase64Url(pollSecret),
      }),
    });
    expect(pollAgain.status).toBe(409);
    const dlgRow = await testEnv.DB.prepare(
      `SELECT status, wrapped_vmk_envelope_json FROM passgrant_delegation_requests WHERE id = ?1`,
    )
      .bind(started.delegationId)
      .first<{ status: string; wrapped_vmk_envelope_json: string | null }>();
    expect(dlgRow?.status).toBe("consumed");
    expect(dlgRow?.wrapped_vmk_envelope_json).toBeNull();

    // 4. Agent posts an encrypted item + encrypted attachment via DPoP
    const rootChainHeader = encodeMandateChainHeader([polled.rootMandate]);
    const itemId = crypto.randomUUID();
    const attId = crypto.randomUUID();
    const dek = randomBytes(32);
    const ctx = { origin: ORIGIN, accountId: owner.accountId, itemId, version: 1 };
    const secretText = "AGENT_SUPER_SECRET_MEMO_999";
    const attPlain = new TextEncoder().encode("ATTACHMENT_SECRET_BYTES_123");
    const attEnc = await encryptAttachment(dek, attPlain, ctx, attId);

    const attUrl = `${ORIGIN}/api/agent/attachments/${attId}?itemId=${itemId}`;
    const attDpop = await createDpopProof({
      keyPair: rootKeys,
      method: "POST",
      url: attUrl,
      body: attEnc.ciphertext,
    });
    const attUpload = await SELF.fetch(attUrl, {
      method: "POST",
      headers: {
        "content-type": "application/octet-stream",
        "x-passgrant-mandate": rootChainHeader,
        dpop: attDpop.proof,
        "cf-connecting-ip": "198.51.100.10",
      },
      body: attEnc.ciphertext as BodyInit,
    });
    expect(attUpload.status).toBe(201);

    // Replaying exact same DPoP proof must fail with 401!
    const attReplay = await SELF.fetch(attUrl, {
      method: "POST",
      headers: {
        "content-type": "application/octet-stream",
        "x-passgrant-mandate": rootChainHeader,
        dpop: attDpop.proof,
        "cf-connecting-ip": "198.51.100.10",
      },
      body: attEnc.ciphertext as BodyInit,
    });
    expect(attReplay.status).toBe(401);

    const wrappedDek = await wrapItemDek(owner.vmk, dek, ctx);
    const encBody = await encryptItemBody(
      dek,
      {
        v: 1,
        text: secretText,
        attachments: [
          {
            attachmentId: attId,
            name: "secret-doc.txt",
            mime: "text/plain",
            plainBytes: attPlain.byteLength,
            nonce: toBase64Url(attEnc.nonce),
          },
        ],
      },
      ctx,
    );
    const postPayload = JSON.stringify({
      id: itemId,
      formatVersion: 1,
      keyVersion: 1,
      dekNonce: toBase64Url(wrappedDek.nonce),
      wrappedDek: toBase64Url(wrappedDek.wrappedDek),
      bodyNonce: toBase64Url(encBody.nonce),
      bodyCiphertext: toBase64Url(encBody.ciphertext),
      attachmentIds: [attId],
    });
    const postUrl = `${ORIGIN}/api/agent/items`;
    const postDpop = await createDpopProof({
      keyPair: rootKeys,
      method: "POST",
      url: postUrl,
      body: postPayload,
    });
    const postRes = await SELF.fetch(postUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-passgrant-mandate": rootChainHeader,
        dpop: postDpop.proof,
        "cf-connecting-ip": "198.51.100.10",
      },
      body: postPayload,
    });
    expect(postRes.status).toBe(201);

    // Verify ZERO plaintext in D1 items table
    const d1Item = await testEnv.DB.prepare(`SELECT body_ciphertext FROM items WHERE id = ?1`)
      .bind(itemId)
      .first<{ body_ciphertext: ArrayBuffer }>();
    expect(new TextDecoder("latin1").decode(new Uint8Array(d1Item!.body_ciphertext))).not.toContain(
      secretText,
    );

    // 5. Offline Monotonic Attenuation: issue read-only Sub-Mandate
    const childKeys = await generateAgentKeyPair("Ed25519");
    const subEnvelope = await issueSubMandate({
      parent: polled.rootMandate,
      parentKeyPair: rootKeys,
      childAgentPublicKey: childKeys.publicJwk,
      scopes: ["times:read"],
      stepUpScopes: [],
      maxDepth: 1,
      expiresAt: Math.floor(Date.now() / 1000) + 3600,
    });
    const childChainHeader = encodeMandateChainHeader([polled.rootMandate, subEnvelope]);

    // Child can READ
    const listUrl = `${ORIGIN}/api/agent/items?limit=10`;
    const childReadDpop = await createDpopProof({
      keyPair: childKeys,
      method: "GET",
      url: listUrl,
    });
    const childListRes = await SELF.fetch(listUrl, {
      headers: {
        "x-passgrant-mandate": childChainHeader,
        dpop: childReadDpop.proof,
      },
    });
    expect(childListRes.status).toBe(200);

    // Child CANNOT POST (403 INSUFFICIENT_SCOPE)
    const childPostDpop = await createDpopProof({
      keyPair: childKeys,
      method: "POST",
      url: postUrl,
      body: "{}",
    });
    const childPostRes = await SELF.fetch(postUrl, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-passgrant-mandate": childChainHeader,
        dpop: childPostDpop.proof,
        "cf-connecting-ip": "198.51.100.10",
      },
      body: "{}",
    });
    expect(childPostRes.status).toBe(403);

    // 6. Step-Up 428 WYSIWYS on DELETE /api/agent/items/:id
    const delUrl = `${ORIGIN}/api/agent/items/${itemId}`;
    const idk = "idk_worker_delete_001";
    const delDpop1 = await createDpopProof({
      keyPair: rootKeys,
      method: "DELETE",
      url: delUrl,
    });
    const delRes1 = await SELF.fetch(delUrl, {
      method: "DELETE",
      headers: {
        "x-passgrant-mandate": rootChainHeader,
        dpop: delDpop1.proof,
        "idempotency-key": idk,
      },
    });
    expect(delRes1.status).toBe(428);
    const apr = (await delRes1.json()) as {
      error: string;
      approvalId: string;
      verificationCode: string;
      actionDigest: string;
      summary: { title: string; risk: string };
      idempotencyKey: string;
    };
    expect(apr.error).toBe("approval_required");
    expect(apr.idempotencyKey).toBe(idk);

    // Verify actionDigest matches normative formula
    const recomputedDigest = await computeActionDigest({
      rpId: RP_ID,
      method: "DELETE",
      path: `/api/agent/items/${itemId}`,
      bodyHash: "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU",
      summary: apr.summary,
      agentJkt: rootKeys.jkt,
      rootMandateId: polled.rootMandate.payload.rootMandateId,
      idempotencyKey: idk,
    });
    expect(apr.actionDigest).toBe(recomputedDigest);

    // Child key MUST NOT be able to poll root's approval status
    const statusUrl = `${ORIGIN}/api/agent/approvals/${apr.approvalId}/status`;
    const childPollDpop = await createDpopProof({
      keyPair: childKeys,
      method: "GET",
      url: statusUrl,
    });
    const childStatusRes = await SELF.fetch(statusUrl, {
      headers: {
        "x-passgrant-mandate": childChainHeader,
        dpop: childPollDpop.proof,
      },
    });
    expect(childStatusRes.status).toBe(404);

    // Browser approves Step-Up with real UV=1 Passkey signature over actionDigest
    const stepUpAssertion = await owner.signAssertion(apr.actionDigest, { uv: true });
    const decideRes = await SELF.fetch(
      `${ORIGIN}/api/v1/passgrant/approvals/${apr.approvalId}/decide`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: owner.cookie,
          origin: ORIGIN,
          "x-times-request": "1",
        },
        body: JSON.stringify({ decision: "approve", assertion: stepUpAssertion }),
      },
    );
    expect(decideRes.status).toBe(200);

    // Root agent polls approval status -> obtains one-time approvalProof
    const pollStatusDpop = await createDpopProof({
      keyPair: rootKeys,
      method: "GET",
      url: statusUrl,
    });
    const statusRes = await SELF.fetch(statusUrl, {
      headers: {
        "x-passgrant-mandate": rootChainHeader,
        dpop: pollStatusDpop.proof,
      },
    });
    expect(statusRes.status).toBe(200);
    const statusJson = (await statusRes.json()) as { status: string; approvalProof: string };
    expect(statusJson.status).toBe("approved");
    expect(statusJson.approvalProof).toMatch(/^apf_/);

    // Using Approval-Proof with wrong Idempotency-Key MUST fail (403)
    const wrongIdkDpop = await createDpopProof({
      keyPair: rootKeys,
      method: "DELETE",
      url: delUrl,
    });
    const wrongIdkRes = await SELF.fetch(delUrl, {
      method: "DELETE",
      headers: {
        "x-passgrant-mandate": rootChainHeader,
        dpop: wrongIdkDpop.proof,
        "approval-proof": statusJson.approvalProof,
        "idempotency-key": "idk_wrong_key_999",
      },
    });
    expect(wrongIdkRes.status).toBe(403);

    // Replaying exact DELETE with Approval-Proof + matching Idempotency-Key succeeds (200)
    const delDpop2 = await createDpopProof({
      keyPair: rootKeys,
      method: "DELETE",
      url: delUrl,
    });
    const delRes2 = await SELF.fetch(delUrl, {
      method: "DELETE",
      headers: {
        "x-passgrant-mandate": rootChainHeader,
        dpop: delDpop2.proof,
        "approval-proof": statusJson.approvalProof,
        "idempotency-key": idk,
      },
    });
    expect(delRes2.status).toBe(200);

    // Reusing the exact same Approval-Proof a second time MUST fail (403 one-time consumption)
    const delDpop3 = await createDpopProof({
      keyPair: rootKeys,
      method: "DELETE",
      url: delUrl,
    });
    const delRes3 = await SELF.fetch(delUrl, {
      method: "DELETE",
      headers: {
        "x-passgrant-mandate": rootChainHeader,
        dpop: delDpop3.proof,
        "approval-proof": statusJson.approvalProof,
        "idempotency-key": idk,
      },
    });
    expect(delRes3.status).toBe(403);

    // 7. 1-Tap O(1) Root Kill Switch immediately invalidates BOTH Root and offline Sub-Mandate!
    const revokeRes = await SELF.fetch(
      `${ORIGIN}/api/v1/passgrant/mandates/${polled.rootMandate.payload.rootMandateId}/revoke`,
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          cookie: owner.cookie,
          origin: ORIGIN,
          "x-times-request": "1",
        },
        body: "{}",
      },
    );
    expect(revokeRes.status).toBe(200);

    const rootAfterRevokeDpop = await createDpopProof({
      keyPair: rootKeys,
      method: "GET",
      url: listUrl,
    });
    const rootAfterRevoke = await SELF.fetch(listUrl, {
      headers: {
        "x-passgrant-mandate": rootChainHeader,
        dpop: rootAfterRevokeDpop.proof,
      },
    });
    expect(rootAfterRevoke.status).toBe(401);

    const childAfterRevokeDpop = await createDpopProof({
      keyPair: childKeys,
      method: "GET",
      url: listUrl,
    });
    const childAfterRevoke = await SELF.fetch(listUrl, {
      headers: {
        "x-passgrant-mandate": childChainHeader,
        dpop: childAfterRevokeDpop.proof,
      },
    });
    expect(childAfterRevoke.status).toBe(401);
  });

  it("serves read-only SEP-2640 /mcp, /.well-known/mcp.json, and /SKILL.md with strict security headers", async () => {
    const wellKnown = await SELF.fetch(`${ORIGIN}/.well-known/mcp.json`);
    expect(wellKnown.status).toBe(200);
    expect(wellKnown.headers.get("cache-control")).toBe("no-store, no-transform");
    expect(wellKnown.headers.get("content-security-policy")).toContain("default-src 'none'");
    const wkJson = (await wellKnown.json()) as { name: string; endpoint: string; skillUrl: string };
    expect(wkJson.name).toBe("times-mcp");
    expect(wkJson.endpoint).toBe(`${ORIGIN}/mcp`);
    expect(wkJson.skillUrl).toBe(`${ORIGIN}/SKILL.md`);

    const getMcp = await SELF.fetch(`${ORIGIN}/mcp`);
    expect(getMcp.status).toBe(405);

    const rpc = async (id: number, method: string, params: Record<string, unknown> = {}) => {
      const res = await SELF.fetch(`${ORIGIN}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
      });
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store, no-transform");
      return (await res.json()) as Record<string, unknown>;
    };

    const init = await rpc(1, "initialize");
    expect((init.result as { serverInfo: { name: string } }).serverInfo.name).toBe("times-mcp");

    const info = await rpc(2, "tools/call", { name: "get_service_info", arguments: {} });
    const infoText = JSON.parse(
      (info.result as { content: Array<{ text: string }> }).content[0]!.text,
    );
    expect(infoText.service).toBe("times");
    expect(infoText.features).toContain("passgrant-v0.1-delegation");

    const spec = await rpc(3, "tools/call", { name: "get_protocol_spec", arguments: {} });
    const specText = JSON.parse(
      (spec.result as { content: Array<{ text: string }> }).content[0]!.text,
    );
    expect(specText.passgrant.version).toBe("0.1");

    const skillsList = await rpc(4, "skills/list");
    expect((skillsList.result as { skills: Array<{ name: string }> }).skills[0]?.name).toBe(
      "times",
    );

    const skillGet = await rpc(5, "skills/get", { name: "times" });
    const skillContent = (skillGet.result as { skill: { content: string } }).skill.content;
    expect(skillContent).toContain("times-mcp");

    const resRead = await rpc(6, "resources/read", { uri: "skill://times/SKILL.md" });
    expect(
      (resRead.result as { contents: Array<{ text: string }> }).contents[0]?.text,
    ).toBe(skillContent);
  });
});
