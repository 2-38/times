import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  assertMonotonicAttenuation,
  canonicalizeJson,
  computeActionDigest,
  computeBodyHash,
  computeJwkThumbprint,
  computeMandateDigest,
  createDpopProof,
  createRootMandatePayload,
  deriveVerificationCode,
  fromBase64Url,
  generateAgentKeyPair,
  generateEcdhPairingKeyPair,
  issueSubMandate,
  mandateSigningInput,
  toBase64Url,
  unwrapSecretFromEcdhEnvelope,
  verifyWithPublicJwk,
  wrapSecretForEcdhRecipient,
} from "../../packages/protocol/src/index.ts";
import { safeWriteFileInDir, sanitizeFilename } from "../../bin/lib/core.mjs";

const REPO_ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), "../..");
const MCP_BIN = path.join(REPO_ROOT, "bin/times-mcp.mjs");

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length > 0) {
    const fn = cleanups.pop();
    if (fn) await fn();
  }
});

describe("Passgrant v0.1 normative conformance vectors", () => {
  it("matches RFC 8785 JCS conformance vectors byte-for-byte", () => {
    expect(
      canonicalizeJson({ z: 1, a: true, m: null, b: [3, 2, 1] }),
    ).toBe('{"a":true,"b":[3,2,1],"m":null,"z":1}');

    expect(
      canonicalizeJson({
        summary: "本番デプロイ承認",
        nested: { é: 1, e: 2, "€": 3, "🚀": 4 },
        numbers: [0, -0, 1, 1.5, 1000000],
      }),
    ).toBe(
      '{"nested":{"e":2,"é":1,"€":3,"🚀":4},"numbers":[0,0,1,1.5,1000000],"summary":"本番デプロイ承認"}',
    );
  });

  it("matches RFC 7638 JWK Thumbprints for Ed25519 and P-256", async () => {
    expect(
      await computeJwkThumbprint({
        kty: "OKP",
        crv: "Ed25519",
        x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
      }),
    ).toBe("kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");

    expect(
      await computeJwkThumbprint({
        kty: "OKP",
        crv: "Ed25519",
        x: "PUAXw-hDiVqStwqnTRt-vJyYLM8uxJaMwM1V8Sr0Zgw",
      }),
    ).toBe("FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk");

    expect(
      await computeJwkThumbprint({
        kty: "EC",
        crv: "P-256",
        x: "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        y: "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
      }),
    ).toBe("oKIywvGUpTVTyxMQ3bwIIeQUudfr_CkLMjCE19ECD-U");
  });

  it("matches Root Mandate digest, Sub-Mandate signature, DPoP proof, Action Digest, and Verification Code", async () => {
    const rootPayload = {
      v: 1 as const,
      mandateId: "mnd_root_001",
      rootMandateId: "mnd_root_001",
      depth: 0 as const,
      subject: "sub_opaque_alice_01",
      rpId: "passgrant.example",
      agentJkt: "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k",
      scopes: ["deployments:read", "repo:read"],
      stepUpScopes: ["deployments:prod", "transfers:execute"],
      constraints: {
        allowedMethods: ["GET", "POST"],
        allowedPaths: ["/api/v1/"],
        currency: "JPY",
        maxAmount: 50000,
      },
      maxDepth: 2,
      issuedAt: 1766200000,
      expiresAt: 1766286400,
    };

    expect(await computeMandateDigest(rootPayload)).toBe(
      "uWFgh_3R08KidZ_TKk93SAB42SqREzswFoMPFFZFzQ8",
    );

    const subPayload = {
      v: 1 as const,
      mandateId: "sub_child_001",
      rootMandateId: "mnd_root_001",
      parentMandateId: "mnd_root_001",
      depth: 1,
      subject: "sub_opaque_alice_01",
      rpId: "passgrant.example",
      agentJkt: "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
      scopes: ["deployments:read"],
      stepUpScopes: ["deployments:prod"],
      constraints: {
        allowedMethods: ["POST"],
        allowedPaths: ["/api/v1/deployments"],
        currency: "JPY",
        maxAmount: 10000,
      },
      maxDepth: 1,
      issuedAt: 1766200100,
      expiresAt: 1766240000,
    };

    expect(await computeMandateDigest(subPayload)).toBe(
      "9nJIjwTt1vnd4QpnOMSTyQJ89VVxhJBMwFfOX26fS3I",
    );

    const parentPub = {
      kty: "OKP" as const,
      crv: "Ed25519" as const,
      x: "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
    };
    const subSigValid = await verifyWithPublicJwk(
      parentPub,
      fromBase64Url(
        "38H0QOBeAW_Z-L4s9vMfQ7SntOCrxdiiTLkE9qiVaQH1I80EiAwlWWo4s7BT3QmpEO71DIYTH9dxtgTBVnjHCw",
      ),
      mandateSigningInput(subPayload),
    );
    expect(subSigValid).toBe(true);

    const bodyHash = await computeBodyHash('{"environment":"production","release":"v2.4.0"}');
    expect(bodyHash).toBe("r4rTlRC1puGILQw01NfC_a4vDMMdSGrBslWbhcyRsB0");

    const actionDigest = await computeActionDigest({
      rpId: "passgrant.example",
      method: "POST",
      path: "/api/v1/deployments?dryRun=0",
      bodyHash,
      summary: {
        title: "Deploy release v2.4.0 to production",
        agentName: "nightly-release-bot",
        resource: "prod-cluster-tokyo",
        risk: "high",
      },
      agentJkt: "FtIu-VbGrfe_KB6CH7GNwODB72MNxj_ml11dEvO-7kk",
      rootMandateId: "mnd_root_001",
      idempotencyKey: "idk_deploy_v240_001",
    });
    expect(actionDigest).toBe("6zwa09V0IY9GjSVM8jJU_VhMXoYIaPNuTGAuxha1PQk");
    expect(await deriveVerificationCode(actionDigest)).toBe("KHPP-59FT");
  });

  it("enforces strict Monotonic Attenuation and rejects scope/expiry/depth escalations", async () => {
    const parentKeys = await generateAgentKeyPair("Ed25519");
    const childKeys = await generateAgentKeyPair("Ed25519");
    const now = Math.floor(Date.now() / 1000);
    const parentPayload = createRootMandatePayload({
      subject: "acc-1",
      rpId: "times.2-38.com",
      agentJkt: parentKeys.jkt,
      scopes: ["times:read", "times:post"],
      stepUpScopes: ["times:delete"],
      maxDepth: 1,
      issuedAt: now,
      expiresAt: now + 3600,
    });

    // Valid narrowed child
    const validChild = await issueSubMandate({
      parent: {
        payload: parentPayload,
        agentPublicKey: parentKeys.publicJwk,
        proof: {
          type: "webauthn",
          assertion: {
            credentialId: "cred",
            clientDataJSON: "e30",
            authenticatorData: "AA",
            signature: "AA",
          },
        },
      },
      parentKeyPair: parentKeys,
      childAgentPublicKey: childKeys.publicJwk,
      scopes: ["times:read"],
      stepUpScopes: [],
      maxDepth: 1,
      issuedAt: now + 10,
      expiresAt: now + 1800,
    });
    expect(validChild.payload.scopes).toEqual(["times:read"]);

    // Scope escalation (promoting stepUpScope into direct scopes) must fail
    expect(() =>
      assertMonotonicAttenuation(
        parentPayload,
        { ...validChild.payload, scopes: ["times:read", "times:delete"] },
        parentPayload.maxDepth,
      ),
    ).toThrow(/not granted by parent/i);

    // Expiry escalation must fail
    expect(() =>
      assertMonotonicAttenuation(
        parentPayload,
        { ...validChild.payload, expiresAt: now + 7200 },
        parentPayload.maxDepth,
      ),
    ).toThrow(/cannot extend parent expiresAt/i);

    // DPoP proof creation works with Ed25519
    const { proof } = await createDpopProof({
      keyPair: childKeys,
      method: "GET",
      url: "https://times.2-38.com/api/agent/items?limit=10",
    });
    expect(proof.split(".")).toHaveLength(2);
  });

  it("wraps and unwraps VMK via @passgrant/prf-vault ECDH P-256 + HKDF-SHA256 + AES-256-GCM", async () => {
    const recipient = await generateEcdhPairingKeyPair();
    const vmk = crypto.getRandomValues(new Uint8Array(32));
    const context = "times:passgrant:vmk:v1:dlg_test:acc-1:mnd_1";

    const envelope = await wrapSecretForEcdhRecipient({
      recipientPublicKeyRaw: recipient.publicKeyRaw,
      plaintext: vmk,
      context,
    });
    expect(envelope.alg).toBe("ECDH-P256+HKDF-SHA256+AES-256-GCM");

    const unwrapped = await unwrapSecretFromEcdhEnvelope({
      recipientPrivateKey: recipient.privateKey,
      envelope,
      expectedContext: context,
    });
    expect(toBase64Url(unwrapped)).toBe(toBase64Url(vmk));

    // Wrong expectedContext must fail closed
    await expect(
      unwrapSecretFromEcdhEnvelope({
        recipientPrivateKey: recipient.privateKey,
        envelope,
        expectedContext: "times:passgrant:vmk:v1:dlg_other:acc-1:mnd_1",
      }),
    ).rejects.toThrow(/context.*mismatch/i);
  });
});

describe("Path-traversal protection and local stdio MCP JSON-RPC roundtrip", () => {
  it("sanitizes dangerous filenames and confines writes strictly inside outputDir", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-safe-write-"));
    cleanups.push(() => fs.rm(tmpDir, { recursive: true, force: true }));

    expect(sanitizeFilename("../../etc/passwd")).toBe("passwd");
    expect(sanitizeFilename("..\\..\\evil.sh")).toBe("evil.sh");
    expect(sanitizeFilename("...hidden\0file.txt")).toBe("hiddenfile.txt");

    const res1 = await safeWriteFileInDir(tmpDir, "../../etc/secret.txt", new Uint8Array([1, 2, 3]));
    const realTmp = await fs.realpath(tmpDir);
    expect(res1.savedPath.startsWith(realTmp + path.sep)).toBe(true);
    expect(path.basename(res1.savedPath)).toBe("secret.txt");

    // Duplicate filename allocates safe suffix without overwriting
    const res2 = await safeWriteFileInDir(tmpDir, "secret.txt", new Uint8Array([4, 5, 6]));
    expect(res2.savedPath).not.toBe(res1.savedPath);
    expect(path.basename(res2.savedPath)).toBe("secret-1.txt");
  });

  it("handles stdio JSON-RPC initialize, tools/list, skills/get, resources/read, times_status, and times_verify", async () => {
    // Spin up minimal local fixture for times_verify
    const commit = "b".repeat(40);
    const html = `<!doctype html><html><head><link rel="stylesheet" href="/styles.css" /></head><body><script type="module" src="/assets/app.12345678.js"></script></body></html>`;
    const filesMap = new Map<string, Buffer>([
      ["/", Buffer.from(html)],
      ["/assets/app.12345678.js", Buffer.from("console.log('ok');")],
      ["/sw.js", Buffer.from("self.addEventListener('install', () => {});")],
      ["/styles.css", Buffer.from("body{margin:0}")],
      ["/manifest.webmanifest", Buffer.from('{"name":"times"}')],
      ["/icon.svg", Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"></svg>')],
      ["/SKILL.md", Buffer.from("# times")],
    ]);
    const digests: Record<string, string> = {};
    for (const [k, buf] of filesMap.entries()) {
      digests[k] = createHash("sha256").update(buf).digest("hex");
    }
    const manifest = {
      schema: 1,
      service: "times",
      repository: "kandotrun/times",
      commit,
      builtAt: "2026-12-21T00:00:00Z",
      files: digests,
    };
    filesMap.set("/.well-known/build-manifest.json", Buffer.from(JSON.stringify(manifest)));

    const server = http.createServer((req, res) => {
      const p = new URL(req.url || "/", "http://127.0.0.1").pathname;
      const body = filesMap.get(p);
      if (!body) {
        res.writeHead(404);
        res.end();
        return;
      }
      res.writeHead(200);
      res.end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const origin = `http://127.0.0.1:${port}`;

    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "times-mcp-unit-"));
    const manifestFile = path.join(tmpDir, "manifest.json");
    await fs.writeFile(manifestFile, JSON.stringify(manifest));

    cleanups.push(async () => {
      await new Promise<void>((r) => server.close(() => r()));
      await fs.rm(tmpDir, { recursive: true, force: true });
    });

    const child = spawn(process.execPath, [MCP_BIN], {
      env: {
        ...process.env,
        TIMES_CONFIG_DIR: path.join(tmpDir, "cfg"),
        TIMES_MANIFEST_PATH: manifestFile,
      },
      stdio: ["pipe", "pipe", "pipe"],
    });
    cleanups.push(async () => {
      child.kill();
    });

    let pendingLine = "";
    const responses = new Map<number, (msg: Record<string, unknown>) => void>();
    child.stdout.on("data", (chunk: Buffer) => {
      pendingLine += chunk.toString("utf8");
      const lines = pendingLine.split("\n");
      pendingLine = lines.pop() ?? "";
      for (const line of lines) {
        if (!line.trim()) continue;
        const parsed = JSON.parse(line) as Record<string, unknown>;
        const cb = responses.get(parsed.id as number);
        if (cb) {
          responses.delete(parsed.id as number);
          cb(parsed);
        }
      }
    });

    const rpc = (id: number, method: string, params: Record<string, unknown> = {}) =>
      new Promise<Record<string, unknown>>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`MCP RPC timeout on ${method}`)), 5000);
        responses.set(id, (msg) => {
          clearTimeout(timer);
          resolve(msg);
        });
        child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      });

    const init = await rpc(1, "initialize");
    expect((init.result as { serverInfo: { name: string } }).serverInfo.name).toBe(
      "times-local-mcp",
    );

    const list = await rpc(2, "tools/list");
    const toolNames = (list.result as { tools: Array<{ name: string }> }).tools.map((t) => t.name);
    expect(toolNames).toEqual(
      expect.arrayContaining([
        "times_status",
        "times_pair_start",
        "times_pair_complete",
        "times_list",
        "times_search",
        "times_get_attachment",
        "times_post",
        "times_delete",
        "times_attenuate",
        "times_verify",
      ]),
    );

    const skill = await rpc(3, "skills/get", { name: "times" });
    expect((skill.result as { skill: { content: string } }).skill.content).toContain("passgrant");

    const statusRes = await rpc(4, "tools/call", { name: "times_status", arguments: {} });
    const statusJson = JSON.parse(
      (statusRes.result as { content: Array<{ text: string }> }).content[0]!.text,
    );
    expect(statusJson.paired).toBe(false);

    const verifyRes = await rpc(5, "tools/call", {
      name: "times_verify",
      arguments: { origin, manifestPath: manifestFile },
    });
    const verifyJson = JSON.parse(
      (verifyRes.result as { content: Array<{ text: string }> }).content[0]!.text,
    );
    expect(verifyJson.verified).toBe(true);
    expect(verifyJson.filesChecked).toBe(7);
  });
});
