import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

import {
  BlockedError,
  Blocklist,
  InMemoryStorage,
  MemoryService,
  StorageAppendExecutor,
  isLikelyPaymentCard,
  luhnCheck,
  parseFile,
  renderFile,
  sha256Hex,
  verifyMyNumberCheckDigit,
  type CtxbaseConfig,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";

const execFileAsync = promisify(execFile);
const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "test-oauth-secret";

const bl = new Blocklist();

test("blocks dummy credential formats and Japanese phone numbers", () => {
  assert.equal(bl.check("key is sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"), "OpenAI形式APIキー");
  assert.equal(bl.check("-----BEGIN PRIVATE KEY-----"), "秘密鍵ヘッダ");
  assert.equal(bl.check("-----BEGIN OPENSSH PRIVATE KEY-----"), "秘密鍵ヘッダ");
  assert.equal(bl.check("AKIAIOSFODNN7EXAMPLE を使った"), "AWSアクセスキー");
  assert.equal(bl.check("token ghp_abcdefghijklmnopqrstuvwxyz0123456789abcd"), "GitHubトークン");
  assert.equal(bl.check("token github_pat_abcdefghijklmnopqrstuvwxyz012345"), "GitHubトークン");
  assert.equal(bl.check("slack xoxb-1234567890-abcdefghij"), "Slackトークン");
  const dummyGoogleApiKey = ["AIza", "Sy", "Dummy_Key-0123456789", "aaaaaaaaaaaaa"].join("");
  const dummyJwt = [
    ["eyJ", "hbGciOiJIUzI1NiJ9"].join(""),
    ["eyJ", "zdWIiOiIxMjM0NTY3ODkwIn0"].join(""),
    "dummySignature12345",
  ].join(".");
  assert.equal(bl.check(`google ${dummyGoogleApiKey}`), "Google APIキー");
  assert.equal(bl.check(`jwt ${dummyJwt}`), "JWT");
  assert.equal(bl.check("連絡先は 090-1234-5678 です"), "日本の電話番号");
  assert.equal(bl.check("携帯 08012345678"), "日本の電話番号");
});

test("credit card detection uses Luhn + IIN: blocks valid cards and ignores invalid 13-19 digit numbers", () => {
  // Valid Luhn + payment card IINs (space-separated, hyphenated, contiguous)
  assert.equal(luhnCheck("4242424242424242"), true);
  assert.equal(isLikelyPaymentCard("4242424242424242"), true);
  assert.equal(bl.check("カード番号 4242 4242 4242 4242"), "クレジットカード番号");
  assert.equal(bl.check("カード番号 4242-4242-4242-4242"), "クレジットカード番号");
  assert.equal(bl.check("2026-12-10 4242 4242 4242 4242"), "クレジットカード番号");
  assert.equal(bl.check("2026-12-10 4242-4242-4242-4242"), "クレジットカード番号");
  assert.equal(bl.check("Amex 378282246310005"), "クレジットカード番号");
  assert.equal(bl.check("MC 5500 0000 0000 0004"), "クレジットカード番号");
  assert.equal(bl.check("JCB 3530111333300000"), "クレジットカード番号");

  // Invalid Luhn 13-19 digit numbers must NOT be flagged
  assert.equal(luhnCheck("4242424242424243"), false);
  assert.equal(bl.check("番号 4242 4242 4242 4243"), null);
  assert.equal(bl.check("番号 5500000000000005"), null);
  assert.equal(bl.check("番号 378282246310006"), null);
  assert.equal(bl.check("ID 1234567890123456"), null);
  assert.equal(bl.check("ゼロ埋め 0000000000000000"), null);
});

test("regression: Unix millisecond timestamps, ISBN-13, 12-digit normal IDs, and long digit strings are not false positives", () => {
  // Unix ms timestamps (including one that happens to pass Luhn: 1733820000003)
  assert.equal(luhnCheck("1733820000003"), true);
  assert.equal(bl.check("createdAt=1733820000000"), null);
  assert.equal(bl.check("timestamp 1765353600000 ms"), null);
  assert.equal(bl.check("luhn-passing timestamp 1733820000003"), null);

  // ISBN-13 (both hyphenated and plain, including a Luhn-passing 978 number)
  assert.equal(luhnCheck("9784003101011"), true);
  assert.equal(bl.check("書籍 ISBN 978-4-00-310101-8"), null);
  assert.equal(bl.check("ISBN-13: 9784003101018"), null);
  assert.equal(bl.check("ISBN-13: 978-0-306-40615-7"), null);
  assert.equal(bl.check("ISBN-13 Luhn coincidence 978-4-00-310101-1"), null);

  // Ordinary 12-digit IDs (do not pass My Number check digit)
  assert.equal(verifyMyNumberCheckDigit("123456789012"), false);
  assert.equal(bl.check("注文番号 123456789012"), null);
  assert.equal(bl.check("アカウントID 1234 5678 9012"), null);
  assert.equal(bl.check("日時ID 202612101530"), null);
  assert.equal(bl.check("ダミーゼロ 000000000000"), null);

  // Valid statutory My Number check digit IS caught
  assert.equal(verifyMyNumberCheckDigit("123456789018"), true);
  assert.equal(bl.check("個人番号 1234 5678 9018"), "マイナンバー形式");
  assert.equal(bl.check("個人番号 123456789018"), "マイナンバー形式");

  // Long digit strings (20+ digits) and adversarial symbol/digit runs
  assert.equal(bl.check("長い数字列 42424242424242421234567890"), null);
  const t0 = Date.now();
  assert.equal(bl.check("9".repeat(20_000)), null);
  assert.equal(bl.check("4 ".repeat(5_000)), null);
  assert.equal(bl.check("4242 ".repeat(3_000)), null);
  assert.equal(bl.check("-".repeat(20_000)), null);
  assert.ok(Date.now() - t0 < 500, "blocklist must remain linear-time on long digit/symbol strings");
});

test("passes ordinary memory text and matches literal phrases verbatim without regex interpretation", () => {
  assert.equal(bl.check("むぎちゃんはティラミスが好き"), null);
  assert.equal(bl.check("会議は2026-12-10 15:00、年収の希望は936万円"), null);

  const custom = new Blocklist(["Project X", "a+b*(c)"]);
  assert.equal(custom.check("Project X の件"), "カスタム禁止ワード");
  assert.equal(custom.check("Project  X の件"), null);
  assert.equal(custom.check("式 a+b*(c) を含む"), "カスタム禁止ワード");
  assert.equal(custom.check("aaaaabccc"), null);
  assert.equal(custom.check("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"), "OpenAI形式APIキー");
});

test("legacy v1 extraBlockPatterns are preserved in storage but NEVER executed as RegExp", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex("owner-token");
  const aliceHash = await sha256Hex("alice-token");
  const legacyV1Config = {
    agents: [
      { id: "alice", authKind: "bearer", tokenSha256: aliceHash, read: ["shared"], write: ["shared"] },
    ],
    knownSections: ["shared", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockPatterns: [{ label: "旧正規表現", pattern: "LEGACY-[0-9]{4}" }],
    extraBlockLiterals: ["LIT-SECRET"],
  };
  await storage.put("_system/config.json", JSON.stringify(legacyV1Config));
  await storage.put("spaces/shared.md", renderFile("# shared", []));

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  // Blocktest must NOT execute legacy regex, but MUST still enforce literal phrases
  const btRegex = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: { authorization: "Bearer owner-token", "content-type": "application/json" },
      body: JSON.stringify({ text: "コード LEGACY-1234 です" }),
    }),
  );
  assert.equal(btRegex.status, 200);
  assert.equal(((await btRegex.json()) as any).matched, null);

  const btLit = await worker.fetch(
    new Request(`${ORIGIN}/setup/blocktest`, {
      method: "POST",
      headers: { authorization: "Bearer owner-token", "content-type": "application/json" },
      body: JSON.stringify({ text: "LIT-SECRET を含む" }),
    }),
  );
  assert.equal(btLit.status, 200);
  assert.equal(((await btLit.json()) as any).matched, "カスタム禁止ワード");

  // MemoryService.remember must NOT execute legacy regex either, and stored config stays untouched
  const combined = await provider.get();
  const service = new MemoryService(storage, combined, new StorageAppendExecutor(storage, combined.archive));
  const rem = await service.remember({ id: "alice", role: "agent" }, "shared", "コード LEGACY-1234 です");
  assert.equal(rem.section, "shared");
  await assert.rejects(
    () => service.remember({ id: "alice", role: "agent" }, "shared", "LIT-SECRET は禁止"),
    BlockedError,
  );
  const storedAfter = JSON.parse((await storage.get("_system/config.json")) as string);
  assert.equal(storedAfter.extraBlockPatterns.length, 1);
  assert.equal(storedAfter.extraBlockPatterns[0].pattern, "LEGACY-[0-9]{4}");
});

async function makeWorkerForOverrideTests(): Promise<{
  storage: InMemoryStorage;
  worker: WorkerHandle;
}> {
  const storage = new InMemoryStorage();
  await storage.put("spaces/shared.md", renderFile("# shared\n\n初期まとめ", []));
  const config: CtxbaseConfig = {
    ownerTokenSha256: await sha256Hex("owner-token"),
    agents: [
      {
        id: "alice",
        tokenSha256: await sha256Hex("alice-token"),
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: ["社外秘コード99"],
  };
  const worker = createWorker({ storage, config, oauthSecret: OAUTH_SECRET });
  return { storage, worker };
}

test("blocklist enforcement across remember (no override), direct header (override + CAS), and proposals (override on approve)", async () => {
  const { storage, worker } = await makeWorkerForOverrideTests();
  const ownerHeaders = {
    authorization: "Bearer owner-token",
    "content-type": "application/json",
  };
  const secretValue = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789";

  // 1. MCP remember has ZERO override even if allowBlockedOverride: true is passed
  const remBlocked = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: { authorization: "Bearer alice-token", "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: {
          name: "remember",
          arguments: {
            section: "shared",
            text: `キー ${secretValue}`,
            allowBlockedOverride: true,
          },
        },
      }),
    }),
  );
  assert.equal(remBlocked.status, 200);
  const remJson = (await remBlocked.json()) as any;
  assert.equal(remJson.result.isError, true);
  const remText = remJson.result.content[0].text as string;
  assert.ok(remText.includes("[blocked_content]"));
  assert.ok(remText.includes("OpenAI形式APIキー"));
  assert.ok(!remText.includes(secretValue), "matched secret text must never be echoed");

  // Seed one clean entry for proposal tests later
  const remClean = await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: { authorization: "Bearer alice-token", "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "remember", arguments: { section: "shared", text: "通常のメモ記録" } },
      }),
    }),
  );
  assert.equal(((await remClean.json()) as any).result.isError, false);

  // 2. Direct header update: blocked without allowBlockedOverride, shows label only, never echoes matched string
  const initialHeader = parseFile((await storage.get("spaces/shared.md")) as string).header;
  const initialSha = await sha256Hex(initialHeader);
  const falsePositiveHeader = "# shared\n\n担当ID: 1234 5678 9018";

  const hdrBlocked = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        header: falsePositiveHeader,
        expectedHeaderSha256: initialSha,
      }),
    }),
  );
  assert.equal(hdrBlocked.status, 400);
  const hdrBlockedText = await hdrBlocked.text();
  assert.ok(!hdrBlockedText.includes("1234 5678 9018"), "matched text must not be echoed");
  const hdrBlockedJson = JSON.parse(hdrBlockedText) as any;
  assert.equal(hdrBlockedJson.error, "blocked_content");
  assert.equal(hdrBlockedJson.label, "マイナンバー形式");
  assert.equal(hdrBlockedJson.canOverride, true);
  assert.ok(typeof hdrBlockedJson.requestId === "string" && hdrBlockedJson.requestId.length > 0);

  // Even with allowBlockedOverride: true, missing or stale expectedHeaderSha256 MUST still fail (Stage 4 invariant)
  const hdrOverrideStale = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        header: falsePositiveHeader,
        expectedHeaderSha256: "0".repeat(64),
        allowBlockedOverride: true,
      }),
    }),
  );
  assert.equal(hdrOverrideStale.status, 409);

  // Reserved structures are NEVER overridable even with allowBlockedOverride: true
  const hdrReservedOverride = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        header: "# shared\n\n<!-- ctxbase:entry=ent_fake -->",
        expectedHeaderSha256: initialSha,
        allowBlockedOverride: true,
      }),
    }),
  );
  assert.equal(hdrReservedOverride.status, 400);
  assert.equal(((await hdrReservedOverride.json()) as any).error, "reserved_memory_structure");

  // With valid expectedHeaderSha256 + allowBlockedOverride: true -> succeeds!
  const hdrOverrideOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        header: falsePositiveHeader,
        expectedHeaderSha256: initialSha,
        allowBlockedOverride: true,
      }),
    }),
  );
  assert.equal(hdrOverrideOk.status, 200);
  assert.equal(parseFile((await storage.get("spaces/shared.md")) as string).header, falsePositiveHeader);

  // 3. Proposal save blocks blocked content (no override on draft save)
  await worker.fetch(
    new Request(`${ORIGIN}/mcp/alice`, {
      method: "POST",
      headers: { authorization: "Bearer alice-token", "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: { name: "remember", arguments: { section: "shared", text: "まとめ案テスト用メモ" } },
      }),
    }),
  );
  const pv1 = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/preview`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({ section: "shared" }),
    }),
  );
  assert.equal(pv1.status, 200);
  const snapshotId1 = ((await pv1.json()) as any).snapshotId as string;

  const badPropSave = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        snapshotId: snapshotId1,
        proposedHeader: `# shared\n\n${secretValue}`,
        summary: "秘密入り下書き",
      }),
    }),
  );
  assert.equal(badPropSave.status, 400);
  const badPropSaveText = await badPropSave.text();
  assert.ok(!badPropSaveText.includes(secretValue));
  const badPropSaveJson = JSON.parse(badPropSaveText) as any;
  assert.equal(badPropSaveJson.error, "blocked_content");
  assert.equal(badPropSaveJson.label, "OpenAI形式APIキー");
  assert.equal(badPropSaveJson.canOverride, undefined);

  // Save a clean proposal, then approve with edited header containing a blocked literal
  const cleanPropSave = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        snapshotId: snapshotId1,
        proposedHeader: "# shared\n\nクリーンなまとめ案",
        summary: "クリーン案",
      }),
    }),
  );
  assert.equal(cleanPropSave.status, 200);
  const proposalId = ((await cleanPropSave.json()) as any).proposal.id as string;

  const approveBlocked = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/approve`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        proposalId,
        header: "# shared\n\n社内用語 社外秘コード99 の注記",
      }),
    }),
  );
  assert.equal(approveBlocked.status, 400);
  const approveBlockedText = await approveBlocked.text();
  assert.ok(!approveBlockedText.includes("社外秘コード99"));
  const approveBlockedJson = JSON.parse(approveBlockedText) as any;
  assert.equal(approveBlockedJson.error, "blocked_content");
  assert.equal(approveBlockedJson.label, "カスタム禁止ワード");
  assert.equal(approveBlockedJson.canOverride, true);

  // Approve with explicit allowBlockedOverride: true succeeds
  const approveOverrideOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/approve`, {
      method: "POST",
      headers: ownerHeaders,
      body: JSON.stringify({
        section: "shared",
        proposalId,
        header: "# shared\n\n社内用語 社外秘コード99 の注記",
        allowBlockedOverride: true,
      }),
    }),
  );
  assert.equal(approveOverrideOk.status, 200);
  assert.equal(
    parseFile((await storage.get("spaces/shared.md")) as string).header,
    "# shared\n\n社内用語 社外秘コード99 の注記",
  );
});

test("CLI scripts/admin.mjs supports --allow-blocked-override on header set and proposal approve without echoing matched text", async () => {
  const { storage, worker } = await makeWorkerForOverrideTests();
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const request = new Request(`http://127.0.0.1${req.url}`, {
      method: req.method,
      headers: req.headers as Record<string, string>,
      body: body.length ? body : undefined,
    });
    const response = await worker.fetch(request);
    res.writeHead(response.status, Object.fromEntries(response.headers));
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const { port } = server.address() as AddressInfo;
  const baseUrl = `http://127.0.0.1:${port}`;
  const tmpDir = mkdtempSync(join(tmpdir(), "ctxbase-cli-override-"));

  try {
    const hdrFile = join(tmpDir, "header.md");
    writeFileSync(hdrFile, "# shared\n\n担当コード: 社外秘コード99\n", "utf8");
    const env = {
      ...process.env,
      CTXBASE_URL: baseUrl,
      CTXBASE_OWNER_TOKEN: "owner-token",
    };

    // Without --allow-blocked-override -> exits non-zero, prints label & guidance, never echoes matched string
    let failedErr: any = null;
    try {
      await execFileAsync(process.execPath, ["scripts/admin.mjs", "header", "set", "shared", hdrFile, "--yes"], { env });
    } catch (err) {
      failedErr = err;
    }
    assert.ok(failedErr !== null, "header set without override must fail");
    const stderr = String(failedErr.stderr ?? "");
    assert.ok(stderr.includes("カスタム禁止ワード"));
    assert.ok(stderr.includes("--allow-blocked-override"));
    assert.ok(!stderr.includes("社外秘コード99"));

    // With --allow-blocked-override -> succeeds
    const okRes = await execFileAsync(
      process.execPath,
      ["scripts/admin.mjs", "header", "set", "shared", hdrFile, "--allow-blocked-override", "--yes"],
      { env },
    );
    assert.ok(okRes.stdout.includes("shared のまとめを更新しました"));
    assert.ok(parseFile((await storage.get("spaces/shared.md")) as string).header.includes("社外秘コード99"));

    // Proposal approve via CLI with --allow-blocked-override
    await worker.fetch(
      new Request(`${ORIGIN}/mcp/alice`, {
        method: "POST",
        headers: { authorization: "Bearer alice-token", "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "remember", arguments: { section: "shared", text: "CLI承認テスト用記録" } },
        }),
      }),
    );
    const pv2 = await worker.fetch(
      new Request(`${ORIGIN}/setup/proposals/preview`, {
        method: "POST",
        headers: { authorization: "Bearer owner-token", "content-type": "application/json" },
        body: JSON.stringify({ section: "shared" }),
      }),
    );
    assert.equal(pv2.status, 200);
    const snapshotId2 = ((await pv2.json()) as any).snapshotId as string;
    const savedCliProp = await worker.fetch(
      new Request(`${ORIGIN}/setup/proposals`, {
        method: "POST",
        headers: { authorization: "Bearer owner-token", "content-type": "application/json" },
        body: JSON.stringify({
          section: "shared",
          snapshotId: snapshotId2,
          proposedHeader: "# shared\n\nクリーン下書き",
          summary: "CLI承認用",
        }),
      }),
    );
    assert.equal(savedCliProp.status, 200);

    let propFail: any = null;
    try {
      await execFileAsync(
        process.execPath,
        ["scripts/admin.mjs", "proposal", "approve", "shared", "--file", hdrFile, "--yes"],
        { env },
      );
    } catch (err) {
      propFail = err;
    }
    assert.ok(propFail !== null, "proposal approve without override must fail");
    assert.ok(String(propFail.stderr ?? "").includes("--allow-blocked-override"));

    const propOk = await execFileAsync(
      process.execPath,
      ["scripts/admin.mjs", "proposal", "approve", "shared", "--file", hdrFile, "--allow-blocked-override", "--yes"],
      { env },
    );
    assert.ok(propOk.stdout.includes("shared のまとめを更新しました"));
  } finally {
    server.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
