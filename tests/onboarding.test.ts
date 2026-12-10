import assert from "node:assert/strict";
import { test } from "node:test";

import {
  InMemoryStorage,
  SYSTEM_CONFIG_KEY,
  SYSTEM_ONBOARDING_KEY,
  SYSTEM_STATUS_KEY,
  agentStatusKey,
  canConfirmReadbackByReadContext,
  canConfirmReadbackBySearch,
  createOnboardingChallenge,
  deriveConnectionState,
  evaluateWriteCandidateEntries,
  isChallengeExpired,
  renderFile,
  sha256Hex,
  textMatchesChallengeCode,
  validateFallbackEntry,
  type CtxbaseConfig,
  type StoragePort,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import { createWorker, type WorkerHandle } from "../src/worker/index.js";

const ORIGIN = "https://ctxbase.example.test";
const OAUTH_SECRET = "onboarding-test-oauth-secret-0123456789";
const OWNER_TOKEN = "onboarding-owner-token";

function ownerHeaders() {
  return { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" };
}

async function rpc(
  worker: WorkerHandle,
  path: string,
  id: number,
  method: string,
  params: unknown,
  token: string,
) {
  const res = await worker.fetch(
    new Request(`${ORIGIN}${path}`, {
      method: "POST",
      headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    }),
  );
  return { status: res.status, json: (await res.json().catch(() => null)) as any };
}

async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  let s = "";
  for (const b of new Uint8Array(digest)) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function authorizeOAuthAgent(worker: WorkerHandle, agentId: string): Promise<string> {
  const reg = await worker.fetch(
    new Request(`${ORIGIN}/oauth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ redirect_uris: ["https://client.example/cb"], client_name: "onboarding-app" }),
    }),
  );
  assert.equal(reg.status, 201);
  const { client_id: clientId } = (await reg.json()) as { client_id: string };

  const verifier = `verifier-${agentId}-0123456789-abcdefghijklmnopqrstuvwxyz`;
  const challenge = await pkceChallenge(verifier);
  const formRes = await worker.fetch(
    new Request(
      `${ORIGIN}/oauth/authorize?${new URLSearchParams({
        response_type: "code",
        client_id: clientId,
        redirect_uri: "https://client.example/cb",
        state: "st1",
        code_challenge: challenge,
        code_challenge_method: "S256",
        resource: `${ORIGIN}/mcp/${agentId}`,
      }).toString()}`,
    ),
  );
  assert.equal(formRes.status, 200);
  const html = await formRes.text();
  const csrf = /name="csrf_token" value="([^"]+)"/.exec(html)?.[1] as string;
  const cookie = (formRes.headers.get("set-cookie") ?? "").split(";")[0] as string;

  const approve = await worker.fetch(
    new Request(`${ORIGIN}/oauth/authorize`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded", origin: ORIGIN, cookie },
      body: new URLSearchParams({
        csrf_token: csrf,
        client_id: clientId,
        redirect_uri: "https://client.example/cb",
        state: "st1",
        code_challenge: challenge,
        resource: `${ORIGIN}/mcp/${agentId}`,
        owner_token: OWNER_TOKEN,
      }).toString(),
      redirect: "manual",
    }),
  );
  assert.equal(approve.status, 302);
  const code = new URL(approve.headers.get("location") as string).searchParams.get("code") as string;

  const tok = await worker.fetch(
    new Request(`${ORIGIN}/oauth/token`, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: "https://client.example/cb",
        client_id: clientId,
        code_verifier: verifier,
      }).toString(),
    }),
  );
  assert.equal(tok.status, 200);
  return ((await tok.json()) as { access_token: string }).access_token;
}

// ---------- Unit tests ----------

test("unit: onboarding challenge stores only codeHash, prompt instructs keeping verification code, and matches code/wrong-sender/old-entry/expiry strictly", async () => {
  const baseTime = new Date("2026-12-10T10:00:00.000Z");
  const created = await createOnboardingChallenge({
    senderAgentId: "alice",
    targetSection: "shared",
    templateText: "開発環境はTypeScriptです",
    now: baseTime,
  });

  // Plaintext code is never stored in state (only SHA-256 hash)
  assert.ok(/^[0-9a-f]{64}$/.test(created.state.codeHash));
  assert.ok(!JSON.stringify(created.state).includes(created.verificationCode));
  assert.ok(
    created.promptText.includes(`確認コード ${created.verificationTag} を省略せずそのまま remember に含めてください`),
  );

  assert.equal(await textMatchesChallengeCode(`メモ ${created.verificationTag}`, created.state.codeHash), true);
  assert.equal(
    await textMatchesChallengeCode(created.verificationCode, created.state.codeHash, { allowBareCode: true }),
    true,
  );
  assert.equal(await textMatchesChallengeCode("コードなし本文", created.state.codeHash), false);

  const entries = [
    // Old entry before challenge start (even if it somehow had the code)
    { id: "ent_old_1", at: "2026-12-10T09:59:59.000Z", via: "alice", body: `古い記録 ${created.verificationTag}` },
    // Different agent with matching code
    { id: "ent_other_1", at: "2026-12-10T10:01:00.000Z", via: "bob", body: `別AI ${created.verificationTag}` },
    // Matching sender & time, but AI omitted the verification code -> fallback candidate only
    { id: "ent_nocode_1", at: "2026-12-10T10:02:00.000Z", via: "alice", body: "開発環境はTypeScriptです" },
  ];

  const eval1 = await evaluateWriteCandidateEntries({
    challenge: created.state,
    entries,
    nowMs: Date.parse("2026-12-10T10:05:00.000Z"),
  });
  assert.equal(eval1.matchedEntry, null, "old entry and other-agent entry must not confirm write");
  assert.deepEqual(
    eval1.fallbackCandidates.map((c) => c.id),
    ["ent_nocode_1"],
  );

  // Fallback validation rejects old entry, wrong sender, and expired challenge
  assert.throws(
    () =>
      validateFallbackEntry({
        challenge: created.state,
        entries,
        entryId: "ent_old_1",
        nowMs: Date.parse("2026-12-10T10:05:00.000Z"),
      }),
    (err: any) => err.code === "onboarding_entry_too_old",
  );
  assert.throws(
    () =>
      validateFallbackEntry({
        challenge: created.state,
        entries,
        entryId: "ent_other_1",
        nowMs: Date.parse("2026-12-10T10:05:00.000Z"),
      }),
    (err: any) => err.code === "onboarding_sender_mismatch",
  );
  assert.throws(
    () =>
      validateFallbackEntry({
        challenge: created.state,
        entries,
        entryId: "ent_nocode_1",
        nowMs: Date.parse("2026-12-10T11:00:00.000Z"),
      }),
    (err: any) => err.code === "challenge_expired",
  );
  const okFallback = validateFallbackEntry({
    challenge: created.state,
    entries,
    entryId: "ent_nocode_1",
    nowMs: Date.parse("2026-12-10T10:05:00.000Z"),
  });
  assert.equal(okFallback.id, "ent_nocode_1");

  // Entry after expiry is ignored
  assert.equal(isChallengeExpired(created.state, Date.parse("2026-12-10T10:30:01.000Z")), true);
  const evalExpired = await evaluateWriteCandidateEntries({
    challenge: created.state,
    entries: [
      { id: "ent_late", at: "2026-12-10T10:31:00.000Z", via: "alice", body: `遅刻 ${created.verificationTag}` },
    ],
  });
  assert.equal(evalExpired.matchedEntry, null);

  // Readback rules: other agent read_context or search confirms; sender itself does not
  const writtenState = {
    ...created.state,
    writeConfirmedAt: "2026-12-10T10:03:00.000Z",
    writeEntryId: "ent_ok_1",
    writeMethod: "code_match" as const,
  };
  const midMs = Date.parse("2026-12-10T10:05:00.000Z");
  assert.equal(
    canConfirmReadbackByReadContext({
      challenge: writtenState,
      readerAgentId: "alice",
      sectionsRead: ["shared"],
      nowMs: midMs,
    }),
    false,
    "sender itself must not satisfy other-agent readback",
  );
  assert.equal(
    canConfirmReadbackByReadContext({
      challenge: writtenState,
      readerAgentId: "bob",
      sectionsRead: ["work"],
      nowMs: midMs,
    }),
    false,
    "reading a different section must not satisfy readback",
  );
  assert.equal(
    canConfirmReadbackByReadContext({
      challenge: writtenState,
      readerAgentId: "bob",
      sectionsRead: ["shared"],
      nowMs: midMs,
    }),
    true,
  );
  assert.equal(
    await canConfirmReadbackBySearch({
      challenge: writtenState,
      readerAgentId: "bob",
      query: created.verificationCode,
      hitSections: ["shared"],
      hitEntryIds: ["ent_ok_1"],
      nowMs: midMs,
    }),
    true,
  );
  assert.equal(
    await canConfirmReadbackBySearch({
      challenge: writtenState,
      readerAgentId: "bob",
      query: "unrelated-keyword",
      hitSections: ["shared"],
      hitEntryIds: ["ent_ok_1"],
      nowMs: midMs,
    }),
    false,
  );
});

test("unit: deriveConnectionState keeps lastSeenAt as connected_unverified and never promotes without verifiedAt", () => {
  assert.equal(deriveConnectionState(null), "not_connected");
  assert.equal(deriveConnectionState({ schemaVersion: 1, agentId: "a" }), "not_connected");
  assert.equal(
    deriveConnectionState({ schemaVersion: 1, agentId: "a", lastSeenAt: "2026-12-10T00:00:00.000Z" }),
    "connected_unverified",
  );
  assert.equal(
    deriveConnectionState({
      schemaVersion: 1,
      agentId: "a",
      lastSeenAt: "2026-12-10T00:00:00.000Z",
      lastInitializeAt: "2026-12-10T00:00:00.000Z",
      lastReadAt: "2026-12-10T00:01:00.000Z",
      lastWriteAt: "2026-12-10T00:02:00.000Z",
    }),
    "connected_unverified",
  );
  assert.equal(
    deriveConnectionState({
      schemaVersion: 1,
      agentId: "a",
      lastSeenAt: "2026-12-10T00:00:00.000Z",
      verifiedAt: "2026-12-10T00:05:00.000Z",
    }),
    "verified",
  );
});

test("unit/API: adding an agent grants NO permissions by default; adding a section grants NO permissions; Bearer re-issue requires replaceExisting: true", async () => {
  const storage = new InMemoryStorage();
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const addRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: null,
        add: { id: "reviewer", label: "コードレビュー担当", authKind: "bearer" },
      }),
    }),
  );
  assert.equal(addRes.status, 200);
  const addJson = (await addRes.json()) as any;
  const rev = addJson.agents.find((a: any) => a.id === "reviewer");
  assert.deepEqual(rev.read, [], "new agent must have no read permissions by default");
  assert.deepEqual(rev.write, [], "new agent must have no write permissions by default");
  assert.equal(rev.connectionState, "not_connected");

  // Adding a new section in knownSections grants no permissions to existing agents
  const secRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/config?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: addJson.configVersion,
        knownSections: ["shared", "work", "inbox"],
      }),
    }),
  );
  assert.equal(secRes.status, 200);
  const secJson = (await secRes.json()) as any;
  assert.deepEqual(secJson.agents[0].read, []);
  assert.deepEqual(secJson.agents[0].write, []);

  // First Bearer token hash succeeds without replaceExisting
  const tok1 = "ctxb_reviewer_first-token";
  const h1 = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: secJson.configVersion,
        agentId: "reviewer",
        tokenSha256: await sha256Hex(tok1),
      }),
    }),
  );
  assert.equal(h1.status, 200);
  const h1Json = (await h1.json()) as any;

  // Second Bearer token hash WITHOUT replaceExisting: true is refused (409 token_already_exists)
  const tok2 = "ctxb_reviewer_second-token";
  const h2Denied = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: h1Json.configVersion,
        agentId: "reviewer",
        tokenSha256: await sha256Hex(tok2),
      }),
    }),
  );
  assert.equal(h2Denied.status, 409);
  assert.equal(((await h2Denied.json()) as any).error, "token_already_exists");
  // Old token still works
  assert.equal((await rpc(worker, "/mcp/reviewer", 1, "initialize", {}, tok1)).status, 200);

  // Second Bearer token hash WITH replaceExisting: true succeeds and stops old token
  const h2Ok = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: h1Json.configVersion,
        agentId: "reviewer",
        tokenSha256: await sha256Hex(tok2),
        replaceExisting: true,
      }),
    }),
  );
  assert.equal(h2Ok.status, 200);
  assert.equal((await rpc(worker, "/mcp/reviewer", 2, "initialize", {}, tok1)).status, 401);
  assert.equal((await rpc(worker, "/mcp/reviewer", 3, "initialize", {}, tok2)).status, 200);
});

// ---------- Integration tests ----------

test("integration: OAuth + Bearer connection states (not_connected -> connected_unverified -> verified), challenge write + other-agent read_context/search readback, and complete", async () => {
  let nowMs = Date.parse("2026-12-10T12:00:00.000Z");
  const storage = new InMemoryStorage();
  const aliceToken = "ctxb_alice_integration_secret";
  const initialConfig: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice CLI",
        authKind: "bearer",
        tokenSha256: await sha256Hex(aliceToken),
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
      {
        id: "bob",
        label: "Bob Chat",
        authKind: "oauth",
        tokenEpoch: 0,
        read: ["shared"],
        write: ["inbox"],
      },
    ],
    knownSections: ["shared", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "not_started" },
    ownerSessionEpoch: 0,
  };
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(initialConfig));
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    now: () => nowMs,
  });

  // Initially both agents are not_connected; direct onboardingCompleted=true via /setup/config is rejected
  const st0 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(st0.onboardingCompleted, false);
  assert.equal(st0.agents.find((a: any) => a.id === "alice").connectionState, "not_connected");
  assert.equal(st0.agents.find((a: any) => a.id === "bob").connectionState, "not_connected");

  const bypass = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st0.configVersion, onboardingCompleted: true }),
    }),
  );
  assert.equal(bypass.status, 400);
  assert.equal(((await bypass.json()) as any).error, "use_onboarding_api");

  // 1. Bearer initialize + OAuth token issuance -> both become connected_unverified (NOT verified)
  assert.equal((await rpc(worker, "/mcp/alice", 1, "initialize", {}, aliceToken)).status, 200);
  const bobAccess = await authorizeOAuthAgent(worker, "bob");

  const st1 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }))).json()) as any;
  const alice1 = st1.agents.find((a: any) => a.id === "alice");
  const bob1 = st1.agents.find((a: any) => a.id === "bob");
  assert.equal(alice1.connectionState, "connected_unverified");
  assert.ok(typeof alice1.lastSeenAt === "string");
  assert.ok(typeof alice1.lastInitializeAt === "string");
  assert.equal(alice1.lastWriteAt, null);
  assert.equal(bob1.connectionState, "connected_unverified");
  assert.ok(typeof bob1.lastSeenAt === "string");
  // Legacy _system/status.json is NEVER written
  assert.equal(await storage.get(SYSTEM_STATUS_KEY), null);
  assert.ok((await storage.get(agentStatusKey("alice"))) !== null);
  assert.ok((await storage.get(agentStatusKey("bob"))) !== null);

  // 2. Create onboarding challenge for alice -> shared
  nowMs += 10_000;
  const chRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/challenge`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ senderAgentId: "alice", targetSection: "shared", templateText: "テスト前提" }),
    }),
  );
  assert.equal(chRes.status, 200);
  const ch = (await chRes.json()) as any;
  assert.equal(ch.readbackMode, "other_agent");
  assert.deepEqual(ch.receiverAgentIds, ["bob"]);
  assert.ok(ch.promptText.includes(ch.verificationTag));

  // Complete before write is refused (409)
  const earlyComplete = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/complete`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st1.configVersion, challengeId: ch.challengeId }),
    }),
  );
  assert.equal(earlyComplete.status, 409);
  assert.equal(((await earlyComplete.json()) as any).error, "onboarding_write_unconfirmed");

  // 3. Alice writes the verification code -> writeConfirmed=true, still waiting for bob's readback
  nowMs += 5_000;
  const writeRes = await rpc(
    worker,
    "/mcp/alice",
    2,
    "tools/call",
    { name: "remember", arguments: { section: "shared", text: `テスト前提 ${ch.verificationTag}` } },
    aliceToken,
  );
  assert.equal(writeRes.json.result.isError, false);

  const obAfterWrite = (await (await worker.fetch(new Request(`${ORIGIN}/setup/onboarding`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(obAfterWrite.challenge.writeConfirmed, true);
  assert.equal(obAfterWrite.challenge.writeMethod, "code_match");
  assert.equal(obAfterWrite.challenge.readbackConfirmed, false);

  // Complete before other-agent readback is refused
  const beforeReadback = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/complete`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st1.configVersion, challengeId: ch.challengeId }),
    }),
  );
  assert.equal(beforeReadback.status, 409);
  assert.equal(((await beforeReadback.json()) as any).error, "onboarding_readback_unconfirmed");

  // 4. Bob reads back via search with the verification code (also verifies OAuth read_context/search path)
  nowMs += 5_000;
  const bobSearch = await rpc(
    worker,
    "/mcp/bob",
    3,
    "tools/call",
    { name: "search", arguments: { query: ch.verificationCode } },
    bobAccess,
  );
  assert.equal(bobSearch.json.result.isError, false);
  assert.ok((bobSearch.json.result.content[0].text as string).includes(ch.verificationTag));

  const obAfterSearch = (await (await worker.fetch(new Request(`${ORIGIN}/setup/onboarding`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(obAfterSearch.challenge.readbackConfirmed, true);
  assert.equal(obAfterSearch.challenge.readbackMethod, "other_agent_search");
  assert.equal(obAfterSearch.challenge.readbackAgentId, "bob");
  assert.equal(obAfterSearch.challenge.readyToComplete, true);

  // 5. Complete onboarding -> status=completed, onboardingCompleted=true, both alice & bob verified with timestamps
  const doneRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/complete`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: st1.configVersion, challengeId: ch.challengeId }),
    }),
  );
  assert.equal(doneRes.status, 200);
  const doneJson = (await doneRes.json()) as any;
  assert.equal(doneJson.onboarding.status, "completed");
  assert.equal(doneJson.onboardingCompleted, true);
  const aliceFinal = doneJson.agents.find((a: any) => a.id === "alice");
  const bobFinal = doneJson.agents.find((a: any) => a.id === "bob");
  assert.equal(aliceFinal.connectionState, "verified");
  assert.ok(typeof aliceFinal.lastWriteAt === "string");
  assert.equal(bobFinal.connectionState, "verified");
  assert.ok(typeof bobFinal.lastReadAt === "string");

  // Also verify read_context readback path in a second challenge
  nowMs += 10_000;
  const ch2Res = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/challenge`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ senderAgentId: "alice", targetSection: "shared" }),
    }),
  );
  const ch2 = (await ch2Res.json()) as any;
  await rpc(
    worker,
    "/mcp/alice",
    4,
    "tools/call",
    { name: "remember", arguments: { section: "shared", text: `2回目 ${ch2.verificationTag}` } },
    aliceToken,
  );
  await rpc(worker, "/mcp/bob", 5, "tools/call", { name: "read_context", arguments: {} }, bobAccess);
  const ob2 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/onboarding`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(ob2.challenge.readbackConfirmed, true);
  assert.equal(ob2.challenge.readbackMethod, "other_agent_read_context");
  assert.equal(ob2.challenge.readbackAgentId, "bob");
});

test("integration: visual fallback confirms an entry when AI omitted the verification code, inbox target completes on write only, and single-agent requires explicit readback confirm", async () => {
  let nowMs = Date.parse("2026-12-10T14:00:00.000Z");
  const storage = new InMemoryStorage();
  const aliceToken = "ctxb_alice_single_secret";
  const cfg: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice Solo",
        authKind: "bearer",
        tokenSha256: await sha256Hex(aliceToken),
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    knownSections: ["shared", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: null,
    maxEntryChars: 4000,
    onboarding: { status: "not_started" },
    ownerSessionEpoch: 0,
  };
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(cfg));
  // Seed an older entry before the challenge starts
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n", [
      { id: "ent_pre_challenge", at: "2026-12-10T13:00:00.000Z", via: "alice", body: "開始前の古い記録" },
    ]),
  );

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({
    storage,
    configProvider: provider,
    oauthSecret: OAUTH_SECRET,
    now: () => nowMs,
  });

  // 1. Single-agent challenge on shared -> AI omits verification code
  const ch1Res = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/challenge`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ senderAgentId: "alice", targetSection: "shared" }),
    }),
  );
  assert.equal(ch1Res.status, 200);
  const ch1 = (await ch1Res.json()) as any;
  assert.equal(ch1.readbackMode, "single_agent_manual");

  nowMs += 5_000;
  await rpc(
    worker,
    "/mcp/alice",
    1,
    "tools/call",
    { name: "remember", arguments: { section: "shared", text: "確認コードを省いた新規メモ" } },
    aliceToken,
  );

  const ob1 = (await (await worker.fetch(new Request(`${ORIGIN}/setup/onboarding`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(ob1.challenge.writeConfirmed, false);
  assert.equal(ob1.challenge.fallbackCandidates.length, 1, "only post-challenge entry is eligible for fallback");
  const candId = ob1.challenge.fallbackCandidates[0].id as string;
  assert.notEqual(candId, "ent_pre_challenge");

  // Confirming the pre-challenge old entry is refused
  const rejectOld = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/confirm-write`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ challengeId: ch1.challengeId, entryId: "ent_pre_challenge" }),
    }),
  );
  assert.equal(rejectOld.status, 400);
  assert.equal(((await rejectOld.json()) as any).error, "onboarding_entry_too_old");

  // 1-click fallback confirmation succeeds
  const fbOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/confirm-write`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ challengeId: ch1.challengeId, entryId: candId }),
    }),
  );
  assert.equal(fbOk.status, 200);
  const fbJson = (await fbOk.json()) as any;
  assert.equal(fbJson.challenge.writeConfirmed, true);
  assert.equal(fbJson.challenge.writeMethod, "visual_fallback");
  assert.equal(fbJson.challenge.awaitingSingleAgentManualConfirm, true);

  // Completing single-agent without confirmSingleAgentReadback is refused (409)
  const stCur = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;
  const noManual = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/complete`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: stCur.configVersion, challengeId: ch1.challengeId }),
    }),
  );
  assert.equal(noManual.status, 409);
  assert.equal(((await noManual.json()) as any).error, "onboarding_readback_unconfirmed");

  // Completing with confirmSingleAgentReadback: true succeeds
  const withManual = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/complete`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: stCur.configVersion,
        challengeId: ch1.challengeId,
        confirmSingleAgentReadback: true,
      }),
    }),
  );
  assert.equal(withManual.status, 200);
  const withManualJson = (await withManual.json()) as any;
  assert.equal(withManualJson.onboarding.status, "completed");
  assert.equal(withManualJson.agents[0].connectionState, "verified");

  // 2. Inbox target: write confirmation alone promotes to verified and completes without any readback
  nowMs += 10_000;
  // Reset alice status to verify inbox promotes cleanly from connected_unverified -> verified
  await storage.delete(agentStatusKey("alice"));
  const chInboxRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/challenge`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ senderAgentId: "alice", targetSection: "inbox" }),
    }),
  );
  assert.equal(chInboxRes.status, 200);
  const chInbox = (await chInboxRes.json()) as any;
  assert.equal(chInbox.readbackMode, "not_required_inbox");

  nowMs += 5_000;
  const inboxWrite = await rpc(
    worker,
    "/mcp/alice",
    2,
    "tools/call",
    { name: "remember", arguments: { section: "inbox", text: `一時預かり確認 ${chInbox.verificationTag}` } },
    aliceToken,
  );
  assert.equal(inboxWrite.json.result.isError, false);

  const obInbox = (await (await worker.fetch(new Request(`${ORIGIN}/setup/onboarding`, { headers: ownerHeaders() }))).json()) as any;
  assert.equal(obInbox.challenge.writeConfirmed, true);
  assert.equal(obInbox.challenge.readbackConfirmed, true);
  assert.equal(obInbox.challenge.readbackMethod, "not_required_inbox");
  assert.equal(obInbox.challenge.readyToComplete, true);
  assert.equal(obInbox.agents[0].connectionState, "verified");

  const completeInbox = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/complete`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: withManualJson.configVersion,
        challengeId: chInbox.challengeId,
      }),
    }),
  );
  assert.equal(completeInbox.status, 200);
  assert.equal(((await completeInbox.json()) as any).onboarding.status, "completed");
});

test("integration: skip / unconnected exit leaves onboarding.status=skipped and onboardingCompleted=false; legacy v1 compatibility keeps lastSeenAt as connected_unverified", async () => {
  const storage = new InMemoryStorage();
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const addRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents?lite=1`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: null, add: { id: "claude-web", authKind: "oauth" } }),
    }),
  );
  const addJson = (await addRes.json()) as any;

  // Unconnected exit via /setup/onboarding/skip
  const skipRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/onboarding/skip`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: addJson.configVersion, reason: "unconnected_exit" }),
    }),
  );
  assert.equal(skipRes.status, 200);
  const skipJson = (await skipRes.json()) as any;
  assert.equal(skipJson.onboarding.status, "skipped");
  assert.equal(skipJson.onboardingCompleted, false, "skipped onboarding must NOT be reported as completed");
  assert.equal(skipJson.onboardingDismissed, true);
  assert.equal(skipJson.agents[0].connectionState, "not_connected");

  // Legacy v1 config + legacy _system/status.json + existing shared entry -> connected_unverified (NOT not_connected and NOT verified)
  const legacyStorage = new InMemoryStorage();
  await legacyStorage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [
        {
          id: "legacy-bot",
          tokenSha256: await sha256Hex("legacy-bot-token"),
          read: ["shared"],
          write: ["shared"],
        },
      ],
      knownSections: ["shared"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
      onboardingCompleted: true,
    }),
  );
  await legacyStorage.put(
    SYSTEM_STATUS_KEY,
    JSON.stringify({ agents: { "legacy-bot": { lastSeenAt: "2026-12-01T00:00:00.000Z" } } }),
  );
  await legacyStorage.put(
    "spaces/shared.md",
    "# shared\n\n---\n[2026-12-01T00:00:00.000Z | via: legacy-bot]\n\n過去の記録\n",
  );
  const legacyProvider = new StorageConfigProvider(legacyStorage, {
    ownerTokenHash: await sha256Hex(OWNER_TOKEN),
  });
  const legacyWorker = createWorker({
    storage: legacyStorage,
    configProvider: legacyProvider,
    oauthSecret: OAUTH_SECRET,
  });
  const legacySt = (await (await legacyWorker.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }))).json()) as any;
  assert.deepEqual(legacySt.onboarding, { status: "completed", legacy: true });
  const bot = legacySt.agents.find((a: any) => a.id === "legacy-bot");
  assert.equal(bot.connectionState, "connected_unverified", "legacy lastSeenAt must remain connected_unverified, never not_connected or verified");
  assert.equal(bot.lastSeenAt, "2026-12-01T00:00:00.000Z");
  assert.equal(bot.sharedRecorded, true);
});

test("integration: concurrent traffic from multiple agents and same-agent parallel ops never overwrite each other's agent-status", async () => {
  const inner = new InMemoryStorage();
  const delay = () => new Promise((r) => setTimeout(r, 8));
  const asyncStorage: StoragePort = {
    async get(k) { await delay(); return inner.get(k); },
    async put(k, v) { await delay(); return inner.put(k, v); },
    async delete(k) { await delay(); return inner.delete(k); },
    async list(p) { return inner.list(p); },
    async listDetailed(p) { return inner.listDetailed(p); },
    async getVersioned(k) { await delay(); return inner.getVersioned(k); },
    async putVersioned(k, v, ver) { await delay(); return inner.putVersioned(k, v, ver); },
  };

  const config: CtxbaseConfig = {
    ownerTokenSha256: await sha256Hex(OWNER_TOKEN),
    agents: [
      { id: "alpha", tokenSha256: await sha256Hex("alpha-tok"), read: ["shared"], write: ["shared"] },
      { id: "beta", tokenSha256: await sha256Hex("beta-tok"), read: ["shared"], write: ["shared"] },
      { id: "gamma", tokenSha256: await sha256Hex("gamma-tok"), read: ["shared"], write: ["shared"] },
    ],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
  };
  const worker = createWorker({ storage: asyncStorage, config, oauthSecret: OAUTH_SECRET });

  // Fire concurrent requests across 3 distinct agents AND multiple activity kinds on alpha simultaneously
  await Promise.all([
    rpc(worker, "/mcp/alpha", 1, "initialize", {}, "alpha-tok"),
    rpc(worker, "/mcp/alpha", 2, "tools/call", { name: "read_context", arguments: {} }, "alpha-tok"),
    rpc(worker, "/mcp/alpha", 3, "tools/call", { name: "remember", arguments: { section: "shared", text: "同時追記" } }, "alpha-tok"),
    rpc(worker, "/mcp/beta", 4, "initialize", {}, "beta-tok"),
    rpc(worker, "/mcp/gamma", 5, "initialize", {}, "gamma-tok"),
  ]);

  // Legacy _system/status.json is NEVER written
  assert.equal(await inner.get(SYSTEM_STATUS_KEY), null);
  assert.equal((await inner.list("_system/agent-status/")).length, 3);

  const st = (await (await worker.fetch(new Request(`${ORIGIN}/setup/status?lite=1`, { headers: ownerHeaders() }))).json()) as any;
  for (const id of ["alpha", "beta", "gamma"]) {
    const a = st.agents.find((x: any) => x.id === id);
    assert.equal(a.connectionState, "connected_unverified", `${id} must not lose its status under concurrency`);
    assert.ok(typeof a.lastSeenAt === "string", `${id} must retain lastSeenAt`);
    assert.ok(typeof a.lastInitializeAt === "string", `${id} must retain lastInitializeAt`);
  }
  const alpha = st.agents.find((x: any) => x.id === "alpha");
  assert.ok(typeof alpha.lastReadAt === "string", "alpha must retain lastReadAt alongside concurrent initialize/write via CAS retry");
  assert.ok(typeof alpha.lastWriteAt === "string", "alpha must retain lastWriteAt alongside concurrent initialize/read via CAS retry");
  assert.equal(await inner.get(SYSTEM_ONBOARDING_KEY), null);
});
