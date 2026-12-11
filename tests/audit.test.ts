import assert from "node:assert/strict";
import test from "node:test";

import {
  AUDIT_RING_BUFFER_LIMIT,
  InMemoryStorage,
  SYSTEM_AUDIT_KEY,
  SYSTEM_CONFIG_KEY,
  appendAuditEvent,
  buildAuditEvent,
  emptyAuditRingBuffer,
  parseAuditRingBuffer,
  sha256Hex,
  summarizeAuditRingBuffer,
  type StoragePort,
  type SystemConfigV2,
} from "../src/core/index.js";
import { AuditStore } from "../src/worker/audit-store.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import type { StructuredLogEntry } from "../src/worker/http.js";
import { createWorker } from "../src/worker/index.js";
import { PromotionLlmError } from "../src/worker/promotion-llm.js";

const ORIGIN = "https://ctxbase.example.test";
const OWNER_TOKEN = "ctxo_audit_test_owner_secret_token_value_123456";
const OAUTH_SECRET = "audit-test-oauth-signing-secret-999999999999";
const AGENT_BEARER = "ctxb_claude-code_secret_bearer_token_abcdef123456";
const LLM_API_KEY = "AIzaSyAuditTestSecretKeyValue1234567890abcdef";
const SECRET_MEMORY_BODY = "ULTRA_SECRET_MEMORY_BODY_NEVER_IN_AUDIT_987654";
const RAW_UPSTREAM_ERR = "Upstream 500 body: Bearer secret_upstream_leak_xyz stack at line 42";

function ownerHeaders(extra: Record<string, string> = {}): Record<string, string> {
  return {
    authorization: `Bearer ${OWNER_TOKEN}`,
    "content-type": "application/json",
    ...extra,
  };
}

async function seedConfigV2(storage: StoragePort): Promise<string> {
  const cfg: SystemConfigV2 = {
    schemaVersion: 2,
    ownerSessionEpoch: 0,
    agents: [
      {
        id: "claude-code",
        label: "Claude Code",
        authKind: "bearer",
        tokenEpoch: 0,
        tokenSha256: await sha256Hex(AGENT_BEARER),
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    knownSections: ["shared", "inbox"],
    onboarding: { status: "completed", completedAt: "2026-12-01T00:00:00.000Z" },
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    maxEntryChars: 4000,
    rulesText: null,
    extraBlockLiterals: [],
  };
  const ver = await storage.putVersioned(SYSTEM_CONFIG_KEY, JSON.stringify(cfg), null);
  assert.ok(ver);
  return ver;
}

test("audit core: strips unknown/sensitive fields, enforces 200-event ring buffer cap, and distinguishes absent/truncated coverage", () => {
  const dirty = buildAuditEvent({
    type: "proposal_generate",
    outcome: "failure",
    requestId: "req-123",
    section: "shared",
    targetAgentId: "ctxb_leak_token_value_123456789",
    provider: "gemini",
    model: "gemini-3.8-flash",
    errorCode: RAW_UPSTREAM_ERR,
    operationId: "a".repeat(64), // looks like a 64-hex hash -> must be dropped
  });

  assert.equal(dirty.type, "proposal_generate");
  assert.equal(dirty.outcome, "failure");
  assert.equal(dirty.section, "shared");
  assert.equal(dirty.targetAgentId, undefined);
  assert.equal(dirty.operationId, undefined);
  assert.equal(dirty.errorCode, "operation_failed");
  const serialized = JSON.stringify(dirty);
  assert.ok(!serialized.includes("ctxb_"));
  assert.ok(!serialized.includes("Upstream"));
  assert.ok(!serialized.includes("a".repeat(64)));

  // Ring buffer drops oldest events beyond 200.
  let buf = emptyAuditRingBuffer(AUDIT_RING_BUFFER_LIMIT);
  for (let i = 1; i <= 215; i++) {
    const ev = buildAuditEvent(
      {
        id: `ev-${String(i).padStart(3, "0")}`,
        at: new Date(Date.UTC(2026, 11, 1, 0, 0, i)).toISOString(),
        type: "config_update",
        outcome: i % 2 === 0 ? "success" : "failure",
        errorCode: i % 2 === 0 ? undefined : "config_conflict",
        count: i,
      },
    );
    buf = appendAuditEvent(buf, ev, AUDIT_RING_BUFFER_LIMIT);
  }
  assert.equal(buf.events.length, 200);
  assert.equal(buf.totalRecorded, 215);
  assert.equal(buf.droppedCount, 15);
  assert.equal(buf.events[0]!.id, "ev-016");
  assert.equal(buf.events[199]!.id, "ev-215");

  const truncatedSummary = summarizeAuditRingBuffer({ status: "present", buffer: buf }, { limit: 5 });
  assert.equal(truncatedSummary.status, "present");
  assert.equal(truncatedSummary.retainedCount, 200);
  assert.equal(truncatedSummary.droppedCount, 15);
  assert.equal(truncatedSummary.truncated, true);
  assert.equal(truncatedSummary.recentEvents.length, 5);
  assert.equal(truncatedSummary.recentEvents[0]!.id, "ev-215");
  assert.ok(truncatedSummary.coverageNote.includes("記録がない"));
  assert.ok(truncatedSummary.coverageNote.includes("200"));

  const absentSummary = summarizeAuditRingBuffer(parseAuditRingBuffer(null));
  assert.equal(absentSummary.status, "absent");
  assert.equal(absentSummary.retainedCount, 0);
  assert.ok(absentSummary.coverageNote.includes("旧環境"));
  assert.ok(absentSummary.coverageNote.includes("記録がない"));
});

test("audit store: CAS contention retries succeed, and storage/corrupt audit failures never roll back management operations", async () => {
  const inner = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const ver0 = await seedConfigV2(inner);

  // 1. Failing storage on `_system/audit.json` writes MUST NOT fail or roll back config update.
  let auditWriteAttempts = 0;
  const failAuditStorage: StoragePort = {
    get: (k) => inner.get(k),
    put: (k, v) => inner.put(k, v),
    delete: (k) => inner.delete(k),
    list: (p) => inner.list(p),
    listDetailed: (p) => inner.listDetailed(p),
    getVersioned: (k) => inner.getVersioned(k),
    async putVersioned(k, v, expected) {
      if (k === SYSTEM_AUDIT_KEY) {
        auditWriteAttempts++;
        throw new Error("Simulated R2 audit write failure");
      }
      return inner.putVersioned(k, v, expected);
    },
  };

  const logs: StructuredLogEntry[] = [];
  const worker = createWorker({
    storage: failAuditStorage,
    configProvider: new StorageConfigProvider(failAuditStorage, { ownerTokenHash: ownerHash }),
    oauthSecret: OAUTH_SECRET,
    logger: (e) => logs.push(e),
  });

  const res = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: ver0,
        knownSections: ["shared", "inbox", "work"],
      }),
    }),
  );
  assert.equal(res.status, 200, "management operation must succeed even when audit write throws");
  assert.ok(auditWriteAttempts >= 1);

  // Verify config change persisted despite audit write error.
  const storedCfg = JSON.parse((await inner.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
  assert.deepEqual(storedCfg.knownSections, ["shared", "inbox", "work"]);
  assert.ok(logs.some((l) => l.event === "audit_write_failed"));

  // 2. Corrupt `_system/audit.json` is never overwritten/auto-deleted, and management ops still succeed.
  await inner.put(SYSTEM_AUDIT_KEY, "{not-valid-json");
  const snapRes = await worker.fetch(new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }));
  assert.equal(snapRes.status, 200);
  const diag = (await snapRes.json()) as any;
  assert.equal(diag.audit.status, "corrupt");
  assert.ok(diag.recoverySteps.some((s: string) => s.includes("_system/audit.json")));

  const normalWorker = createWorker({
    storage: inner,
    configProvider: new StorageConfigProvider(inner, { ownerTokenHash: ownerHash }),
    oauthSecret: OAUTH_SECRET,
    logger: (e) => logs.push(e),
  });
  const cfgRes2 = await normalWorker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: diag.configVersion,
        knownSections: ["shared", "inbox", "work", "notes"],
      }),
    }),
  );
  assert.equal(cfgRes2.status, 200);
  assert.equal(await inner.get(SYSTEM_AUDIT_KEY), "{not-valid-json", "corrupt audit buffer must not be overwritten");

  // 3. CAS transient conflicts on `_system/audit.json` retry and succeed.
  const casInner = new InMemoryStorage();
  let conflictsRemaining = 2;
  const casStorage: StoragePort = {
    get: (k) => casInner.get(k),
    put: (k, v) => casInner.put(k, v),
    delete: (k) => casInner.delete(k),
    list: (p) => casInner.list(p),
    listDetailed: (p) => casInner.listDetailed(p),
    getVersioned: (k) => casInner.getVersioned(k),
    async putVersioned(k, v, expected) {
      if (k === SYSTEM_AUDIT_KEY && conflictsRemaining > 0) {
        conflictsRemaining--;
        return null;
      }
      return casInner.putVersioned(k, v, expected);
    },
  };
  const store = new AuditStore(casStorage);
  const rec = await store.record({ type: "config_update", outcome: "success" });
  assert.equal(rec.ok, true);
  assert.equal(conflictsRemaining, 0);
  const sum = await store.readSummary();
  assert.equal(sum.retainedCount, 1);
});

test("audit integration: records all management operations (success & failure) without leaking secrets, memory text, or raw upstream errors", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  let ver = await seedConfigV2(storage);
  const logs: StructuredLogEntry[] = [];

  let failLlm = true;
  const worker = createWorker({
    storage,
    configProvider: new StorageConfigProvider(storage, { ownerTokenHash: ownerHash }),
    oauthSecret: OAUTH_SECRET,
    logger: (e) => logs.push(e),
    proposalGenerator: {
      provider: "gemini",
      model: "gemini-3.8-flash",
      baseUrl: "https://generativelanguage.googleapis.com/v1beta",
      destinationFingerprint: await sha256Hex(
        JSON.stringify(["gemini", "gemini-3.8-flash", "https://generativelanguage.googleapis.com/v1beta"]),
      ),
      async generateFromPrompt({ section }) {
        if (failLlm) {
          throw new PromotionLlmError(
            "provider_http_5xx",
            502,
            true,
            `${RAW_UPSTREAM_ERR} key=${LLM_API_KEY}`,
          );
        }
        return {
          model: "gemini:gemini-3.8-flash",
          summary: `${section} summary`,
          proposedHeader: `# ${section}\n\n- 決定事項`,
          promoted: [{ text: "決定事項", reason: "via: claude-code" }],
          merged: [],
          dropped: [],
        };
      },
    },
  });

  // 1. Add agent (success) + Add invalid agent (failure)
  const addOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: ver,
        add: { id: "gemini-cli", label: "Gemini CLI", authKind: "bearer" },
      }),
    }),
  );
  assert.equal(addOk.status, 200);
  ver = ((await addOk.json()) as any).configVersion;

  const addBad = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: ver,
        add: { id: "INVALID_AGENT!", authKind: "bearer" },
      }),
    }),
  );
  assert.equal(addBad.status, 400);

  // 2. Token issue (success) + duplicate without replaceExisting (failure) + reissue (success)
  const newToken = "ctxb_gemini-cli_super_secret_token_999888777";
  const newTokenHash = await sha256Hex(newToken);
  const issueOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: ver,
        agentId: "gemini-cli",
        tokenSha256: newTokenHash,
      }),
    }),
  );
  assert.equal(issueOk.status, 200);
  ver = ((await issueOk.json()) as any).configVersion;

  const issueDupFail = await worker.fetch(
    new Request(`${ORIGIN}/setup/token-hash`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: ver,
        agentId: "gemini-cli",
        tokenSha256: newTokenHash,
      }),
    }),
  );
  assert.equal(issueDupFail.status, 409);

  // 3. Config update (CAS conflict failure + success)
  const cfgFail = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: "stale-etag",
        knownSections: ["shared", "inbox", "work"],
      }),
    }),
  );
  assert.equal(cfgFail.status, 409);

  const cfgOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/config`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        expectedConfigVersion: ver,
        knownSections: ["shared", "inbox", "work"],
      }),
    }),
  );
  assert.equal(cfgOk.status, 200);
  ver = ((await cfgOk.json()) as any).configVersion;

  // 4. Write a memory entry containing sensitive marker text (via MCP) -> should never enter audit.
  const mcpRes = await worker.fetch(
    new Request(`${ORIGIN}/mcp/claude-code`, {
      method: "POST",
      headers: { authorization: `Bearer ${AGENT_BEARER}`, "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "remember", arguments: { section: "shared", text: SECRET_MEMORY_BODY } },
      }),
    }),
  );
  assert.equal(mcpRes.status, 200);

  // 5. Header update (failure: wrong hash, then success)
  const hdrFail = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        header: `# shared\n\n${SECRET_MEMORY_BODY}`,
        expectedHeaderSha256: "0".repeat(64),
      }),
    }),
  );
  assert.equal(hdrFail.status, 409);

  const preHdrStatus = (await (
    await worker.fetch(new Request(`${ORIGIN}/setup/status`, { headers: ownerHeaders() }))
  ).json()) as any;
  const sharedHeaderSha = preHdrStatus.sections.find((s: any) => s.name === "shared").headerSha256;
  const hdrOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/header`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        header: `# shared\n\n${SECRET_MEMORY_BODY}`,
        expectedHeaderSha256: sharedHeaderSha,
      }),
    }),
  );
  assert.equal(hdrOk.status, 200);

  // Add another entry for proposal preview/generate/approve/reject
  await worker.fetch(
    new Request(`${ORIGIN}/mcp/claude-code`, {
      method: "POST",
      headers: { authorization: `Bearer ${AGENT_BEARER}`, "content-type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: { name: "remember", arguments: { section: "shared", text: "新しいメモ1" } },
      }),
    }),
  );

  // 6. Proposal generate (upstream failure -> then success -> reject -> generate -> approve)
  const pv1 = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/proposals/preview`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ section: "shared" }),
      }),
    )
  ).json()) as any;

  const genFail = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/generate`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        snapshotId: pv1.snapshotId,
        destinationFingerprint: pv1.destinationFingerprint,
      }),
    }),
  );
  assert.equal(genFail.status, 502);

  failLlm = false;
  const genOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/generate`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        snapshotId: pv1.snapshotId,
        destinationFingerprint: pv1.destinationFingerprint,
      }),
    }),
  );
  assert.equal(genOk.status, 200);
  const prop1 = ((await genOk.json()) as any).proposal;

  const rejOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/reject`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ section: "shared", proposalId: prop1.id }),
    }),
  );
  assert.equal(rejOk.status, 200);

  const pv2 = (await (
    await worker.fetch(
      new Request(`${ORIGIN}/setup/proposals/preview`, {
        method: "POST",
        headers: ownerHeaders(),
        body: JSON.stringify({ section: "shared" }),
      }),
    )
  ).json()) as any;
  const genOk2 = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/generate`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({
        section: "shared",
        snapshotId: pv2.snapshotId,
        destinationFingerprint: pv2.destinationFingerprint,
      }),
    }),
  );
  assert.equal(genOk2.status, 200);
  const prop2 = ((await genOk2.json()) as any).proposal;

  const appOk = await worker.fetch(
    new Request(`${ORIGIN}/setup/proposals/approve`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ section: "shared", proposalId: prop2.id }),
    }),
  );
  assert.equal(appOk.status, 200);

  // 7. Agent revoke, agent remove, and session revoke-all
  const revAgent = await worker.fetch(
    new Request(`${ORIGIN}/setup/revoke`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: ver, agentId: "gemini-cli" }),
    }),
  );
  assert.equal(revAgent.status, 200);
  ver = ((await revAgent.json()) as any).configVersion;

  const remAgent = await worker.fetch(
    new Request(`${ORIGIN}/setup/agents`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: ver, remove: "gemini-cli" }),
    }),
  );
  assert.equal(remAgent.status, 200);
  ver = ((await remAgent.json()) as any).configVersion;

  const revAll = await worker.fetch(
    new Request(`${ORIGIN}/setup/session/revoke-all`, {
      method: "POST",
      headers: ownerHeaders(),
      body: JSON.stringify({ expectedConfigVersion: ver }),
    }),
  );
  assert.equal(revAll.status, 200);

  // Inspect raw `_system/audit.json`, `GET /setup/audit`, `GET /setup/diagnostics`, and structured logs.
  const rawAudit = (await storage.get(SYSTEM_AUDIT_KEY)) as string;
  assert.ok(rawAudit);
  const diagRes = await worker.fetch(new Request(`${ORIGIN}/setup/diagnostics`, { headers: ownerHeaders() }));
  assert.equal(diagRes.status, 200);
  const diag = (await diagRes.json()) as any;
  const auditApiRes = await worker.fetch(
    new Request(`${ORIGIN}/setup/audit?limit=100`, { headers: ownerHeaders() }),
  );
  assert.equal(auditApiRes.status, 200);
  const auditApi = (await auditApiRes.json()) as any;

  const events: Array<{ type: string; outcome: string; errorCode?: string }> = auditApi.audit.recentEvents;
  const has = (type: string, outcome: "success" | "failure") =>
    events.some((e) => e.type === type && e.outcome === outcome);

  assert.ok(has("agent_add", "success"));
  assert.ok(has("agent_add", "failure"));
  assert.ok(has("agent_token_issue", "success"));
  assert.ok(has("agent_token_issue", "failure"));
  assert.ok(has("config_update", "success"));
  assert.ok(has("config_update", "failure"));
  assert.ok(has("header_update", "success"));
  assert.ok(has("header_update", "failure"));
  assert.ok(has("proposal_generate", "failure"));
  assert.ok(has("proposal_generate", "success"));
  assert.ok(has("proposal_reject", "success"));
  assert.ok(has("proposal_approve", "success"));
  assert.ok(has("agent_revoke", "success"));
  assert.ok(has("agent_remove", "success"));
  assert.ok(has("session_revoke_all", "success"));

  // Failure events MUST have errorCode and NEVER be misrecorded as success.
  const genFailEv = events.find((e) => e.type === "proposal_generate" && e.outcome === "failure");
  assert.equal(genFailEv?.errorCode, "provider_http_5xx");

  // Diagnostics includes audit summary without leaking secrets or memory body.
  assert.equal(diag.audit.status, "present");
  assert.ok(diag.audit.retainedCount >= 15);
  assert.ok(Array.isArray(diag.audit.recentEvents));

  const combinedSensitiveCheck = [
    rawAudit,
    JSON.stringify(auditApi),
    JSON.stringify(diag),
    JSON.stringify(logs),
  ].join("\n");

  for (const secret of [
    OWNER_TOKEN,
    OAUTH_SECRET,
    AGENT_BEARER,
    newToken,
    newTokenHash,
    LLM_API_KEY,
    SECRET_MEMORY_BODY,
    "secret_upstream_leak_xyz",
    "stack at line 42",
  ]) {
    assert.ok(
      !combinedSensitiveCheck.includes(secret),
      `audit/diagnostics/logs MUST NEVER contain sensitive string: ${secret}`,
    );
  }
});
