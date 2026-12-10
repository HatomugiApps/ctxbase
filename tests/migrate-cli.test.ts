import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createServer, type Server } from "node:http";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";

import {
  InMemoryStorage,
  MIGRATION_ROLLBACK_NOTICE,
  SYSTEM_CONFIG_KEY,
  sha256Hex,
  type StoragePort,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import { createWorker } from "../src/worker/index.js";

const execFileAsync = promisify(execFile);
const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const MIGRATE_SCRIPT = resolve(REPO_ROOT, "scripts", "migrate.mjs");
const ADMIN_SCRIPT = resolve(REPO_ROOT, "scripts", "admin.mjs");

const OWNER_TOKEN = "ctxo_migrate_cli_owner_0123456789";
const ALICE_TOKEN = "ctxb_migrate_cli_alice_0123456789";
const OAUTH_SECRET = "migrate-cli-oauth-secret-0123456789";

async function startLocalWorkerServer(worker: ReturnType<typeof createWorker>): Promise<{
  server: Server;
  baseUrl: string;
}> {
  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (Array.isArray(v)) headers.set(k, v.join(", "));
      else if (typeof v === "string") headers.set(k, v);
    }
    const request = new Request(`http://${req.headers.host || "127.0.0.1"}${req.url ?? "/"}`, {
      method: req.method ?? "GET",
      headers,
      body: body.length > 0 ? body : undefined,
    });
    const response = await worker.fetch(request);
    const outHeaders: Record<string, string | string[]> = {};
    response.headers.forEach((v, k) => {
      if (k !== "set-cookie") outHeaders[k] = v;
    });
    res.writeHead(response.status, outHeaders);
    res.end(Buffer.from(await response.arrayBuffer()));
  });
  await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
  const addr = server.address();
  const port = typeof addr === "object" && addr ? addr.port : 0;
  return { server, baseUrl: `http://127.0.0.1:${port}` };
}

async function runNodeScript(
  scriptPath: string,
  args: string[],
  env: Record<string, string>,
): Promise<{ code: number; stdout: string; stderr: string }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [scriptPath, ...args], {
      env: { ...process.env, ...env },
      cwd: REPO_ROOT,
    });
    return { code: 0, stdout, stderr };
  } catch (err: any) {
    return {
      code: typeof err?.code === "number" ? err.code : 1,
      stdout: String(err?.stdout ?? ""),
      stderr: String(err?.stderr ?? ""),
    };
  }
}

class FaultStorage implements StoragePort {
  constructor(
    private readonly inner: InMemoryStorage,
    private readonly failPredicate: (key: string) => boolean,
  ) {}
  get(key: string) {
    return this.inner.get(key);
  }
  put(key: string, value: string) {
    return this.inner.put(key, value);
  }
  delete(key: string) {
    return this.inner.delete(key);
  }
  list(prefix: string) {
    return this.inner.list(prefix);
  }
  listDetailed(prefix: string) {
    return this.inner.listDetailed(prefix);
  }
  getVersioned(key: string) {
    return this.inner.getVersioned(key);
  }
  async putVersioned(key: string, value: string, version: string | null): Promise<string | null> {
    if (this.failPredicate(key)) {
      throw new Error("Simulated transient storage fault");
    }
    return this.inner.putVersioned(key, value, version);
  }
}

test("scripts/migrate.mjs refuses --token CLI arg, non-localhost HTTP URL, and apply without --report", async () => {
  const tokenRes = await runNodeScript(MIGRATE_SCRIPT, ["dry-run", "--token", "secret"], {
    CTXBASE_URL: "http://127.0.0.1:8787",
    CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
  });
  assert.notEqual(tokenRes.code, 0);
  assert.ok(tokenRes.stderr.includes("--token"));

  const httpRes = await runNodeScript(MIGRATE_SCRIPT, ["dry-run", "--url", "http://example.com"], {
    CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
  });
  assert.notEqual(httpRes.code, 0);
  assert.ok(httpRes.stderr.includes("localhost"));

  const missingReportRes = await runNodeScript(MIGRATE_SCRIPT, ["apply", "--yes"], {
    CTXBASE_URL: "http://127.0.0.1:8787",
    CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
  });
  assert.notEqual(missingReportRes.code, 0);
  assert.ok(missingReportRes.stderr.includes("--report"));
});

test("scripts/migrate.mjs dry-run -> confirmation gates -> apply -> admin diagnostics end-to-end", async () => {
  const storage = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const aliceHash = await sha256Hex(ALICE_TOKEN);
  const secretBody = "CLI_SECRET_MEMORY_BODY_NEVER_PRINT";
  const secretRegex = "CLI_SECRET_REGEX_PATTERN_NEVER_PRINT";

  await storage.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [{ id: "alice", tokenSha256: aliceHash, read: ["shared"], write: ["shared", "inbox"] }],
      knownSections: ["shared", "inbox"],
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
      extraBlockPatterns: [{ label: "テスト正規表現", pattern: secretRegex }],
      maxEntryChars: 50_000,
    }),
  );
  await storage.put(
    "spaces/shared.md",
    `# shared\n\n---\n[2026-12-01T00:00:00Z | via: alice]\n\n${secretBody}\n`,
  );

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });
  const { server, baseUrl } = await startLocalWorkerServer(worker);

  try {
    const env = { CTXBASE_URL: baseUrl, CTXBASE_OWNER_TOKEN: OWNER_TOKEN };

    // 1. dry-run prints report ID, hashes, custom regex label (no pattern body!), no memory body
    const dryOut = await runNodeScript(MIGRATE_SCRIPT, ["dry-run"], env);
    assert.equal(dryOut.code, 0, dryOut.stderr);
    assert.ok(dryOut.stdout.includes("report ID:"));
    assert.ok(dryOut.stdout.includes("テスト正規表現"));
    assert.ok(dryOut.stdout.includes("移行後は旧バージョンへロールバックできません"));
    assert.ok(!dryOut.stdout.includes(secretBody), "CLI dry-run must never print memory body");
    assert.ok(!dryOut.stdout.includes(secretRegex), "CLI dry-run must never print custom regex pattern");
    assert.ok(!dryOut.stdout.includes(aliceHash), "CLI dry-run must never print Bearer hash");

    const reportIdMatch = /report ID:\s*(mig_[A-Za-z0-9._-]+)/.exec(dryOut.stdout);
    assert.ok(reportIdMatch, `reportId not found in stdout:\n${dryOut.stdout}`);
    const reportId = reportIdMatch[1] as string;

    // 2. apply without --confirm-drop-custom-regex / --confirm-clamp-limits refuses even with --yes
    const missingConfirm = await runNodeScript(
      MIGRATE_SCRIPT,
      ["apply", "--report", reportId, "--backup", "./my-pre-mig-backup", "--yes"],
      env,
    );
    assert.notEqual(missingConfirm.code, 0);
    assert.ok(missingConfirm.stderr.includes("--confirm-drop-custom-regex"));
    assert.ok(missingConfirm.stderr.includes("--confirm-clamp-limits"));

    // 3. apply without --yes in non-TTY fails closed
    const noYes = await runNodeScript(
      MIGRATE_SCRIPT,
      [
        "apply",
        "--report",
        reportId,
        "--backup",
        "./my-pre-mig-backup",
        "--confirm-drop-custom-regex",
        "--confirm-clamp-limits",
      ],
      env,
    );
    assert.notEqual(noYes.code, 0);
    assert.ok(noYes.stdout.includes(MIGRATION_ROLLBACK_NOTICE));
    assert.ok(noYes.stdout.includes("my-pre-mig-backup"));
    assert.ok(noYes.stderr.includes("--yes"));

    // 4. apply with explicit confirmations + --yes succeeds and prints backup path + rollback notice
    const applyOk = await runNodeScript(
      MIGRATE_SCRIPT,
      [
        "apply",
        "--report",
        reportId,
        "--backup",
        "./my-pre-mig-backup",
        "--confirm-drop-custom-regex",
        "--confirm-clamp-limits",
        "--yes",
      ],
      env,
    );
    assert.equal(applyOk.code, 0, applyOk.stderr);
    assert.ok(applyOk.stdout.includes(MIGRATION_ROLLBACK_NOTICE));
    assert.ok(applyOk.stdout.includes("my-pre-mig-backup"));
    assert.ok(applyOk.stdout.includes("移行が完了しました"));

    // 5. admin diagnostics prints complete Stage 11 diagnostics without secrets/body
    const diagCli = await runNodeScript(ADMIN_SCRIPT, ["diagnostics"], env);
    assert.equal(diagCli.code, 0, diagCli.stderr);
    assert.ok(diagCli.stdout.includes("移行要否: 不要"));
    assert.ok(diagCli.stdout.includes("[移行状況]"));
    assert.ok(diagCli.stdout.includes("[基盤・binding]"));
    assert.ok(diagCli.stdout.includes("[バックアップ整合性要約]"));
    assert.ok(diagCli.stdout.includes("[OAuth client]"));
    assert.ok(!diagCli.stdout.includes(secretBody));
    assert.ok(!diagCli.stdout.includes(aliceHash));

    // 6. admin diagnostics --json returns valid JSON matching GET /setup/diagnostics
    const diagJsonOut = await runNodeScript(ADMIN_SCRIPT, ["diagnostics", "--json"], env);
    assert.equal(diagJsonOut.code, 0, diagJsonOut.stderr);
    const diagParsed = JSON.parse(diagJsonOut.stdout);
    assert.equal(diagParsed.configState, "v2");
    assert.equal(diagParsed.migrationRequired, false);
    assert.equal(diagParsed.r2.ok, true);
    assert.equal(diagParsed.durableObject.ok, true);

    // 7. Re-running dry-run after apply reports zero pending targets
    const dryAfter = await runNodeScript(MIGRATE_SCRIPT, ["dry-run", "--json"], env);
    assert.equal(dryAfter.code, 0, dryAfter.stderr);
    const reportAfter = JSON.parse(dryAfter.stdout);
    assert.equal(reportAfter.migrationNeeded, false);
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});

test("scripts/migrate.mjs reports resumable progress on mid-apply fault and completes remaining sections on retry with same report ID", async () => {
  const inner = new InMemoryStorage();
  const ownerHash = await sha256Hex(OWNER_TOKEN);
  const sections = ["sec1", "sec2", "sec3", "sec4", "sec5"];
  await inner.put(
    SYSTEM_CONFIG_KEY,
    JSON.stringify({
      agents: [],
      knownSections: sections,
      archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    }),
  );
  for (const s of sections) {
    await inner.put(`spaces/${s}.md`, `# ${s}\n\n---\n[2026-12-01T00:00:00Z | via: owner]\n\nbody ${s}\n`);
  }

  let failNow = true;
  const storage = new FaultStorage(inner, (key) => failNow && key === "spaces/sec4.md");
  const provider = new StorageConfigProvider(storage, { ownerTokenHash: ownerHash });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });
  const { server, baseUrl } = await startLocalWorkerServer(worker);

  try {
    const env = { CTXBASE_URL: baseUrl, CTXBASE_OWNER_TOKEN: OWNER_TOKEN };
    const dry = await runNodeScript(MIGRATE_SCRIPT, ["dry-run", "--json"], env);
    assert.equal(dry.code, 0, dry.stderr);
    const report = JSON.parse(dry.stdout);

    // First apply fails at sec4 after completing sec1..sec3
    const firstApply = await runNodeScript(
      MIGRATE_SCRIPT,
      ["apply", "--report", report.reportId, "--backup", "./bkp", "--yes"],
      env,
    );
    assert.notEqual(firstApply.code, 0);
    assert.ok(firstApply.stderr.includes("spaces/sec4.md"));
    assert.ok(firstApply.stderr.includes(report.reportId));

    // Clear fault and resume with the SAME report ID
    failNow = false;
    const resumeApply = await runNodeScript(
      MIGRATE_SCRIPT,
      ["apply", "--report", report.reportId, "--backup", "./bkp", "--yes", "--json"],
      env,
    );
    assert.equal(resumeApply.code, 0, resumeApply.stderr);
    const resumeJson = JSON.parse(resumeApply.stdout);
    assert.equal(resumeJson.ok, true);
    assert.equal(resumeJson.summary.markdownSkipped, 3);
    assert.equal(resumeJson.summary.markdownMigrated, 2);
    assert.equal(resumeJson.summary.configStatus, "migrated");
  } finally {
    await new Promise<void>((r) => server.close(() => r()));
  }
});
