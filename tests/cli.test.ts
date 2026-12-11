import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import {
  InMemoryStorage,
  SYSTEM_CONFIG_KEY,
  renderFile,
  sha256Hex,
  type SystemConfigV2,
} from "../src/core/index.js";
import { StorageConfigProvider } from "../src/worker/config.js";
import { createWorker } from "../src/worker/index.js";

const execFileAsync = promisify(execFile);
const ROOT = (() => {
  const fromDist = fileURLToPath(new URL("../../", import.meta.url));
  if (existsSync(join(fromDist, "package.json"))) return fromDist;
  return fileURLToPath(new URL("../", import.meta.url));
})();
const OWNER_TOKEN = "cli-test-owner-token";
const OAUTH_SECRET = "cli-test-oauth-secret-0123456789";

async function runScript(
  script: string,
  args: string[],
  env: Record<string, string | undefined>,
): Promise<{ ok: true; stdout: string; stderr: string } | { ok: false; stdout: string; stderr: string; code: number | null }> {
  try {
    const { stdout, stderr } = await execFileAsync(process.execPath, [script, ...args], {
      cwd: ROOT,
      encoding: "utf8",
      env: { ...process.env, ...env },
    });
    return { ok: true, stdout, stderr };
  } catch (err: any) {
    return {
      ok: false,
      stdout: String(err?.stdout ?? ""),
      stderr: String(err?.stderr ?? ""),
      code: typeof err?.code === "number" ? err.code : 1,
    };
  }
}

test("CLI security: .gitignore excludes .env, .env.*, and .ctxbase/ while keeping .env.example", () => {
  const gi = readFileSync(join(ROOT, ".gitignore"), "utf8").split(/\r?\n/).map((l) => l.trim());
  assert.ok(gi.includes(".env"), ".gitignore must ignore .env");
  assert.ok(gi.includes(".env.*"), ".gitignore must ignore .env.*");
  assert.ok(gi.includes("!.env.example"), ".gitignore must exempt .env.example");
  assert.ok(gi.includes(".ctxbase/"), ".gitignore must ignore .ctxbase/");
});

test("CLI security: admin.mjs and pull.mjs reject --token arguments and non-localhost HTTP URLs", async () => {
  // 1. --token is rejected even before connecting
  for (const script of ["scripts/admin.mjs", "scripts/pull.mjs"]) {
    const r1 = await runScript(script, ["--token", "secret-token", "status"], {
      CTXBASE_URL: "https://ctxbase.example.test",
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(r1.ok, false, `${script} must reject --token`);
    assert.ok(r1.stderr.includes("--token"), `${script} stderr should explain --token prohibition`);

    const r2 = await runScript(script, ["--token=secret-token", "status"], {
      CTXBASE_URL: "https://ctxbase.example.test",
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(r2.ok, false, `${script} must reject --token=...`);
  }

  // 2. Non-localhost HTTP URLs are rejected
  for (const badUrl of [
    "http://ctxbase.example.com",
    "http://192.168.1.50:8787",
    "http://user:pass@localhost:8787",
    "ftp://ctxbase.example.com",
  ]) {
    const adminRes = await runScript("scripts/admin.mjs", ["status"], {
      CTXBASE_URL: badUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(adminRes.ok, false, `admin.mjs must reject ${badUrl}`);

    const pullRes = await runScript("scripts/pull.mjs", [], {
      CTXBASE_URL: badUrl,
      CTXBASE_OWNER_TOKEN: OWNER_TOKEN,
    });
    assert.equal(pullRes.ok, false, `pull.mjs must reject ${badUrl}`);
  }
});

test("CLI defaults & guardrails: --preset defaults to none, re-add never reissues Bearer token, section add grants no permissions, and destructive operations require --yes in non-TTY", async () => {
  const storage = new InMemoryStorage();
  const aliceToken = "ctxb_alice_cli_secret";
  const initialConfig: SystemConfigV2 = {
    schemaVersion: 2,
    agents: [
      {
        id: "alice",
        label: "Alice",
        authKind: "bearer",
        tokenSha256: await sha256Hex(aliceToken),
        tokenEpoch: 0,
        read: ["shared"],
        write: ["shared", "inbox"],
      },
    ],
    knownSections: ["shared", "work", "inbox"],
    archive: { thresholdBytes: 32768, maxEntries: 100, keepEntries: 20 },
    extraBlockLiterals: [],
    rulesText: "独自ルール",
    maxEntryChars: 4000,
    onboarding: { status: "skipped", completedAt: "2026-12-10T00:00:00.000Z" },
    ownerSessionEpoch: 0,
  };
  await storage.put(SYSTEM_CONFIG_KEY, JSON.stringify(initialConfig));
  await storage.put(
    "spaces/shared.md",
    renderFile("# shared\n\n元のまとめ", [
      { id: "ent_cli_a1", at: "2026-12-10T01:00:00.000Z", via: "alice", body: "CLIテスト記録" },
    ]),
  );

  const provider = new StorageConfigProvider(storage, { ownerTokenHash: await sha256Hex(OWNER_TOKEN) });
  const worker = createWorker({ storage, configProvider: provider, oauthSecret: OAUTH_SECRET });

  const server = createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks);
    const request = new Request(`http://${req.headers.host || "127.0.0.1"}${req.url}`, {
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
  const env = { CTXBASE_URL: baseUrl, CTXBASE_OWNER_TOKEN: OWNER_TOKEN };
  const tmpDir = mkdtempSync(join(tmpdir(), "ctxbase-cli-g-"));

  try {
    // 1. status shows 3-way connection state + skipped onboarding (never "確認済み")
    const st1 = await runScript("scripts/admin.mjs", ["status"], env);
    assert.equal(st1.ok, true);
    assert.ok(st1.stdout.includes("未接続"));
    assert.ok(st1.stdout.includes("スキップ済み（未確認）"));

    // 2. agent add defaults to --preset none (no permissions)
    const addDefault = await runScript("scripts/admin.mjs", ["agent", "add", "noperm", "--bearer"], env);
    assert.equal(addDefault.ok, true);
    assert.ok(addDefault.stdout.includes("権限なし"));
    const cfgAfterDefault = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    const noperm = cfgAfterDefault.agents.find((a) => a.id === "noperm");
    assert.ok(noperm);
    assert.deepEqual(noperm.read, []);
    assert.deepEqual(noperm.write, []);
    const nopermHashBefore = noperm.tokenSha256;
    assert.ok(typeof nopermHashBefore === "string");

    // 3. Re-adding an existing agent MUST NOT issue a new token or overwrite tokenSha256
    const reAdd = await runScript("scripts/admin.mjs", ["agent", "add", "noperm", "--bearer"], env);
    assert.equal(reAdd.ok, true);
    assert.ok(reAdd.stdout.includes("すでに登録されています"));
    assert.ok(!/ctxb_noperm_/.test(reAdd.stdout), "re-add must not emit a new Bearer token");
    const cfgAfterReAdd = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    assert.equal(cfgAfterReAdd.agents.find((a) => a.id === "noperm")?.tokenSha256, nopermHashBefore);

    // 4. agent add --preset careful grants shared read + inbox write only
    const addCareful = await runScript(
      "scripts/admin.mjs",
      ["agent", "add", "careful-ai", "--oauth", "--preset", "careful"],
      env,
    );
    assert.equal(addCareful.ok, true);
    const cfgAfterCareful = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    const carefulAgent = cfgAfterCareful.agents.find((a) => a.id === "careful-ai");
    assert.deepEqual(carefulAgent?.read, ["shared"]);
    assert.deepEqual(carefulAgent?.write, ["inbox"]);

    // 5. section add grants NO permissions to any existing agent
    const addSec = await runScript("scripts/admin.mjs", ["section", "add", "private-notes"], env);
    assert.equal(addSec.ok, true);
    const cfgAfterSec = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    assert.ok(cfgAfterSec.knownSections.includes("private-notes"));
    for (const a of cfgAfterSec.agents) {
      assert.ok(!a.read.includes("private-notes"), `${a.id} must not receive read on new section`);
      assert.ok(!a.write.includes("private-notes"), `${a.id} must not receive write on new section`);
    }

    // 6. Destructive operations without --yes in non-TTY MUST fail cleanly without mutating state
    const hdrFile = join(tmpDir, "header.md");
    writeFileSync(hdrFile, "# shared\n\n破壊的更新テスト", "utf8");

    const pvRes = await worker.fetch(
      new Request(`${baseUrl}/setup/proposals/preview`, {
        method: "POST",
        headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify({ section: "shared" }),
      }),
    );
    const pv = (await pvRes.json()) as { snapshotId: string };
    await worker.fetch(
      new Request(`${baseUrl}/setup/proposals`, {
        method: "POST",
        headers: { authorization: `Bearer ${OWNER_TOKEN}`, "content-type": "application/json" },
        body: JSON.stringify({
          section: "shared",
          snapshotId: pv.snapshotId,
          summary: "承認テスト",
          proposedHeader: "# shared\n\n承認後ヘッダー",
          promoted: [],
          merged: [],
          dropped: [],
        }),
      }),
    );

    const destructiveCases: Array<[string, string[]]> = [
      ["agent remove", ["agent", "remove", "noperm"]],
      ["agent revoke", ["agent", "revoke", "noperm"]],
      ["agent issue-token (reissue)", ["agent", "issue-token", "noperm"]],
      ["section remove", ["section", "remove", "private-notes"]],
      ["header set", ["header", "set", "shared", hdrFile]],
      ["proposal approve", ["proposal", "approve", "shared"]],
      ["proposal reject", ["proposal", "reject", "shared"]],
      ["session revoke-all", ["session", "revoke-all"]],
      ["rules reset", ["rules", "reset"]],
    ];

    for (const [label, cmdArgs] of destructiveCases) {
      const r = await runScript("scripts/admin.mjs", cmdArgs, env);
      assert.equal(r.ok, false, `${label} without --yes in non-TTY must fail`);
      assert.ok(r.stderr.includes("--yes"), `${label} stderr must mention --yes: ${r.stderr}`);
    }

    // Confirm nothing was mutated by the refused calls
    const cfgIntact = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    assert.equal(cfgIntact.agents.find((a) => a.id === "noperm")?.tokenSha256, nopermHashBefore);
    assert.ok(cfgIntact.knownSections.includes("private-notes"));
    assert.equal(cfgIntact.rulesText, "独自ルール");
    assert.equal(cfgIntact.ownerSessionEpoch, 0);

    // 7. With --yes, destructive operations execute cleanly (including Bearer re-issue with replaceExisting)
    const reissueOk = await runScript("scripts/admin.mjs", ["agent", "issue-token", "noperm", "--yes"], env);
    assert.equal(reissueOk.ok, true);
    assert.match(reissueOk.stdout, /ctxb_noperm_[A-Za-z0-9_-]+/);
    const cfgAfterReissue = JSON.parse((await storage.get(SYSTEM_CONFIG_KEY)) as string) as SystemConfigV2;
    assert.notEqual(cfgAfterReissue.agents.find((a) => a.id === "noperm")?.tokenSha256, nopermHashBefore);

    const removeOk = await runScript("scripts/admin.mjs", ["agent", "remove", "noperm", "--yes"], env);
    assert.equal(removeOk.ok, true);
    const secRemoveOk = await runScript("scripts/admin.mjs", ["section", "remove", "private-notes", "--yes"], env);
    assert.equal(secRemoveOk.ok, true);
    const rulesResetOk = await runScript("scripts/admin.mjs", ["rules", "reset", "--yes"], env);
    assert.equal(rulesResetOk.ok, true);
    const approveOk = await runScript("scripts/admin.mjs", ["proposal", "approve", "shared", "--yes"], env);
    assert.equal(approveOk.ok, true);
  } finally {
    server.closeAllConnections?.();
    server.close();
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("CLI env precedence: project files (.ctxbase/owner.env > .env) override home files (~/.config/ctxbase/owner.env > env), and env vars / --url override all files", async () => {
  const oc = await import(pathToFileURL(resolve(ROOT, "scripts/lib/owner-client.mjs")).href);
  const rootDir = mkdtempSync(join(tmpdir(), "ctxbase-env-precedence-"));
  const homeDir = join(rootDir, "home");
  const projDir = join(rootDir, "project");
  mkdirSync(join(homeDir, ".config", "ctxbase"), { recursive: true });
  mkdirSync(join(projDir, ".ctxbase"), { recursive: true });

  try {
    writeFileSync(
      join(homeDir, ".config", "ctxbase", "env"),
      "CTXBASE_URL=https://home-env.example.test\nCTXBASE_OWNER_TOKEN=ctxo_home_env\nCTXBASE_HOME_ONLY=from-home-env\n",
      "utf8",
    );
    writeFileSync(
      join(homeDir, ".config", "ctxbase", "owner.env"),
      "CTXBASE_URL=https://home-owner.example.test\nCTXBASE_OWNER_TOKEN=ctxo_home_owner\n",
      "utf8",
    );

    // 1. Only home files present: ~/.config/ctxbase/owner.env > ~/.config/ctxbase/env
    const homeOnly = oc.loadOwnerEnvFiles({ cwd: projDir, home: homeDir });
    assert.equal(homeOnly.CTXBASE_URL, "https://home-owner.example.test");
    assert.equal(homeOnly.CTXBASE_OWNER_TOKEN, "ctxo_home_owner");
    assert.equal(homeOnly.CTXBASE_HOME_ONLY, "from-home-env");

    // 2. Project `.env` overrides home `owner.env`, while preserving unset keys from home
    writeFileSync(
      join(projDir, ".env"),
      "CTXBASE_URL=https://project-dotenv.example.test\n",
      "utf8",
    );
    const withDotEnv = oc.loadOwnerEnvFiles({ cwd: projDir, home: homeDir });
    assert.equal(withDotEnv.CTXBASE_URL, "https://project-dotenv.example.test");
    assert.equal(withDotEnv.CTXBASE_OWNER_TOKEN, "ctxo_home_owner");
    assert.equal(withDotEnv.CTXBASE_HOME_ONLY, "from-home-env");

    // 3. Project `.ctxbase/owner.env` overrides project `.env` and all home files
    writeFileSync(
      join(projDir, ".ctxbase", "owner.env"),
      "CTXBASE_URL=https://project-owner.example.test\nCTXBASE_OWNER_TOKEN=ctxo_project_owner\n",
      "utf8",
    );
    const withProjectOwner = oc.loadOwnerEnvFiles({ cwd: projDir, home: homeDir });
    assert.equal(withProjectOwner.CTXBASE_URL, "https://project-owner.example.test");
    assert.equal(withProjectOwner.CTXBASE_OWNER_TOKEN, "ctxo_project_owner");
    assert.equal(withProjectOwner.CTXBASE_HOME_ONLY, "from-home-env");

    // 4. resolveOwnerConfig: CLI --url > process env > project files > home files
    const fromFiles = oc.resolveOwnerConfig([], { cwd: projDir, home: homeDir, env: {} });
    assert.equal(fromFiles.base, "https://project-owner.example.test");
    assert.equal(fromFiles.ownerToken, "ctxo_project_owner");

    const fromEnv = oc.resolveOwnerConfig([], {
      cwd: projDir,
      home: homeDir,
      env: {
        CTXBASE_URL: "https://env-override.example.test",
        CTXBASE_OWNER_TOKEN: "ctxo_env_override",
      },
    });
    assert.equal(fromEnv.base, "https://env-override.example.test");
    assert.equal(fromEnv.ownerToken, "ctxo_env_override");

    const fromArg = oc.resolveOwnerConfig(["--url", "https://cli-arg.example.test"], {
      cwd: projDir,
      home: homeDir,
      env: {
        CTXBASE_URL: "https://env-override.example.test",
        CTXBASE_OWNER_TOKEN: "ctxo_env_override",
      },
    });
    assert.equal(fromArg.base, "https://cli-arg.example.test");
    assert.equal(fromArg.ownerToken, "ctxo_env_override");
  } finally {
    rmSync(rootDir, { recursive: true, force: true });
  }
});
