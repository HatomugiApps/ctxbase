import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { copyFileSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";

import { VERSION } from "../src/core/index.js";

const execFileAsync = promisify(execFile);

const ROOT = (() => {
  const fromDist = fileURLToPath(new URL("../../", import.meta.url));
  if (existsSync(join(fromDist, "package.json"))) return fromDist;
  return fileURLToPath(new URL("../", import.meta.url));
})();

async function loadScriptModule(relPath: string): Promise<any> {
  const url = pathToFileURL(resolve(ROOT, relPath)).href;
  return await import(url);
}

async function runNodeScript(
  scriptRelPath: string,
  args: string[],
  opts: { cwd?: string; env?: Record<string, string | undefined> } = {},
): Promise<
  { ok: true; stdout: string; stderr: string } | { ok: false; stdout: string; stderr: string; code: number | null }
> {
  try {
    const { stdout, stderr } = await execFileAsync(
      process.execPath,
      [resolve(ROOT, scriptRelPath), ...args],
      {
        cwd: opts.cwd ?? ROOT,
        encoding: "utf8",
        env: { ...process.env, ...opts.env },
      },
    );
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

function createTempProjectDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "ctxbase-bootstrap-test-"));
  copyFileSync(join(ROOT, "wrangler.toml"), join(dir, "wrangler.toml"));
  copyFileSync(join(ROOT, "package.json"), join(dir, "package.json"));
  return dir;
}

interface FakeWranglerState {
  version: string;
  accounts: Array<{ id: string; name: string }>;
  loggedIn: boolean;
  r2NotEnabled: boolean;
  permissionDeniedOn?: string;
  unknownErrorOn?: string;
  bucketExists: boolean;
  bucketHasConfig: boolean;
  bucketObjectCount: number;
  workerExists: boolean;
  secrets: Map<string, string>;
  deployUrl: string | null;
  deployFailOnce: boolean;
  deployAlwaysFail: boolean;
  dryRunFail: boolean;
  secretPutCreatesDummyWorker: boolean;
  secretPutFailOnceFor?: string;
  secretListNotFoundFormat: "legacy" | "wrangler_4_172";
  calls: Array<{ args: string[]; input?: string; accountId?: string; timestamp: number }>;
  events: string[];
}

function makeFakeWrangler(overrides: Partial<FakeWranglerState> = {}) {
  const state: FakeWranglerState = {
    version: "4.172.1",
    accounts: [{ id: "acc_primary_111", name: "Primary Account" }],
    loggedIn: true,
    r2NotEnabled: false,
    bucketExists: false,
    bucketHasConfig: false,
    bucketObjectCount: 0,
    workerExists: false,
    secrets: new Map<string, string>(),
    deployUrl: "https://ctxbase.example.workers.dev",
    deployFailOnce: false,
    deployAlwaysFail: false,
    dryRunFail: false,
    secretPutCreatesDummyWorker: false,
    secretListNotFoundFormat: "legacy",
    calls: [],
    events: [],
    ...overrides,
  };

  const execWrangler = (
    args: string[],
    opts: { input?: string; accountId?: string } = {},
  ): { status: number; stdout: string; stderr: string } => {
    state.calls.push({ args: [...args], input: opts.input, accountId: opts.accountId, timestamp: Date.now() });
    const cmdKey = args.slice(0, 3).join(" ");

    if (args[0] === "--version") {
      return { status: 0, stdout: `${state.version}\n`, stderr: "" };
    }

    if (args[0] === "whoami") {
      assert.ok(args.includes("--json"), "whoami MUST pass --json");
      if (!state.loggedIn) {
        return {
          status: 1,
          stdout: JSON.stringify({ loggedIn: false }),
          stderr: "You are not logged in. Please run `wrangler login`.",
        };
      }
      return {
        status: 0,
        stdout: JSON.stringify({
          loggedIn: true,
          authType: "OAuth",
          email: "owner@example.test",
          accounts: state.accounts,
        }),
        stderr: "",
      };
    }

    if (args[0] === "deploy" && args.includes("--dry-run")) {
      if (state.dryRunFail) {
        return { status: 1, stdout: "", stderr: "Invalid binding configuration in wrangler.toml" };
      }
      return {
        status: 0,
        stdout: "Total Upload: 100 KiB\n--dry-run: exiting now.\n",
        stderr: "",
      };
    }

    if (args[0] === "r2" && args[1] === "bucket" && args[2] === "list") {
      throw new Error("FORBIDDEN: bootstrap must NEVER use `r2 bucket list` substring matching");
    }

    if (args[0] === "r2" && args[1] === "bucket" && args[2] === "info") {
      assert.ok(args.includes("--json"), "r2 bucket info MUST pass --json");
      if (state.permissionDeniedOn === "r2_bucket_info") {
        return { status: 1, stdout: "", stderr: "Authentication error [code: 10000]" };
      }
      if (state.unknownErrorOn === "r2_bucket_info") {
        return { status: 1, stdout: "", stderr: "Unexpected upstream gateway timeout 504" };
      }
      if (state.r2NotEnabled) {
        return {
          status: 1,
          stdout: "",
          stderr: "Please enable R2 through the Cloudflare Dashboard. [code: 10042]",
        };
      }
      if (!state.bucketExists) {
        return {
          status: 1,
          stdout: "",
          stderr: "The specified bucket does not exist. [code: 10006]",
        };
      }
      const bucketName = args[3];
      return {
        status: 0,
        stdout: JSON.stringify({
          name: bucketName,
          creation_date: "2026-12-10T00:00:00Z",
          object_count: state.bucketObjectCount,
        }),
        stderr: "",
      };
    }

    if (args[0] === "r2" && args[1] === "bucket" && args[2] === "create") {
      if (state.r2NotEnabled) {
        return {
          status: 1,
          stdout: "",
          stderr: "Please enable R2 through the Cloudflare Dashboard. [code: 10042]",
        };
      }
      state.bucketExists = true;
      state.events.push(`r2_bucket_create:${args[3]}`);
      return { status: 0, stdout: `Created bucket '${args[3]}'\n`, stderr: "" };
    }

    if (args[0] === "r2" && args[1] === "object" && args[2] === "get") {
      assert.ok(args.includes("--remote"), "r2 object get MUST pass --remote");
      assert.ok(args.includes("--pipe"), "r2 object get MUST pass --pipe");
      if (!state.bucketExists || !state.bucketHasConfig) {
        return {
          status: 1,
          stdout: "",
          stderr: "The specified key does not exist. [code: 10007]",
        };
      }
      return { status: 0, stdout: JSON.stringify({ schemaVersion: 2 }), stderr: "" };
    }

    if (args[0] === "deployments" && args[1] === "list") {
      assert.ok(args.includes("--json"), "deployments list MUST pass --json");
      if (state.unknownErrorOn === "deployments_list") {
        return { status: 1, stdout: "", stderr: "Internal server error (502)" };
      }
      if (!state.workerExists) {
        return {
          status: 1,
          stdout: "",
          stderr: "workers.api.error.script_not_found [code: 10007]",
        };
      }
      return {
        status: 0,
        stdout: JSON.stringify([{ id: "dep_001", created_on: "2026-12-10T00:00:00Z" }]),
        stderr: "",
      };
    }

    if (args[0] === "secret" && args[1] === "list") {
      const fmtIdx = args.indexOf("--format");
      assert.ok(fmtIdx >= 0 && args[fmtIdx + 1] === "json", "secret list MUST pass --format json (NOT --json)");
      assert.ok(!args.includes("--json"), "secret list MUST NOT use --json");
      if (state.unknownErrorOn === "secret_list") {
        return { status: 1, stdout: "", stderr: "Network connection reset" };
      }
      if (!state.workerExists && state.secrets.size === 0) {
        if (state.secretListNotFoundFormat === "wrangler_4_172") {
          const nameIdx = args.indexOf("--name");
          const workerName = nameIdx >= 0 && args[nameIdx + 1] ? args[nameIdx + 1]! : "ctxbase";
          return {
            status: 1,
            stdout: "",
            stderr: `✘ [ERROR] Worker "${workerName}" not found.\n\n  If this is a new Worker, run \`wrangler deploy\` first to create it.\n  Otherwise, check that the Worker name is correct and you're logged into the right account.\n`,
          };
        }
        return {
          status: 1,
          stdout: "",
          stderr: "workers.api.error.script_not_found [code: 10007]",
        };
      }
      const list = [...state.secrets.keys()].map((name) => ({ name, type: "secret_text" }));
      return { status: 0, stdout: JSON.stringify(list), stderr: "" };
    }

    if (args[0] === "secret" && args[1] === "put") {
      const secretName = args[2]!;
      if (state.secretPutFailOnceFor === secretName) {
        state.secretPutFailOnceFor = undefined;
        return { status: 1, stdout: "", stderr: `Transient failure uploading secret ${secretName}` };
      }
      if (state.secretPutCreatesDummyWorker && !state.workerExists) {
        // Wrangler 4.172.1 implicitly creates an empty dummy Worker (`export default { fetch() {} }`)
        // when `wrangler secret put` targets a Worker that has not been deployed yet.
        state.workerExists = true;
      }
      state.secrets.set(secretName, opts.input ?? "");
      state.events.push(`secret_put:${secretName}`);
      return { status: 0, stdout: `Success! Uploaded secret ${secretName}\n`, stderr: "" };
    }

    if (args[0] === "deploy") {
      state.events.push("deploy");
      if (state.deployAlwaysFail) {
        return { status: 1, stdout: "", stderr: "Failed to publish Worker script" };
      }
      if (state.deployFailOnce) {
        state.deployFailOnce = false;
        return { status: 1, stdout: "", stderr: "Transient deploy upload error" };
      }
      state.workerExists = true;
      const out = state.deployUrl
        ? `Published ctxbase\n  ${state.deployUrl}\nCurrent Deployment ID: dep_new_001\n`
        : "Published ctxbase\nCurrent Deployment ID: dep_new_001\n";
      return { status: 0, stdout: out, stderr: "" };
    }

    throw new Error(`Unexpected fake wrangler command: ${cmdKey} (${args.join(" ")})`);
  };

  return { state, execWrangler };
}

function makeFakeFetch(
  state: FakeWranglerState,
  opts: {
    healthStatus?: number;
    healthVersion?: string;
    diagStatus?: number;
    diagOverrides?: Record<string, unknown>;
    failHealthTimes?: number;
  } = {},
) {
  let healthAttempts = 0;
  return async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const pathname = new URL(url).pathname;

    if (pathname === "/health") {
      healthAttempts++;
      if (opts.failHealthTimes && healthAttempts <= opts.failHealthTimes) {
        return new Response("warming up", { status: 503 });
      }
      const status = opts.healthStatus ?? 200;
      return new Response(
        JSON.stringify({ ok: true, version: opts.healthVersion ?? VERSION }),
        { status, headers: { "content-type": "application/json; charset=utf-8" } },
      );
    }

    if (pathname === "/setup/diagnostics") {
      const auth = String((init?.headers as Record<string, string> | undefined)?.authorization ?? "");
      const m = auth.match(/^Bearer\s+(.+)$/i);
      const providedToken = m?.[1] ?? "";
      const providedHash = providedToken ? createHash("sha256").update(providedToken).digest("hex") : "";
      const expectedHash = state.secrets.get("CTXBASE_OWNER_TOKEN_HASH") ?? "";
      if (!expectedHash || providedHash !== expectedHash) {
        return new Response(JSON.stringify({ error: "unauthorized" }), {
          status: 401,
          headers: { "content-type": "application/json" },
        });
      }
      const status = opts.diagStatus ?? 200;
      const body = {
        version: VERSION,
        configState: "absent",
        schemaVersion: null,
        r2: { ok: true, objectCount: 0 },
        durableObject: { configured: true, ok: true, mode: "durable_object", section: "shared" },
        rateLimitBindings: { ok: true, missing: [] },
        bindings: {
          ownerTokenHashConfigured: true,
          legacyConfigSecretPresent: false,
        },
        migration: {
          required: false,
          dataFormat: null,
        },
        ...(opts.diagOverrides ?? {}),
      };
      return new Response(JSON.stringify(body), {
        status,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }

    return new Response("not found", { status: 404 });
  };
}

function makeFakeTty(answers: string[]): { stdin: PassThrough & { isTTY: boolean }; stdout: PassThrough } {
  const stdin = new PassThrough() as PassThrough & { isTTY: boolean };
  stdin.isTTY = true;
  const stdout = new PassThrough();
  let idx = 0;
  stdout.on("data", (chunk: Buffer | string) => {
    const s = String(chunk);
    if (s.includes("[y/N]:") && idx < answers.length) {
      const next = answers[idx++]!;
      setImmediate(() => stdin.write(`${next}\n`));
    }
  });
  return { stdin, stdout };
}

// --- 1. project-config.mjs & wrangler.mjs unit tests ---

test("project-config: reads repository wrangler.toml read-only and validates all required bindings and fixed rate-limit namespace_ids", async () => {
  const pc = await loadScriptModule("scripts/lib/project-config.mjs");
  const before = readFileSync(join(ROOT, "wrangler.toml"), "utf8");

  const cfg = pc.loadProjectConfig({ cwd: ROOT });
  assert.equal(cfg.workerName, "ctxbase");
  assert.equal(cfg.bucketName, "ctxbase");
  assert.equal(cfg.r2Binding, "CTXBASE_R2");
  assert.match(cfg.compatibilityDate, /^\d{4}-\d{2}-\d{2}$/);
  assert.equal(cfg.rateLimits.length, 5);
  assert.deepEqual(
    cfg.rateLimits.map((r: any) => [r.name, r.namespaceId]),
    [
      ["PUBLIC_RATE_LIMITER", "1001"],
      ["AUTH_RATE_LIMITER", "1002"],
      ["MCP_RATE_LIMITER", "1003"],
      ["EXPENSIVE_RATE_LIMITER", "1004"],
      ["OWNER_TRANSFER_RATE_LIMITER", "1005"],
    ],
  );

  // Must NEVER mutate wrangler.toml
  assert.equal(readFileSync(join(ROOT, "wrangler.toml"), "utf8"), before);

  // Bad namespace_id must fail closed
  const badParsed = pc.parseWranglerToml(before.replace('namespace_id = "1003"', 'namespace_id = "9999"'));
  const badCfg = pc.extractProjectConfig(badParsed);
  const badVal = pc.validateProjectConfig(badCfg);
  assert.equal(badVal.ok, false);
  assert.ok(badVal.issues.some((i: string) => i.includes("MCP_RATE_LIMITER") && i.includes("1003")));
});

test("wrangler.mjs fixtures: parses secret list --format json, distinguishes not_found vs permission_denied vs r2_not_enabled, and fails closed on unknown errors", async () => {
  const wm = await loadScriptModule("scripts/lib/wrangler.mjs");

  // Banner + JSON array fixture for `secret list --format json`
  const secretListFixture = `\n ⛅️ wrangler 4.158.0\n[\n  {"name":"CTXBASE_OWNER_TOKEN_HASH","type":"secret_text"},\n  {"name":"CTXBASE_OAUTH_SECRET","type":"secret_text"}\n]\n`;
  const parsedSecrets = wm.parseWranglerJson(secretListFixture, "wrangler secret list --format json");
  assert.equal(parsedSecrets.length, 2);
  assert.equal(parsedSecrets[0].name, "CTXBASE_OWNER_TOKEN_HASH");

  // Malformed JSON fails closed
  assert.throws(() => wm.parseWranglerJson("not json at all", "test"), { code: "invalid_json" });

  // Error classification fixtures (including Wrangler 4 `whoami --json` returning `{"loggedIn":false}` with exit 1)
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: '{"loggedIn":false}\n', stderr: "" }, "whoami").kind,
    "not_logged_in",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "The specified bucket does not exist. [code: 10006]" }, "r2_bucket_info").kind,
    "not_found",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "Please enable R2 through the Cloudflare Dashboard. [code: 10042]" }, "r2_bucket_info").kind,
    "r2_not_enabled",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "Authentication error [code: 10000]" }, "r2_bucket_info").kind,
    "permission_denied",
  );
  // Unknown error MUST NEVER be misclassified as not_found (fail-closed)
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "502 Bad Gateway from edge" }, "r2_bucket_info").kind,
    "unknown",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "502 Bad Gateway from edge" }, "deployments_list").kind,
    "unknown",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "502 Bad Gateway from edge" }, "secret_list").kind,
    "unknown",
  );
  // Unrelated "not found" messages must stay fail-closed (`unknown`)
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "workers delegation directory not found" }, "secret_list").kind,
    "unknown",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: "Invalid Worker configuration: file not found" }, "deployments_list").kind,
    "unknown",
  );

  // Wrangler 4.172.1 actual error wording when Worker does not exist (no [code: 10007] in stderr)
  const wrangler4172NotFound = `✘ [ERROR] Worker "ctxbase-e2e" not found.\n\n  If this is a new Worker, run \`wrangler deploy\` first to create it.\n  Otherwise, check that the Worker name is correct and you're logged into the right account.\n`;
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: wrangler4172NotFound }, "secret_list").kind,
    "not_found",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: wrangler4172NotFound }, "deployments_list").kind,
    "not_found",
  );
  assert.equal(
    wm.classifyWranglerFailure(
      { status: 1, stdout: "", stderr: '✘ [ERROR] Worker "ctxbase-e2e" (env: staging) not found.' },
      "secret_list",
    ).kind,
    "not_found",
  );
  assert.equal(
    wm.classifyWranglerFailure(
      { status: 1, stdout: "", stderr: 'The Worker "ctxbase-e2e" was not found in your account.' },
      "deployments_list",
    ).kind,
    "not_found",
  );
  assert.equal(
    wm.classifyWranglerFailure(
      { status: 1, stdout: "", stderr: "workers.api.error.service_not_found [code: 10090]" },
      "secret_list",
    ).kind,
    "not_found",
  );

  // Deploy URL extraction ignores docs/telemetry links and handles missing URL
  assert.equal(
    wm.extractDeployUrl(
      "Learn more at https://developers.cloudflare.com/workers/\nPublished ctxbase\n  https://ctxbase.my-sub.workers.dev\n",
    ),
    "https://ctxbase.my-sub.workers.dev",
  );
  assert.equal(
    wm.extractDeployUrl("Learn more at https://github.com/cloudflare/workers-sdk\nPublished ctxbase\n"),
    null,
  );
});

test("wrangler.mjs ANSI regression: strips ANSI escape sequences before classifying Worker not_found (secret_list & deployments_list), keeps unrelated not found fail-closed, and handles colored outputs across parsers", async () => {
  const wm = await loadScriptModule("scripts/lib/wrangler.mjs");
  const bs = await loadScriptModule("scripts/bootstrap.mjs");

  // Exact Wrangler 4.172.1 WSL stderr fixture emitted even with NO_COLOR=1
  const ansiWorkerNotFound =
    '\u001b[31m✘ \u001b[41;31m[\u001b[41;97mERROR\u001b[41;31m]\u001b[0m \u001b[1mWorker "ctxbase-e2e-20261211" not found.\u001b[0m\n';

  assert.equal(
    wm.stripAnsi(ansiWorkerNotFound),
    '✘ [ERROR] Worker "ctxbase-e2e-20261211" not found.\n',
  );
  // OSC 8 hyperlinks (BEL and ST terminators) and CSI sequences are stripped cleanly
  assert.equal(
    wm.stripAnsi(
      "\u001b]8;;https://developers.cloudflare.com/workers/\u0007Cloudflare Docs\u001b]8;;\u0007 / \u001b]8;;https://example.test\u001b\\Link\u001b]8;;\u001b\\",
    ),
    "Cloudflare Docs / Link",
  );

  // Both secret_list and deployments_list MUST classify ANSI-wrapped Worker not found as `not_found`
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: ansiWorkerNotFound }, "secret_list").kind,
    "not_found",
  );
  assert.equal(
    wm.classifyWranglerFailure({ status: 1, stdout: "", stderr: ansiWorkerNotFound }, "deployments_list").kind,
    "not_found",
  );

  // ANSI-wrapped unrelated "not found" messages (config file / directory) MUST stay fail-closed (`unknown`)
  const ansiConfigNotFound =
    "\u001b[31m✘ \u001b[41;31m[\u001b[41;97mERROR\u001b[41;31m]\u001b[0m \u001b[1mInvalid Worker configuration: wrangler.toml not found.\u001b[0m\n";
  const ansiDirNotFound =
    "\u001b[31m✘ \u001b[41;31m[\u001b[41;97mERROR\u001b[41;31m]\u001b[0m \u001b[1mworkers delegation directory not found.\u001b[0m\n";
  for (const stderr of [ansiConfigNotFound, ansiDirNotFound]) {
    assert.equal(
      wm.classifyWranglerFailure({ status: 1, stdout: "", stderr }, "secret_list").kind,
      "unknown",
    );
    assert.equal(
      wm.classifyWranglerFailure({ status: 1, stdout: "", stderr }, "deployments_list").kind,
      "unknown",
    );
  }

  // Other Wrangler output parsers/extractors also handle ANSI escape sequences safely via shared stripAnsi()
  assert.deepEqual(
    [
      ...wm.extractCloudflareErrorCodes(
        "\u001b[31mThe specified bucket does not exist. [code: \u001b[1m10006\u001b[0m]\u001b[0m",
      ),
    ],
    [10006],
  );
  assert.equal(
    wm.classifyWranglerFailure(
      { status: 1, stdout: '\u001b[33m{"loggedIn":false}\u001b[0m\n', stderr: "" },
      "whoami",
    ).kind,
    "not_logged_in",
  );
  assert.deepEqual(
    wm.parseWranglerJson(
      '\u001b[33m ⛅️ wrangler 4.172.1\u001b[0m\n\u001b[32m[{"name":"CTXBASE_OAUTH_SECRET","type":"secret_text"}]\u001b[0m\n',
      "wrangler secret list --format json",
    ),
    [{ name: "CTXBASE_OAUTH_SECRET", type: "secret_text" }],
  );
  assert.equal(
    wm.extractDeployUrl(
      "\u001b[32mPublished ctxbase\u001b[0m\n  \u001b]8;;https://developers.cloudflare.com/workers/\u0007docs\u001b]8;;\u0007\n  \u001b[1;36mhttps://ctxbase.my-sub.workers.dev\u001b[0m\n",
    ),
    "https://ctxbase.my-sub.workers.dev",
  );
  assert.equal(wm.parseSemver("\u001b[38;5;208m4.172.1\u001b[0m\n")?.raw, "4.172.1");
  assert.equal(
    wm.sanitizeSensitiveText("\u001b[1mctxo_secretTokenValue123456\u001b[0m"),
    "[REDACTED_TOKEN]",
  );

  // End-to-end bootstrap --dry-run succeeds as `fresh` when secret list & deployments list emit ANSI Worker not found
  const dir = createTempProjectDir();
  try {
    const baseFake = makeFakeWrangler();
    const ansiExec = (args: string[], opts: any) => {
      if (args[0] === "secret" && args[1] === "list") {
        return { status: 1, stdout: "", stderr: ansiWorkerNotFound };
      }
      if (args[0] === "deployments" && args[1] === "list") {
        return { status: 1, stdout: "", stderr: ansiWorkerNotFound };
      }
      return baseFake.execWrangler(args, opts);
    };
    const dryRes = await bs.runBootstrapCli(["--dry-run"], {
      cwd: dir,
      env: {},
      execWrangler: ansiExec,
      log: () => {},
    });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.state, "fresh");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- 2. Pure state classification tests ---

test("classifyBootstrapState: accurately separates fresh, resumable, already_built, and all conflict cases", async () => {
  const bs = await loadScriptModule("scripts/bootstrap.mjs");
  const target = { accountId: "acc_1", workerName: "ctxbase", bucketName: "ctxbase" };

  // 1. Fresh
  const fresh = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: false, bucketHasConfig: false, workerExists: false, secretNames: [] },
    localState: null,
  });
  assert.equal(fresh.state, "fresh");
  assert.deepEqual(fresh.missing, { bucket: true, ownerTokenHash: true, oauthSecret: true, deploy: true, verify: true });

  // 2. Resumable: bucket only + matching state file
  const bucketOnly = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: true, bucketHasConfig: false, workerExists: false, secretNames: [] },
    localState: { accountId: "acc_1", workerName: "ctxbase", bucketName: "ctxbase", completedSteps: ["bucket"], url: null },
  });
  assert.equal(bucketOnly.state, "resumable");
  assert.equal(bucketOnly.missing.bucket, false);
  assert.equal(bucketOnly.missing.ownerTokenHash, true);

  // 3. Resumable: partial secret + matching state file
  const partialSecret = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: true, bucketHasConfig: false, workerExists: false, secretNames: ["CTXBASE_OWNER_TOKEN_HASH"] },
    localState: { accountId: "acc_1", workerName: "ctxbase", bucketName: "ctxbase", completedSteps: ["bucket"], url: null },
  });
  assert.equal(partialSecret.state, "resumable");
  assert.equal(partialSecret.missing.ownerTokenHash, false);
  assert.equal(partialSecret.missing.oauthSecret, true);

  // 4. Resumable: deploy succeeded, verification pending
  const verifyPending = bs.classifyBootstrapState({
    target,
    remote: {
      bucketExists: true,
      bucketHasConfig: false,
      workerExists: true,
      secretNames: ["CTXBASE_OWNER_TOKEN_HASH", "CTXBASE_OAUTH_SECRET"],
    },
    localState: {
      accountId: "acc_1",
      workerName: "ctxbase",
      bucketName: "ctxbase",
      completedSteps: ["bucket", "secrets", "deploy"],
      url: "https://ctxbase.example.workers.dev",
    },
  });
  assert.equal(verifyPending.state, "resumable");
  assert.equal(verifyPending.reason, "verification_pending");
  assert.equal(verifyPending.missing.deploy, false);
  assert.equal(verifyPending.missing.verify, true);

  // 4b. Resumable: dummy Worker implicitly created by Wrangler 4.172.1 `secret put` before real deploy
  // Case i: interrupted right after Step 5b (only CTXBASE_OWNER_TOKEN_HASH set, no "deploy" in completedSteps)
  const dummyAfterStep5b = bs.classifyBootstrapState({
    target,
    remote: {
      bucketExists: true,
      bucketHasConfig: false,
      workerExists: true,
      secretNames: ["CTXBASE_OWNER_TOKEN_HASH"],
    },
    localState: {
      accountId: "acc_1",
      workerName: "ctxbase",
      bucketName: "ctxbase",
      completedSteps: ["bucket"],
      url: null,
    },
  });
  assert.equal(dummyAfterStep5b.state, "resumable");
  assert.equal(dummyAfterStep5b.missing.bucket, false);
  assert.equal(dummyAfterStep5b.missing.ownerTokenHash, false);
  assert.equal(dummyAfterStep5b.missing.oauthSecret, true);
  assert.equal(dummyAfterStep5b.missing.deploy, true, "dummy Worker without completed deploy must require real deploy");
  assert.equal(dummyAfterStep5b.missing.verify, true);

  // Case ii: interrupted right after Step 5c (both Secrets set, dummy Worker exists, no "deploy" in completedSteps)
  const dummyAfterStep5c = bs.classifyBootstrapState({
    target,
    remote: {
      bucketExists: true,
      bucketHasConfig: false,
      workerExists: true,
      secretNames: ["CTXBASE_OWNER_TOKEN_HASH", "CTXBASE_OAUTH_SECRET"],
    },
    localState: {
      accountId: "acc_1",
      workerName: "ctxbase",
      bucketName: "ctxbase",
      completedSteps: ["bucket", "secrets"],
      url: null,
    },
  });
  assert.equal(dummyAfterStep5c.state, "resumable");
  assert.equal(dummyAfterStep5c.reason, "deploy_pending");
  assert.equal(dummyAfterStep5c.missing.bucket, false);
  assert.equal(dummyAfterStep5c.missing.ownerTokenHash, false);
  assert.equal(dummyAfterStep5c.missing.oauthSecret, false);
  assert.equal(dummyAfterStep5c.missing.deploy, true, "both secrets + dummy Worker without deploy step must still deploy");
  assert.equal(dummyAfterStep5c.missing.verify, true);

  // Case iii: existing configured bucket + all resources + stale state without "deploy" -> already_built (protect live env)
  const liveWithStaleState = bs.classifyBootstrapState({
    target,
    remote: {
      bucketExists: true,
      bucketHasConfig: true,
      workerExists: true,
      secretNames: ["CTXBASE_OWNER_TOKEN_HASH", "CTXBASE_OAUTH_SECRET"],
    },
    localState: {
      accountId: "acc_1",
      workerName: "ctxbase",
      bucketName: "ctxbase",
      completedSteps: ["bucket", "secrets"],
      url: null,
    },
  });
  assert.equal(liveWithStaleState.state, "already_built");

  // 5. Already built
  const built = bs.classifyBootstrapState({
    target,
    remote: {
      bucketExists: true,
      bucketHasConfig: true,
      workerExists: true,
      secretNames: ["CTXBASE_OWNER_TOKEN_HASH", "CTXBASE_OAUTH_SECRET"],
    },
    localState: null,
  });
  assert.equal(built.state, "already_built");

  // 6. Conflicts:
  // 6a. Different account in state file
  const diffAcc = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: false, bucketHasConfig: false, workerExists: false, secretNames: [] },
    localState: { accountId: "acc_OTHER", workerName: "ctxbase", bucketName: "ctxbase", completedSteps: ["bucket"], url: null },
  });
  assert.equal(diffAcc.state, "conflict");
  assert.equal(diffAcc.reason, "state_file_mismatch");

  // 6b. Bucket with _system/config.json but no Worker
  const cfgNoWorker = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: true, bucketHasConfig: true, workerExists: false, secretNames: [] },
    localState: { accountId: "acc_1", workerName: "ctxbase", bucketName: "ctxbase", completedSteps: ["bucket"], url: null },
  });
  assert.equal(cfgNoWorker.state, "conflict");
  assert.equal(cfgNoWorker.reason, "bucket_with_config_without_worker");

  // 6c. Worker without bucket
  const workerNoBucket = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: false, bucketHasConfig: false, workerExists: true, secretNames: ["CTXBASE_OWNER_TOKEN_HASH"] },
    localState: null,
  });
  assert.equal(workerNoBucket.state, "conflict");
  assert.equal(workerNoBucket.reason, "worker_without_bucket");

  // 6d. Partial resources without local state file (refuses silent adoption)
  const partialNoState = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: true, bucketHasConfig: false, workerExists: false, secretNames: [] },
    localState: null,
  });
  assert.equal(partialNoState.state, "conflict");
  assert.equal(partialNoState.reason, "partial_without_state_file");

  // 6e. Legacy CTXBASE_CONFIG present without v0.2 owner hash
  const legacySecret = bs.classifyBootstrapState({
    target,
    remote: { bucketExists: true, bucketHasConfig: false, workerExists: true, secretNames: ["CTXBASE_CONFIG", "CTXBASE_OAUTH_SECRET"] },
    localState: null,
  });
  assert.equal(legacySecret.state, "conflict");
  assert.equal(legacySecret.reason, "legacy_config_secret_present");
});

// --- 3. Prerequisites, R2-not-enabled, CTXBASE_BUCKET rejection, dry-run safety ---

test("bootstrap: enforces Node 22.12+, Wrangler 4.36+, multiple-account pinning, R2-not-enabled guidance, rejects CTXBASE_BUCKET, and dry-run never generates tokens", async () => {
  const bs = await loadScriptModule("scripts/bootstrap.mjs");
  const dir = createTempProjectDir();
  try {
    // CTXBASE_BUCKET env override is strictly rejected
    await assert.rejects(
      () =>
        bs.runBootstrapCli(["--dry-run"], {
          cwd: dir,
          env: { CTXBASE_BUCKET: "custom-override" },
          log: () => {},
        }),
      (err: any) => err.category === "prerequisite_error" && err.message.includes("CTXBASE_BUCKET"),
    );

    // Node < 22.12.0 rejected (both older major and early 22.x before Wrangler's minimum)
    for (const badNode of ["20.18.0", "22.0.0", "22.11.9"]) {
      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--dry-run"], {
            cwd: dir,
            env: {},
            nodeVersion: badNode,
            log: () => {},
          }),
        (err: any) => err.category === "prerequisite_error" && err.message.includes("22.12.0"),
      );
    }

    // Wrangler < 4.36 rejected (also proves Node 22.12.0 passes the Node version gate)
    const oldW = makeFakeWrangler({ version: "3.99.0" });
    await assert.rejects(
      () =>
        bs.runBootstrapCli(["--dry-run"], {
          cwd: dir,
          env: {},
          nodeVersion: "22.12.0",
          execWrangler: oldW.execWrangler,
          log: () => {},
        }),
      (err: any) => err.category === "prerequisite_error" && err.message.includes("4.36.0"),
    );

    // Multiple accounts without CLOUDFLARE_ACCOUNT_ID stops with guidance
    const multiW = makeFakeWrangler({
      accounts: [
        { id: "acc_a", name: "Work" },
        { id: "acc_b", name: "Personal" },
      ],
    });
    await assert.rejects(
      () =>
        bs.runBootstrapCli(["--dry-run"], {
          cwd: dir,
          env: {},
          execWrangler: multiW.execWrangler,
          log: () => {},
        }),
      (err: any) => err.category === "multiple_accounts" && err.message.includes("CLOUDFLARE_ACCOUNT_ID"),
    );

    // R2 not enabled directs to Cloudflare Dashboard R2 overview
    const noR2 = makeFakeWrangler({ r2NotEnabled: true });
    await assert.rejects(
      () =>
        bs.runBootstrapCli(["--dry-run"], {
          cwd: dir,
          env: {},
          execWrangler: noR2.execWrangler,
          log: () => {},
        }),
      (err: any) =>
        err.category === "r2_not_enabled" && err.message.includes("dash.cloudflare.com"),
    );

    // Unknown error during r2 bucket info fails closed (does NOT treat as fresh)
    const unknownW = makeFakeWrangler({ unknownErrorOn: "r2_bucket_info" });
    await assert.rejects(
      () =>
        bs.runBootstrapCli(["--dry-run"], {
          cwd: dir,
          env: {},
          execWrangler: unknownW.execWrangler,
          log: () => {},
        }),
      (err: any) => err.category === "inspect_failed",
    );

    // --dry-run generates NO token, prints NO `ctxo_`, and creates NO state file or remote resource
    const freshW = makeFakeWrangler();
    const dryLogs: string[] = [];
    const dryRes = await bs.runBootstrapCli(["--dry-run"], {
      cwd: dir,
      env: {},
      execWrangler: freshW.execWrangler,
      log: (l: string) => dryLogs.push(l),
    });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.dryRun, true);
    assert.equal(dryRes.state, "fresh");
    assert.ok(!dryLogs.join("\n").includes("ctxo_"), "dry-run must NEVER generate or display an owner token");
    assert.equal(existsSync(join(dir, ".ctxbase", "bootstrap-state.json")), false);
    assert.equal(freshW.state.events.length, 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- 4. Integration: fresh, token save-confirmation ordering, bucket-only, partial secret, deploy fail -> resume, already_built, conflict ---

test("integration: fresh bootstrap displays owner token & confirms save BEFORE secret put, verifies /health + /setup/diagnostics, and stores zero secrets in state file", async () => {
  const bs = await loadScriptModule("scripts/bootstrap.mjs");
  const dir = createTempProjectDir();
  const origToml = readFileSync(join(dir, "wrangler.toml"), "utf8");
  try {
    // 4a. Interactive save-confirmation declined -> aborts BEFORE any `secret put`
    const declineW = makeFakeWrangler();
    const declineLogs: string[] = [];
    const ttyDecline = makeFakeTty(["y", "n"]);
    const declineRes = await bs.runBootstrapCli([], {
      cwd: dir,
      env: {},
      execWrangler: declineW.execWrangler,
      fetchImpl: makeFakeFetch(declineW.state),
      stdin: ttyDecline.stdin,
      stdout: ttyDecline.stdout,
      log: (l: string) => declineLogs.push(l),
      verifyRetryDelayMs: 0,
    });
    assert.equal(declineRes.ok, false);
    assert.equal(declineRes.cancelled, true);
    assert.equal(declineRes.secretRegistered, false);
    assert.equal(declineW.state.secrets.size, 0, "declining token save confirmation MUST NOT register any Secret");
    assert.ok(declineLogs.some((l) => l.includes("ctxo_")), "token was displayed before save confirmation");

    // 4b. Fresh interactive run with save confirmation accepted -> token shown BEFORE secret put
    const freshDir = createTempProjectDir();
    try {
      const freshW = makeFakeWrangler();
      const timeline: string[] = [];
      const ttyAccept = makeFakeTty(["y", "y"]);
      const origExec = freshW.execWrangler;
      const wrappedExec = (args: string[], opts: any) => {
        if (args[0] === "secret" && args[1] === "put") {
          timeline.push(`wrangler:secret_put:${args[2]}`);
        }
        return origExec(args, opts);
      };

      const res = await bs.runBootstrapCli([], {
        cwd: freshDir,
        env: {},
        execWrangler: wrappedExec,
        fetchImpl: makeFakeFetch(freshW.state, { failHealthTimes: 1 }), // also tests retry!
        stdin: ttyAccept.stdin,
        stdout: ttyAccept.stdout,
        log: (l: string) => {
          if (l.includes("ctxo_")) timeline.push("log:owner_token_displayed");
        },
        verifyMaxAttempts: 3,
        verifyRetryDelayMs: 0,
      });

      assert.equal(res.ok, true);
      assert.equal(res.state, "fresh");
      assert.equal(res.setupUrl, "https://ctxbase.example.workers.dev/setup");
      assert.equal(res.verify.attempts, 2, "must succeed after retry when 1st /health returns 503");

      const displayIdx = timeline.indexOf("log:owner_token_displayed");
      const hashPutIdx = timeline.indexOf("wrangler:secret_put:CTXBASE_OWNER_TOKEN_HASH");
      const oauthPutIdx = timeline.indexOf("wrangler:secret_put:CTXBASE_OAUTH_SECRET");
      assert.ok(displayIdx >= 0 && hashPutIdx > displayIdx, "owner token MUST be displayed BEFORE CTXBASE_OWNER_TOKEN_HASH put");
      assert.ok(oauthPutIdx > hashPutIdx);

      // Owner secret put receives SHA-256 hex only, never plaintext `ctxo_...`
      const storedHash = freshW.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH") ?? "";
      assert.match(storedHash, /^[0-9a-f]{64}$/);

      // State file has ONLY non-sensitive metadata
      const stateRaw = readFileSync(join(freshDir, ".ctxbase", "bootstrap-state.json"), "utf8");
      const stateJson = JSON.parse(stateRaw);
      assert.equal(stateJson.accountId, "acc_primary_111");
      assert.equal(stateJson.workerName, "ctxbase");
      assert.equal(stateJson.bucketName, "ctxbase");
      assert.equal(stateJson.url, "https://ctxbase.example.workers.dev");
      assert.ok(stateJson.completedSteps.includes("verified"));
      assert.ok(!stateRaw.includes("ctxo_"));
      assert.ok(!stateRaw.includes(storedHash));
      assert.ok(!stateRaw.includes(freshW.state.secrets.get("CTXBASE_OAUTH_SECRET")!));

      // Git-tracked wrangler.toml was never modified
      assert.equal(readFileSync(join(freshDir, "wrangler.toml"), "utf8"), origToml);
    } finally {
      rmSync(freshDir, { recursive: true, force: true });
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("integration: bucket-only, partial secret (with reset-owner-token guidance), deploy failure -> resume without recreating secrets, already_built, and conflict", async () => {
  const bs = await loadScriptModule("scripts/bootstrap.mjs");

  // Scenario A: bucket-only resumable
  {
    const dir = createTempProjectDir();
    try {
      bs.saveBootstrapState(dir, {
        accountId: "acc_primary_111",
        workerName: "ctxbase",
        bucketName: "ctxbase",
        completedSteps: ["bucket"],
        url: null,
      });
      const fake = makeFakeWrangler({ bucketExists: true });
      const res = await bs.runBootstrapCli(["--yes"], {
        cwd: dir,
        env: {},
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: () => {},
        verifyRetryDelayMs: 0,
      });
      assert.equal(res.ok, true);
      assert.equal(res.state, "resumable");
      assert.ok(!fake.state.events.includes("r2_bucket_create:ctxbase"), "existing bucket must not be recreated");
      assert.ok(fake.state.events.includes("secret_put:CTXBASE_OWNER_TOKEN_HASH"));
      assert.ok(fake.state.events.includes("secret_put:CTXBASE_OAUTH_SECRET"));
      assert.ok(fake.state.events.includes("deploy"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario B: partial secret (CTXBASE_OWNER_TOKEN_HASH already set, CTXBASE_OAUTH_SECRET missing)
  {
    const dir = createTempProjectDir();
    try {
      const savedOwnerToken = "ctxo_previously_saved_owner_token_123456";
      const savedOwnerHash = createHash("sha256").update(savedOwnerToken).digest("hex");
      bs.saveBootstrapState(dir, {
        accountId: "acc_primary_111",
        workerName: "ctxbase",
        bucketName: "ctxbase",
        completedSteps: ["bucket"],
        url: null,
      });
      const fake = makeFakeWrangler({
        bucketExists: true,
        secrets: new Map([["CTXBASE_OWNER_TOKEN_HASH", savedOwnerHash]]),
      });

      // Without CTXBASE_OWNER_TOKEN -> MUST NOT recreate owner hash; directs to reset-owner-token
      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            fetchImpl: makeFakeFetch(fake.state),
            log: () => {},
            verifyRetryDelayMs: 0,
          }),
        (err: any) =>
          err.category === "owner_token_required_for_resume" && err.message.includes("reset-owner-token"),
      );
      assert.equal(fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH"), savedOwnerHash);
      assert.equal(fake.state.events.length, 0);

      // With saved CTXBASE_OWNER_TOKEN -> completes missing OAUTH secret + deploy WITHOUT touching owner hash
      const res = await bs.runBootstrapCli(["--yes"], {
        cwd: dir,
        env: { CTXBASE_OWNER_TOKEN: savedOwnerToken },
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: () => {},
        verifyRetryDelayMs: 0,
      });
      assert.equal(res.ok, true);
      assert.equal(res.state, "resumable");
      assert.equal(res.generatedNewOwnerToken, false);
      assert.ok(!fake.state.events.includes("secret_put:CTXBASE_OWNER_TOKEN_HASH"), "existing owner hash MUST NOT be recreated");
      assert.ok(fake.state.events.includes("secret_put:CTXBASE_OAUTH_SECRET"));
      assert.equal(fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH"), savedOwnerHash);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario C: deploy fails on 1st attempt -> resume on 2nd attempt WITHOUT recreating ANY Secret
  {
    const dir = createTempProjectDir();
    try {
      const fake = makeFakeWrangler({ deployFailOnce: true });
      const firstLogs: string[] = [];
      let capturedToken = "";

      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            fetchImpl: makeFakeFetch(fake.state),
            log: (l: string) => {
              firstLogs.push(l);
              const m = l.match(/(ctxo_[A-Za-z0-9_-]+)/);
              if (m) capturedToken = m[1]!;
            },
            verifyRetryDelayMs: 0,
          }),
        (err: any) =>
          err.category === "deploy_failed" &&
          !err.message.includes("新規構築と稼働診断が完了しました"),
      );

      assert.ok(capturedToken.startsWith("ctxo_"), "owner token was shown before secret put and preserved despite deploy failure");
      const origOwnerHash = fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH");
      const origOAuthSecret = fake.state.secrets.get("CTXBASE_OAUTH_SECRET");
      assert.ok(origOwnerHash && origOAuthSecret);

      // Clear recorded events before resume run
      fake.state.events.length = 0;

      // 2nd run: resumes with saved token -> 0 bucket creates, 0 secret puts, deploys and verifies!
      const resumeRes = await bs.runBootstrapCli(["--yes"], {
        cwd: dir,
        env: { CTXBASE_OWNER_TOKEN: capturedToken },
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: () => {},
        verifyRetryDelayMs: 0,
      });
      assert.equal(resumeRes.ok, true);
      assert.equal(resumeRes.state, "resumable");
      assert.deepEqual(fake.state.events, ["deploy"], "resume after deploy failure must ONLY run deploy (no secret recreation)");
      assert.equal(fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH"), origOwnerHash);
      assert.equal(fake.state.secrets.get("CTXBASE_OAUTH_SECRET"), origOAuthSecret);

      // 3rd run: now already_built -> touches NOTHING
      fake.state.events.length = 0;
      const builtLogs: string[] = [];
      const builtRes = await bs.runBootstrapCli(["--yes"], {
        cwd: dir,
        env: { CTXBASE_OWNER_TOKEN: capturedToken },
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: (l: string) => builtLogs.push(l),
        verifyRetryDelayMs: 0,
      });
      assert.equal(builtRes.ok, true);
      assert.equal(builtRes.state, "already_built");
      assert.equal(builtRes.changed, false);
      assert.deepEqual(fake.state.events, []);
      assert.ok(builtLogs.join("\n").includes("npm run deploy"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario D: deploy output has no URL -> requires --url, then resumes verification only
  {
    const dir = createTempProjectDir();
    try {
      const fake = makeFakeWrangler({ deployUrl: null });
      let capturedToken = "";
      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            fetchImpl: makeFakeFetch(fake.state),
            log: (l: string) => {
              const m = l.match(/(ctxo_[A-Za-z0-9_-]+)/);
              if (m) capturedToken = m[1]!;
            },
            verifyRetryDelayMs: 0,
          }),
        (err: any) => err.category === "url_required" && err.message.includes("--url"),
      );
      fake.state.events.length = 0;

      const resumed = await bs.runBootstrapCli(["--yes", "--url", "https://custom.ctxbase.example"], {
        cwd: dir,
        env: { CTXBASE_OWNER_TOKEN: capturedToken },
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: () => {},
        verifyRetryDelayMs: 0,
      });
      assert.equal(resumed.ok, true);
      assert.equal(resumed.setupUrl, "https://custom.ctxbase.example/setup");
      assert.deepEqual(fake.state.events, [], "verification-only resume must NOT recreate secrets or re-deploy");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario E: post-deploy diagnostics fails (missing rateLimitBindings) -> NEVER claims completion
  {
    const dir = createTempProjectDir();
    try {
      const fake = makeFakeWrangler();
      const logs: string[] = [];
      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            fetchImpl: makeFakeFetch(fake.state, {
              diagOverrides: { rateLimitBindings: { ok: false, missing: ["PUBLIC_RATE_LIMITER"] } },
            }),
            log: (l: string) => logs.push(l),
            verifyMaxAttempts: 2,
            verifyRetryDelayMs: 0,
          }),
        (err: any) =>
          err.category === "verification_failed" && err.message.includes("Rate Limiting binding"),
      );
      assert.ok(!logs.join("\n").includes("新規構築と稼働診断が完了しました"));
      const st = bs.loadBootstrapState(dir);
      assert.ok(st && !st.completedSteps.includes("verified"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario F: conflict (existing bucket with _system/config.json and no Worker) -> stops with zero mutations
  {
    const dir = createTempProjectDir();
    try {
      const fake = makeFakeWrangler({ bucketExists: true, bucketHasConfig: true, workerExists: false });
      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            log: () => {},
          }),
        (err: any) => err.category === "conflict" && err.message.includes("_system/config.json"),
      );
      assert.deepEqual(fake.state.events, []);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario G: Wrangler 4.172.1 regressions — `Worker "<name>" not found.` on secret list,
  // and implicit dummy Worker created by `secret put` must NOT cause resume to skip real deploy.
  {
    const dir = createTempProjectDir();
    try {
      const fake = makeFakeWrangler({
        secretListNotFoundFormat: "wrangler_4_172",
        secretPutCreatesDummyWorker: true,
        secretPutFailOnceFor: "CTXBASE_OAUTH_SECRET",
      });

      // 1. Fresh dry-run succeeds cleanly against Wrangler 4.172.1 `Worker "<name>" not found.` wording
      const dryRes = await bs.runBootstrapCli(["--dry-run"], {
        cwd: dir,
        env: {},
        execWrangler: fake.execWrangler,
        log: () => {},
      });
      assert.equal(dryRes.ok, true);
      assert.equal(dryRes.state, "fresh");

      // 2. Run fails on Step 5c (CTXBASE_OAUTH_SECRET) AFTER Step 5b implicitly created a dummy Worker
      let capturedToken = "";
      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            fetchImpl: makeFakeFetch(fake.state),
            log: (l: string) => {
              const m = l.match(/(ctxo_[A-Za-z0-9_-]+)/);
              if (m) capturedToken = m[1]!;
            },
            verifyRetryDelayMs: 0,
          }),
        (err: any) => err.category === "secret_put_failed",
      );
      assert.ok(capturedToken.startsWith("ctxo_"));
      assert.equal(fake.state.workerExists, true, "dummy Worker was implicitly created by secret put");
      const stateAfter5b = bs.loadBootstrapState(dir);
      assert.ok(stateAfter5b && !stateAfter5b.completedSteps.includes("deploy"));

      // 3. Resume must put missing OAUTH secret AND still run real `deploy` (not fooled by dummy Worker)
      const origOwnerHash = fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH");
      fake.state.events.length = 0;
      const resumeRes = await bs.runBootstrapCli(["--yes"], {
        cwd: dir,
        env: { CTXBASE_OWNER_TOKEN: capturedToken },
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: () => {},
        verifyRetryDelayMs: 0,
      });
      assert.equal(resumeRes.ok, true);
      assert.equal(resumeRes.state, "resumable");
      assert.deepEqual(fake.state.events, ["secret_put:CTXBASE_OAUTH_SECRET", "deploy"]);
      assert.equal(fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH"), origOwnerHash);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Scenario H: Wrangler 4.172.1 implicit dummy Worker + deploy failure after BOTH secrets registered ->
  // resume must NOT record "deploy" prematurely and MUST run real `deploy` on retry.
  {
    const dir = createTempProjectDir();
    try {
      const fake = makeFakeWrangler({
        secretListNotFoundFormat: "wrangler_4_172",
        secretPutCreatesDummyWorker: true,
        deployFailOnce: true,
      });
      let capturedToken = "";

      await assert.rejects(
        () =>
          bs.runBootstrapCli(["--yes"], {
            cwd: dir,
            env: {},
            execWrangler: fake.execWrangler,
            fetchImpl: makeFakeFetch(fake.state),
            log: (l: string) => {
              const m = l.match(/(ctxo_[A-Za-z0-9_-]+)/);
              if (m) capturedToken = m[1]!;
            },
            verifyRetryDelayMs: 0,
          }),
        (err: any) => err.category === "deploy_failed",
      );
      assert.equal(fake.state.workerExists, true, "dummy Worker exists on Cloudflare after secret put");
      const stateAfterFail = bs.loadBootstrapState(dir);
      assert.ok(stateAfterFail, "bootstrap-state.json must exist");
      assert.ok(stateAfterFail.completedSteps.includes("bucket"));
      assert.ok(stateAfterFail.completedSteps.includes("secrets"));
      assert.ok(!stateAfterFail.completedSteps.includes("deploy"), "deploy step must NOT be marked complete before real deploy succeeds");

      const origOwnerHash = fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH");
      const origOAuthSecret = fake.state.secrets.get("CTXBASE_OAUTH_SECRET");
      fake.state.events.length = 0;

      // Resume: deploymentsList returns exists:true (dummy Worker), yet bootstrap MUST run real deploy!
      const resumeRes = await bs.runBootstrapCli(["--yes"], {
        cwd: dir,
        env: { CTXBASE_OWNER_TOKEN: capturedToken },
        execWrangler: fake.execWrangler,
        fetchImpl: makeFakeFetch(fake.state),
        log: () => {},
        verifyRetryDelayMs: 0,
      });
      assert.equal(resumeRes.ok, true);
      assert.equal(resumeRes.state, "resumable");
      assert.deepEqual(fake.state.events, ["deploy"]);
      assert.equal(fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH"), origOwnerHash);
      assert.equal(fake.state.secrets.get("CTXBASE_OAUTH_SECRET"), origOAuthSecret);
      const stateAfterSuccess = bs.loadBootstrapState(dir);
      assert.ok(stateAfterSuccess?.completedSteps.includes("deploy"));
      assert.ok(stateAfterSuccess?.completedSteps.includes("verified"));
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

// --- 5. Single-purpose CLIs: reset-owner-token & --help & non-TTY confirmation safety ---

test("single-purpose CLIs: reset-owner-token safety (dry-run no token, non-TTY requires --yes, shows token before secret put) and --help across all CLIs", async () => {
  const rot = await loadScriptModule("scripts/reset-owner-token.mjs");
  const dir = createTempProjectDir();
  try {
    const fake = makeFakeWrangler({ workerExists: true });

    // 1. reset-owner-token --dry-run generates/prints NO token and touches nothing
    const dryLogs: string[] = [];
    const dryRes = await rot.runResetOwnerTokenCli(["--dry-run"], {
      cwd: dir,
      env: {},
      execWrangler: fake.execWrangler,
      log: (l: string) => dryLogs.push(l),
    });
    assert.equal(dryRes.ok, true);
    assert.equal(dryRes.dryRun, true);
    assert.ok(!dryLogs.join("\n").includes("ctxo_"));
    assert.equal(fake.state.secrets.size, 0);

    // 2. Non-TTY without --yes fails closed
    const nonTtyStdin = new PassThrough() as PassThrough & { isTTY?: boolean };
    nonTtyStdin.isTTY = false;
    await assert.rejects(
      () =>
        rot.runResetOwnerTokenCli([], {
          cwd: dir,
          env: {},
          execWrangler: fake.execWrangler,
          stdin: nonTtyStdin,
          stdout: new PassThrough(),
          log: () => {},
        }),
      (err: any) => err.code === "confirmation_required",
    );
    assert.equal(fake.state.secrets.size, 0);

    // 3. With --yes: displays token BEFORE secret put and registers SHA-256 hash only
    const timeline: string[] = [];
    const origExec = fake.execWrangler;
    const wrappedExec = (args: string[], opts: any) => {
      if (args[0] === "secret" && args[1] === "put") {
        timeline.push(`put:${args[2]}`);
      }
      return origExec(args, opts);
    };
    const res = await rot.runResetOwnerTokenCli(["--yes"], {
      cwd: dir,
      env: {},
      execWrangler: wrappedExec,
      log: (l: string) => {
        if (l.includes("ctxo_")) timeline.push("shown:token");
      },
    });
    assert.equal(res.ok, true);
    assert.equal(res.changed, true);
    assert.deepEqual(timeline, ["shown:token", "put:CTXBASE_OWNER_TOKEN_HASH"]);
    assert.match(fake.state.secrets.get("CTXBASE_OWNER_TOKEN_HASH") ?? "", /^[0-9a-f]{64}$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }

  // 4. All single-purpose scripts support --help cleanly without network or mutations
  const cliScripts = [
    "scripts/bootstrap.mjs",
    "scripts/reset-owner-token.mjs",
    "scripts/backup.mjs",
    "scripts/restore.mjs",
    "scripts/migrate.mjs",
    "scripts/admin.mjs",
    "scripts/pull.mjs",
    "scripts/hash-token.mjs",
  ];
  for (const script of cliScripts) {
    const r = await runNodeScript(script, ["--help"]);
    assert.equal(r.ok, true, `${script} --help failed: ${r.stderr}`);
    assert.ok(r.stdout.trim().length > 20, `${script} --help produced empty output`);
  }

  // 5. Subprocess E2E: bootstrap.mjs via CTXBASE_WRANGLER_BIN fake Wrangler (non-TTY without --yes refuses cleanly, dry-run works, wrangler.toml untouched)
  const e2eDir = createTempProjectDir();
  const fakeBin = join(e2eDir, "fake-wrangler.mjs");
  writeFileSync(
    fakeBin,
    `const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("4.172.1"); process.exit(0); }
if (args[0] === "whoami") { console.log(JSON.stringify({ loggedIn: true, accounts: [{ id: "acc_e2e", name: "E2E" }] })); process.exit(0); }
if (args[0] === "deploy" && args.includes("--dry-run")) { console.log("--dry-run: exiting now."); process.exit(0); }
if (args[0] === "r2" && args[1] === "bucket" && args[2] === "info") { console.error("The specified bucket does not exist. [code: 10006]"); process.exit(1); }
if (args[0] === "deployments" && args[1] === "list") { console.error("script not found [code: 10007]"); process.exit(1); }
if (args[0] === "secret" && args[1] === "list") {
  console.error('✘ [ERROR] Worker "ctxbase" not found.\\n\\n  If this is a new Worker, run \`wrangler deploy\` first to create it.');
  process.exit(1);
}
console.error("unexpected args: " + args.join(" "));
process.exit(1);
`,
    "utf8",
  );
  const tomlBefore = readFileSync(join(e2eDir, "wrangler.toml"), "utf8");
  try {
    const drySub = await runNodeScript("scripts/bootstrap.mjs", ["--dry-run"], {
      cwd: e2eDir,
      env: { CTXBASE_WRANGLER_BIN: fakeBin, CTXBASE_BUCKET: "" },
    });
    assert.equal(drySub.ok, true, `subprocess dry-run failed: ${drySub.stderr}`);
    assert.ok(drySub.stdout.includes("判定状態:   fresh"));
    assert.ok(!drySub.stdout.includes("ctxo_"));

    const noYesSub = await runNodeScript("scripts/bootstrap.mjs", [], {
      cwd: e2eDir,
      env: { CTXBASE_WRANGLER_BIN: fakeBin, CTXBASE_BUCKET: "" },
    });
    assert.equal(noYesSub.ok, false, "non-TTY bootstrap without --yes must fail closed");
    assert.ok(noYesSub.stderr.includes("--yes"));

    assert.equal(readFileSync(join(e2eDir, "wrangler.toml"), "utf8"), tomlBefore);
  } finally {
    rmSync(e2eDir, { recursive: true, force: true });
  }
});
