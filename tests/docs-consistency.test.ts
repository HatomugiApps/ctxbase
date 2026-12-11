import assert from "node:assert/strict";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import test from "node:test";

import { VERSION, parseSystemConfigV2 } from "../src/core/index.js";

const REPO_ROOT = resolve(process.cwd());

function readRepoFile(relPath: string): string {
  return readFileSync(join(REPO_ROOT, relPath), "utf8");
}

test("version is unified to 0.3.0 across package.json, package-lock.json, and src/core/types.ts", () => {
  const pkg = JSON.parse(readRepoFile("package.json")) as { version?: string };
  const pkgLock = JSON.parse(readRepoFile("package-lock.json")) as {
    version?: string;
    packages?: Record<string, { version?: string }>;
  };

  assert.equal(pkg.version, "0.3.0", "package.json version must be 0.3.0");
  assert.equal(pkgLock.version, "0.3.0", "package-lock.json root version must be 0.3.0");
  assert.equal(
    pkgLock.packages?.[""]?.version,
    "0.3.0",
    'package-lock.json packages[""].version must be 0.3.0',
  );
  assert.equal(VERSION, "0.3.0", "src/core/types.ts VERSION must be 0.3.0");
});

test("major documents linked from README.md exist and are referenced", () => {
  const readme = readRepoFile("README.md");
  const requiredDocs = [
    "docs/spec.md",
    "docs/self-host.md",
    "docs/compatibility.md",
    "SECURITY.md",
    "CHANGELOG.md",
    "docs/operations.md",
    "docs/removal.md",
    "docs/customization.md",
    "docs/faq.md",
    "docs/use-cases.md",
    "docs/connect-claude.md",
    "docs/connect-chatgpt.md",
    "docs/connect-claude-code.md",
    "docs/connect-gemini-cli.md",
  ];

  for (const relPath of requiredDocs) {
    assert.ok(existsSync(join(REPO_ROOT, relPath)), `Required document missing: ${relPath}`);
    assert.ok(readme.includes(`(${relPath})`), `README.md must link to ${relPath}`);
  }

  // Verify every local Markdown link in README.md points to an existing file.
  const linkRe = /\]\(([^)#]+)(?:#[^)]*)?\)/g;
  let match: RegExpExecArray | null;
  while ((match = linkRe.exec(readme)) !== null) {
    const target = match[1]!;
    if (/^https?:\/\//i.test(target) || target.startsWith("mailto:")) continue;
    assert.ok(
      existsSync(join(REPO_ROOT, target)),
      `Broken local link in README.md: ${target}`,
    );
  }
});

test("prohibited over-strong claims do not remain in README.md or docs/faq.md", () => {
  const prohibitedClaims = [
    "権限外の欄は構造的に見えません",
    "追記内容は消えません",
    "追記内容は消えず",
    "置き換えや削除の仕組み自体を持ちません",
    "置き換えや削除の仕組み自体を持たない",
    "人間承認ゲートはなく",
    "目安は数分です",
    "MCPクライアントなら繋がる可能性があります",
    "MCP クライアントなら繋がる可能性があります",
  ];

  for (const relPath of ["README.md", "docs/faq.md"]) {
    const text = readRepoFile(relPath);
    for (const phrase of prohibitedClaims) {
      assert.equal(
        text.includes(phrase),
        false,
        `${relPath} must not contain prohibited over-strong claim: "${phrase}"`,
      );
    }
  }
});

test("auto-draft and auto-send are never advertised as current features in README, docs, or setup UI", () => {
  const docFiles = readdirSync(join(REPO_ROOT, "docs"))
    .filter((name) => name.endsWith(".md"))
    .sort()
    .map((name) => `docs/${name}`);

  const targets = ["README.md", "CHANGELOG.md", "SECURITY.md", ...docFiles, "src/worker/setup-page.ts"];

  const forbiddenLegacyPhrases = [
    "裏で自動的にまとめ案が下書きされます",
    "まとめ案の自動下書き（APIキー設定時）",
  ];

  const triggerRe = /自動下書き|自動的にまとめ案|自動でまとめ案|自動送信/;
  const allowedNegationOrMigrationRe =
    /ありません|ない|なく|なし|廃止|削除|拒否|存在しない|行われない|行いません|約束しない|対象外|非スコープ|止めて|自動再試行なし/;

  for (const relPath of targets) {
    const content = readRepoFile(relPath);
    for (const phrase of forbiddenLegacyPhrases) {
      assert.equal(
        content.includes(phrase),
        false,
        `${relPath} still contains legacy auto-draft wording: "${phrase}"`,
      );
    }

    const lines = content.split(/\r?\n/);
    let currentHeading = "";
    const exclusionHeadingRe = /約束しないもの|非スコープ|対象外|互換性と移行時の注意点/;
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      const headingMatch = /^#{1,6}\s+(.*)$/.exec(line);
      if (headingMatch) {
        currentHeading = headingMatch[1]!;
      }
      if (!triggerRe.test(line)) continue;
      if (exclusionHeadingRe.test(currentHeading) && /^\s*[-*]\s+/.test(line)) {
        continue;
      }
      // Split by Japanese sentence delimiter so an affirmative clause cannot hide behind an unrelated negation.
      const sentences = line.split(/[。！？]/).filter((s) => triggerRe.test(s));
      for (const sentence of sentences) {
        assert.ok(
          allowedNegationOrMigrationRe.test(sentence),
          `${relPath}:${i + 1} appears to describe auto-draft/auto-send affirmatively: "${sentence.trim()}"`,
        );
      }
    }
  }
});

test("SECURITY.md guides vulnerability reports to Private Vulnerability Reporting without fake emails or SLA promises", () => {
  const security = readRepoFile("SECURITY.md");
  assert.ok(
    security.includes("Private Vulnerability Reporting"),
    "SECURITY.md must guide reporters to GitHub Private Vulnerability Reporting",
  );
  assert.ok(
    security.includes("公開 Issue"),
    "SECURITY.md must warn against posting vulnerabilities in public Issues",
  );
  assert.ok(
    security.includes("返信時期") && security.includes("約束"),
    "SECURITY.md must state that response timeframe is not promised",
  );
  assert.equal(
    /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/.test(security),
    false,
    "SECURITY.md must not contain fabricated email addresses",
  );
});

test("docs/compatibility.md defines re-verification policy, required columns, and unconfirmed distinction", () => {
  const compat = readRepoFile("docs/compatibility.md");

  const requiredColumns = [
    "確認日",
    "アプリ",
    "プラン",
    "OS",
    "接続方式",
    "初期化",
    "読み取り",
    "追記",
    "検索",
    "再起動後の再接続",
    "OAuthのトークン更新と再認可",
    "ctxbaseの版",
  ];
  for (const col of requiredColumns) {
    assert.ok(compat.includes(col), `docs/compatibility.md must include column: ${col}`);
  }

  assert.ok(
    compat.includes("版を上げるたび") && compat.includes("大きな変更"),
    "docs/compatibility.md must state re-verification cadence",
  );
  assert.ok(
    compat.includes("未確認"),
    "docs/compatibility.md must clearly distinguish unconfirmed items",
  );
  assert.ok(
    compat.includes("手順あり・実バイナリ確認待ち"),
    "docs/compatibility.md must mark Gemini CLI as pending real-binary verification",
  );
  assert.equal(
    compat.includes("MCPクライアントなら繋がる可能性があります"),
    false,
    "docs/compatibility.md must not claim arbitrary MCP clients may connect",
  );
});

test("CHANGELOG.md documents 0.3.0 as unreleased preview with migration notes", () => {
  const changelog = readRepoFile("CHANGELOG.md");
  assert.ok(changelog.includes("0.3.0"));
  assert.ok(changelog.includes("早期公開"));
  assert.ok(changelog.includes("まだタグ作成および一般公開を行っていません"));
  assert.ok(changelog.includes("npm run backup"));
  assert.ok(changelog.includes("npm run migrate -- dry-run"));
  assert.ok(changelog.includes("migration_required"));
  assert.ok(changelog.includes("ctxa1"));
  assert.ok(changelog.includes("extraBlockLiterals"));
});

test("presets/config.example.json conforms strictly to SystemConfigV2", () => {
  const raw = readRepoFile("presets/config.example.json");
  const parsed = parseSystemConfigV2(raw);
  assert.equal(parsed.schemaVersion, 2);
  assert.ok(parsed.agents.length >= 1);
});
