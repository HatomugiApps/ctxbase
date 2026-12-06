import assert from "node:assert/strict";
import { test } from "node:test";

import { Blocklist } from "../src/core/index.js";

const bl = new Blocklist();

test("blocks credential formats", () => {
  assert.equal(bl.check("key is sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"), "OpenAI形式APIキー");
  assert.equal(bl.check("-----BEGIN PRIVATE KEY-----"), "秘密鍵ヘッダ");
  assert.equal(bl.check("AKIAIOSFODNN7EXAMPLE を使った"), "AWSアクセスキー");
  assert.equal(bl.check("token ghp_abcdefghijklmnopqrstuvwxyz0123456789abcd"), "GitHubトークン");
});

test("blocks phone-like and card-like numbers", () => {
  assert.equal(bl.check("連絡先は 090-1234-5678 です"), "日本の電話番号");
  assert.ok(bl.check("カード番号 4242 4242 4242 4242") !== null);
});

test("passes ordinary memory text", () => {
  assert.equal(bl.check("むぎちゃんはティラミスが好き"), null);
  assert.equal(bl.check("会議は2026-12-10 15:00、年収の希望は936万円"), null);
});

test("extra personal patterns merge over the defaults", () => {
  const custom = new Blocklist([{ label: "社内プロジェクト名", pattern: "Project\\s?X" }]);
  assert.equal(custom.check("Project X の件"), "社内プロジェクト名");
  assert.equal(custom.check("sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"), "OpenAI形式APIキー");
});
