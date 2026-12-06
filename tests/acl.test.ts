import assert from "node:assert/strict";
import { test } from "node:test";

import {
  canRead,
  canWrite,
  validateSectionName,
  type AgentConfig,
  type AgentIdentity,
} from "../src/core/index.js";

const alice: AgentIdentity = { id: "alice", role: "agent" };
const bob: AgentIdentity = { id: "bob", role: "agent" };
const owner: AgentIdentity = { id: "owner", role: "owner" };

const aliceConfig: AgentConfig = {
  id: "alice",
  read: ["shared", "restricted"],
  write: ["shared", "inbox"],
};
const bobConfig: AgentConfig = { id: "bob", read: ["shared"], write: ["shared", "inbox"] };

test("config lists control ordinary sections", () => {
  assert.equal(canRead(alice, aliceConfig, "shared"), true);
  assert.equal(canRead(alice, aliceConfig, "restricted"), true);
  assert.equal(canRead(bob, bobConfig, "restricted"), false);
  assert.equal(canWrite(bob, bobConfig, "restricted"), false);
  assert.equal(canWrite(alice, aliceConfig, "shared"), true);
});

test("inbox is one-way: write-only for agents, owner can read", () => {
  assert.equal(canWrite(alice, aliceConfig, "inbox"), true);
  assert.equal(canRead(alice, aliceConfig, "inbox"), false);
  assert.equal(canRead(bob, bobConfig, "inbox"), false);
  assert.equal(canRead(owner, null, "inbox"), true);
});

test("agent-<id> sections are structural: only the owner agent, regardless of lists", () => {
  const widened: AgentConfig = { id: "bob", read: ["agent-alice"], write: ["agent-alice"] };
  assert.equal(canRead(bob, widened, "agent-alice"), false);
  assert.equal(canWrite(bob, widened, "agent-alice"), false);
  assert.equal(canRead(alice, aliceConfig, "agent-alice"), true);
  assert.equal(canWrite(alice, aliceConfig, "agent-alice"), true);
  assert.equal(canRead(owner, null, "agent-alice"), true);
});

test("section name validation", () => {
  assert.throws(() => validateSectionName("../etc/passwd"));
  assert.throws(() => validateSectionName("UPPER"));
  assert.throws(() => validateSectionName(""));
  assert.throws(() => validateSectionName("a/b"));
  validateSectionName("agent-claude-code");
  validateSectionName("shared");
});
