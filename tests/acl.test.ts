import assert from "node:assert/strict";
import { test } from "node:test";

import {
  MAX_SECTION_NAME_LENGTH,
  canRead,
  canWrite,
  isValidSectionName,
  readableSections,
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

test("section name validation enforces grammar and 64-char max length", () => {
  assert.equal(MAX_SECTION_NAME_LENGTH, 64);
  assert.throws(() => validateSectionName("../etc/passwd"));
  assert.throws(() => validateSectionName("UPPER"));
  assert.throws(() => validateSectionName(""));
  assert.throws(() => validateSectionName("a/b"));
  assert.throws(() => validateSectionName("_system"));
  assert.throws(() => validateSectionName("-leading"));
  assert.throws(() => validateSectionName("a".repeat(65)));

  assert.equal(isValidSectionName("a".repeat(64)), true);
  assert.equal(isValidSectionName("a".repeat(65)), false);
  validateSectionName("a".repeat(64));
  validateSectionName("agent-claude-code");
  validateSectionName("shared");
});

test("ACL denies invalid section names even for owner, and distinguishes sibling names", () => {
  const tooLong = "s".repeat(65);
  assert.equal(canRead(owner, null, tooLong), false);
  assert.equal(canWrite(owner, null, tooLong), false);
  assert.equal(canRead(owner, null, "UPPER"), false);
  assert.equal(canRead(owner, null, "a/b"), false);
  assert.equal(canRead(owner, null, ""), false);

  const agentA: AgentIdentity = { id: "a", role: "agent" };
  const agentAConfig: AgentConfig = {
    id: "a",
    read: ["work", "inbox", "inbox-x", "agent-a-x"],
    write: ["work", "inbox", "inbox-x", "agent-a-x"],
  };
  assert.equal(canRead(agentA, agentAConfig, "agent-a"), true);
  assert.equal(canWrite(agentA, agentAConfig, "agent-a"), true);
  assert.equal(canRead(agentA, agentAConfig, "agent-a-x"), false);
  assert.equal(canWrite(agentA, agentAConfig, "agent-a-x"), false);
  assert.equal(canRead(agentA, agentAConfig, "inbox"), false);
  assert.equal(canRead(agentA, agentAConfig, "inbox-x"), true);
  assert.equal(canRead(agentA, agentAConfig, "work"), true);
  assert.equal(canRead(agentA, agentAConfig, "work-x"), false);

  assert.deepEqual(
    readableSections(agentA, agentAConfig, ["work", "work", "work-x", "inbox", "inbox-x", "agent-a", "agent-a-x", tooLong]),
    ["agent-a", "inbox-x", "work"],
  );
});
