import assert from "node:assert/strict";
import { test } from "node:test";

import {
  issueAccessToken,
  issueAuthCode,
  readAccessToken,
  readAuthCode,
  sha256Hex,
  verifyPkce,
} from "../src/core/index.js";

const SECRET = "test-oauth-secret";
const NOW = 1_800_000_000;

test("sha256Hex matches a known digest", async () => {
  assert.equal(
    await sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
});

test("auth code round trip and expiry", async () => {
  const code = await issueAuthCode(
    { sub: "alice", exp: NOW + 300, clientId: "c1", redirectUri: "https://client.example/cb", codeChallenge: "ch" },
    SECRET,
  );
  const payload = await readAuthCode(code, SECRET, NOW);
  assert.equal(payload?.sub, "alice");
  assert.equal(await readAuthCode(code, SECRET, NOW + 301), null);
  assert.equal(await readAuthCode(code, "wrong-secret", NOW), null);
  assert.equal(await readAuthCode(`${code}x`, SECRET, NOW), null);
});

test("access token round trip", async () => {
  const token = await issueAccessToken("bob", SECRET, NOW);
  assert.equal(await readAccessToken(token, SECRET, NOW), "bob");
  assert.equal(await readAccessToken(token, SECRET, NOW + 3601), null);
});

test("PKCE S256 verification", async () => {
  // RFC 7636 appendix B test vector
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  assert.equal(await verifyPkce(verifier, challenge), true);
  assert.equal(await verifyPkce("wrong-verifier", challenge), false);
});
