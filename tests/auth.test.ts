import assert from "node:assert/strict";
import { test } from "node:test";

import {
  ACCESS_TOKEN_TTL_SECONDS,
  REFRESH_TOKEN_TTL_SECONDS,
  generateOAuthAuthCode,
  generateOAuthClientId,
  isAccessToken,
  isRefreshToken,
  isValidPkceChallenge,
  isValidPkceVerifier,
  issueAccessToken,
  issueRefreshToken,
  readAccessTokenPayload,
  readRefreshTokenPayload,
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

test("opaque client_id (>=128-bit) and auth code (>=32 bytes) generators produce high-entropy values", () => {
  const cid1 = generateOAuthClientId();
  const cid2 = generateOAuthClientId();
  assert.ok(cid1.startsWith("ctxbase_"));
  assert.notEqual(cid1, cid2);
  // 18 random bytes = 24 base64url chars -> 144 bits (>= 128 bits)
  assert.ok(cid1.length >= "ctxbase_".length + 22);

  const code1 = generateOAuthAuthCode();
  const code2 = generateOAuthAuthCode();
  assert.notEqual(code1, code2);
  // 32 random bytes = 43 base64url chars, opaque (no dots/payload structure)
  assert.equal(code1.length, 43);
  assert.ok(!code1.includes("."));
});

test("access token v2 round trip, binding fields, expiry, and legacy v1 rejection", async () => {
  const token = await issueAccessToken({
    agentId: "bob",
    clientId: "ctxbase_client1234567890",
    resource: "https://ctxbase.example.test/mcp/bob",
    scope: "mcp",
    tokenEpoch: 2,
    secret: SECRET,
    nowSeconds: NOW,
  });
  assert.ok(token.startsWith("ctxa2."));
  assert.equal(isAccessToken(token), true);
  assert.equal(isRefreshToken(token), false);

  const payload = await readAccessTokenPayload(token, SECRET, NOW);
  assert.ok(payload);
  assert.equal(payload.sub, "bob");
  assert.equal(payload.clientId, "ctxbase_client1234567890");
  assert.equal(payload.resource, "https://ctxbase.example.test/mcp/bob");
  assert.equal(payload.scope, "mcp");
  assert.equal(payload.tokenEpoch, 2);
  assert.equal(payload.exp, NOW + ACCESS_TOKEN_TTL_SECONDS);
  assert.ok(payload.jti.length >= 16);

  // Expiry, wrong secret, tamper, and cross-type verification fail
  assert.equal(await readAccessTokenPayload(token, SECRET, NOW + ACCESS_TOKEN_TTL_SECONDS + 1), null);
  assert.equal(await readAccessTokenPayload(token, "wrong-secret", NOW), null);
  assert.equal(await readAccessTokenPayload(`${token}x`, SECRET, NOW), null);
  assert.equal(await readRefreshTokenPayload(token, SECRET, NOW), null);

  // Legacy ctxa1 token is recognized as an OAuth prefix but always rejected by v2 verifier
  assert.equal(isAccessToken("ctxa1.eyJzdWIiOiJib2IifQ.sig"), true);
  assert.equal(await readAccessTokenPayload("ctxa1.eyJzdWIiOiJib2IifQ.sig", SECRET, NOW), null);
});

test("refresh token v2 round trip, binding fields, 30d TTL, and cross-type separation", async () => {
  const refresh = await issueRefreshToken({
    agentId: "bob",
    clientId: "ctxbase_client1234567890",
    resource: "https://ctxbase.example.test/mcp/bob",
    scope: "mcp",
    tokenEpoch: 3,
    secret: SECRET,
    nowSeconds: NOW,
  });
  assert.ok(refresh.startsWith("ctxr2."));
  assert.equal(isRefreshToken(refresh), true);
  assert.equal(isAccessToken(refresh), false);

  const payload = await readRefreshTokenPayload(refresh, SECRET, NOW);
  assert.ok(payload);
  assert.equal(payload.sub, "bob");
  assert.equal(payload.clientId, "ctxbase_client1234567890");
  assert.equal(payload.resource, "https://ctxbase.example.test/mcp/bob");
  assert.equal(payload.scope, "mcp");
  assert.equal(payload.tokenEpoch, 3);
  assert.equal(payload.exp, NOW + REFRESH_TOKEN_TTL_SECONDS);
  assert.ok(payload.jti.length >= 16);

  assert.equal(await readRefreshTokenPayload(refresh, SECRET, NOW + REFRESH_TOKEN_TTL_SECONDS + 1), null);
  assert.equal(await readAccessTokenPayload(refresh, SECRET, NOW), null);
});

test("PKCE S256 verification and format checks", async () => {
  // RFC 7636 appendix B test vector
  const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
  const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
  assert.equal(isValidPkceVerifier(verifier), true);
  assert.equal(isValidPkceChallenge(challenge), true);
  assert.equal(await verifyPkce(verifier, challenge), true);
  assert.equal(await verifyPkce("wrong-verifier", challenge), false);
  assert.equal(isValidPkceVerifier("too-short"), false);
  assert.equal(isValidPkceChallenge("too-short"), false);
  assert.equal(await verifyPkce("too-short", challenge), false);
});
