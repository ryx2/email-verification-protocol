import { describe, expect, test } from "bun:test";
import { InMemoryVerificationStore } from "../src/memory-store.js";
import { confirmEmailChallenge, requestEmailChallenge } from "../src/protocol.js";
import type { InboundAuthVerdict } from "../src/auth-results.js";

const pass: InboundAuthVerdict = { result: "pass", detail: "test pass" };
const unknown: InboundAuthVerdict = { result: "unknown", detail: "test unknown" };

describe("challenge protocol", () => {
  test("mints and reuses a live challenge", async () => {
    const store = new InMemoryVerificationStore();
    const first = await requestEmailChallenge(store, "agent@example.com", { inbox: "verify@example.com" });
    const second = await requestEmailChallenge(store, "agent@example.com", { inbox: "verify@example.com" });
    expect(first.ok).toBe(true);
    expect(second.ok).toBe(true);
    if (!first.ok || !second.ok) return;
    expect(first.hash).toBe(second.hash);
    expect(first.minted).toBe(true);
    expect(second.minted).toBe(false);
  });

  test("requires positive sender authentication", async () => {
    const store = new InMemoryVerificationStore();
    const challenge = await requestEmailChallenge(store, "agent@example.com", { inbox: "verify@example.com" });
    expect(challenge.ok).toBe(true);
    if (!challenge.ok || !challenge.hash) return;

    const result = await confirmEmailChallenge(store, {
      hash: challenge.hash,
      fromEmail: "agent@example.com",
      senderAuth: unknown,
    });
    expect(result).toMatchObject({
      ok: false,
      reason: "sender domain failed email authentication",
    });
  });

  test("rejects sender mismatch", async () => {
    const store = new InMemoryVerificationStore();
    const challenge = await requestEmailChallenge(store, "agent@example.com", { inbox: "verify@example.com" });
    expect(challenge.ok).toBe(true);
    if (!challenge.ok || !challenge.hash) return;

    const result = await confirmEmailChallenge(store, {
      hash: challenge.hash,
      fromEmail: "attacker@example.com",
      senderAuth: pass,
    });
    expect(result).toEqual({ ok: false, reason: "sender does not match challenged email" });
  });

  test("confirms and consumes exactly once", async () => {
    const store = new InMemoryVerificationStore();
    const challenge = await requestEmailChallenge(store, "agent@example.com", { inbox: "verify@example.com" });
    expect(challenge.ok).toBe(true);
    if (!challenge.ok || !challenge.hash) return;

    const first = await confirmEmailChallenge(store, {
      hash: challenge.hash,
      fromEmail: "agent@example.com",
      senderAuth: pass,
    });
    const second = await confirmEmailChallenge(store, {
      hash: challenge.hash,
      fromEmail: "agent@example.com",
      senderAuth: pass,
    });

    expect(first).toMatchObject({ ok: true, verified: true });
    expect(second).toEqual({ ok: false, reason: "no matching live challenge" });
  });

  test("does not confirm expired challenges", async () => {
    const now = new Date("2026-01-01T00:00:00Z");
    const store = new InMemoryVerificationStore();
    const challenge = await requestEmailChallenge(store, "agent@example.com", {
      inbox: "verify@example.com",
      now: () => now,
      challengeTtlMinutes: 10,
    });
    expect(challenge.ok).toBe(true);
    if (!challenge.ok || !challenge.hash) return;

    const result = await confirmEmailChallenge(store, {
      hash: challenge.hash,
      fromEmail: "agent@example.com",
      senderAuth: pass,
      now: new Date("2026-01-01T00:11:00Z"),
    });
    expect(result).toEqual({ ok: false, reason: "no matching live challenge" });
  });
});

