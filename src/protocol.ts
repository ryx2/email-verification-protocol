import type { InboundAuthVerdict } from "./auth-results.js";
import { canonicalizeEmail, checkEmail } from "./email.js";

export type VerificationUser = {
  id: string;
  email: string;
  domain: string;
  org: string;
  verified: boolean;
  createdAt: Date;
};

export type EmailChallenge = {
  hash: string;
  userId: string;
  email: string;
  domain: string;
  createdAt: Date;
  expiresAt: Date;
  consumedAt: Date | null;
};

export interface VerificationStore {
  upsertUser(input: { email: string; domain: string; org: string }): Promise<VerificationUser>;
  findUserById(id: string): Promise<VerificationUser | null>;
  findLiveChallengeByUserId(userId: string, now: Date): Promise<EmailChallenge | null>;
  findLiveChallengeByHash(hash: string, now: Date): Promise<EmailChallenge | null>;
  insertChallenge(challenge: EmailChallenge): Promise<void>;
  consumeChallenge(hash: string, now: Date): Promise<boolean>;
  markUserVerified(userId: string): Promise<VerificationUser | null>;
}

export type ProtocolOptions = {
  inbox: string;
  challengePrefix?: string;
  challengeTtlMinutes?: number;
  now?: () => Date;
};

export type ChallengeResponse =
  | {
      ok: true;
      email: string;
      org: string;
      verified: boolean;
      hash?: string;
      sendTo?: string;
      instructions?: string;
      expiresInMinutes?: number;
      minted?: boolean;
    }
  | { ok: false; reason: string };

export type ConfirmResponse =
  | { ok: true; email: string; org: string; verified: true }
  | { ok: false; reason: string; auth?: InboundAuthVerdict };

const DEFAULT_PREFIX = "emailproof";
const DEFAULT_TTL_MINUTES = 10;

function randomHex(bytes: number): string {
  const out = new Uint8Array(bytes);
  crypto.getRandomValues(out);
  return [...out].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function challengeInstructions(opts: { hash: string; inbox: string; expiresInMinutes?: number }): string {
  const expires = opts.expiresInMinutes ?? DEFAULT_TTL_MINUTES;
  return `Within ${expires} minutes, send an email FROM the address you are verifying TO ${opts.inbox} with this exact code in the subject line: ${opts.hash}`;
}

export async function requestEmailChallenge(
  store: VerificationStore,
  rawEmail: unknown,
  options: ProtocolOptions,
): Promise<ChallengeResponse> {
  const check = checkEmail(rawEmail);
  if (!check.ok) return { ok: false, reason: check.reason };

  const now = options.now?.() ?? new Date();
  const ttlMinutes = options.challengeTtlMinutes ?? DEFAULT_TTL_MINUTES;
  const user = await store.upsertUser({ email: check.email, domain: check.domain, org: check.org });
  if (user.verified) return { ok: true, email: user.email, org: user.org, verified: true };

  const live = await store.findLiveChallengeByUserId(user.id, now);
  const minted = !live;
  const challenge = live ?? {
    hash: `${options.challengePrefix ?? DEFAULT_PREFIX}-${randomHex(12)}`,
    userId: user.id,
    email: user.email,
    domain: user.domain,
    createdAt: now,
    expiresAt: new Date(now.getTime() + ttlMinutes * 60_000),
    consumedAt: null,
  };

  if (minted) await store.insertChallenge(challenge);

  return {
    ok: true,
    email: user.email,
    org: user.org,
    verified: false,
    hash: challenge.hash,
    sendTo: options.inbox,
    instructions: challengeInstructions({ hash: challenge.hash, inbox: options.inbox, expiresInMinutes: ttlMinutes }),
    expiresInMinutes: ttlMinutes,
    minted,
  };
}

export async function confirmEmailChallenge(
  store: VerificationStore,
  input: { hash: unknown; fromEmail: unknown; senderAuth: InboundAuthVerdict; now?: Date },
): Promise<ConfirmResponse> {
  if (input.senderAuth.result !== "pass") {
    return {
      ok: false,
      reason: "sender domain failed email authentication",
      auth: input.senderAuth,
    };
  }

  const hash = String(input.hash ?? "").trim().toLowerCase();
  const fromEmail = canonicalizeEmail(String(input.fromEmail ?? ""));
  if (!hash || !fromEmail) return { ok: false, reason: "missing hash or sender" };

  const now = input.now ?? new Date();
  const challenge = await store.findLiveChallengeByHash(hash, now);
  if (!challenge) return { ok: false, reason: "no matching live challenge" };
  if (challenge.email.toLowerCase() !== fromEmail) {
    return { ok: false, reason: "sender does not match challenged email" };
  }

  const consumed = await store.consumeChallenge(hash, now);
  if (!consumed) return { ok: false, reason: "challenge was already consumed" };

  const user = await store.markUserVerified(challenge.userId);
  if (!user) return { ok: false, reason: "user no longer exists" };
  return { ok: true, email: user.email, org: user.org, verified: true };
}

