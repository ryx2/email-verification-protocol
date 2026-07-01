import type { InboundAuthVerdict } from "./auth-results.js";
import { checkEmail } from "./email.js";
import { confirmEmailChallenge, requestEmailChallenge, type VerificationStore } from "./protocol.js";

export type InboundMessage = {
  from?: unknown;
  to?: unknown;
  subject?: unknown;
  text?: unknown;
  html?: unknown;
  headers?: unknown;
  id?: unknown;
  email_id?: unknown;
};

export type ColdStartReply = (opts: { toEmail: string; hash: string; instructions: string }) => Promise<void>;
export type SenderAuthVerifier = (opts: { fromEmail: string; emailId?: string; message: InboundMessage }) => Promise<InboundAuthVerdict>;

export function extractEmailAddress(value: unknown): string {
  return (String(value ?? "").match(/[^\s<>"]+@[^\s<>"]+/)?.[0] ?? "").toLowerCase();
}

export function findChallengeHash(message: InboundMessage, challengePrefix = "emailproof"): string | null {
  const escaped = challengePrefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const hashRe = new RegExp(`${escaped}-[0-9a-f]{24}`, "i");
  const recipients = Array.isArray(message.to) ? message.to : [message.to];
  const haystack = [message.subject, ...recipients, message.text, message.html].filter(Boolean).join(" ");
  return haystack.match(hashRe)?.[0]?.toLowerCase() ?? null;
}

export function isAutoOrSystemSender(from: string, headers: unknown): boolean {
  const local = from.split("@")[0] || "";
  if (/^(mailer-daemon|postmaster|no-?reply|noreply|do-?not-?reply|bounce|bounces|abuse|listserv)/i.test(local)) return true;

  const get = (name: string): string => {
    const want = name.toLowerCase();
    if (!headers) return "";
    if (Array.isArray(headers)) {
      const found = headers.find((header) => String((header as { name?: unknown }).name ?? "").toLowerCase() === want) as { value?: unknown } | undefined;
      return found ? String(found.value ?? "") : "";
    }
    if (typeof headers === "object") {
      const record = headers as Record<string, unknown>;
      return String(record[name] ?? record[want] ?? "");
    }
    return "";
  };

  const autoSubmitted = get("auto-submitted").toLowerCase();
  if (autoSubmitted && autoSubmitted !== "no") return true;
  if (/(bulk|list|junk|auto_reply)/i.test(get("precedence"))) return true;
  if (get("x-autoreply") || get("x-autorespond") || get("x-auto-response-suppress")) return true;
  return false;
}

export async function handleInboundVerificationMessage(opts: {
  store: VerificationStore;
  message: InboundMessage;
  inbox: string;
  verifySenderAuth: SenderAuthVerifier;
  challengePrefix?: string;
  sendColdStartReply?: ColdStartReply;
}): Promise<{ ok: boolean; reason?: string; challenged?: boolean; verified?: boolean }> {
  const fromEmail = extractEmailAddress(opts.message.from);
  if (!fromEmail) return { ok: false, reason: "no sender" };

  const hash = findChallengeHash(opts.message, opts.challengePrefix);
  const emailId = String(opts.message.email_id ?? opts.message.id ?? "");

  if (!hash) {
    if (!opts.sendColdStartReply) return { ok: false, reason: "no challenge code" };
    if (isAutoOrSystemSender(fromEmail, opts.message.headers)) return { ok: false, reason: "auto/system sender" };

    const check = checkEmail(fromEmail);
    if (!check.ok) return { ok: false, reason: "sender email rejected" };

    const auth = await opts.verifySenderAuth({ fromEmail, emailId, message: opts.message });
    if (auth.result !== "pass") return { ok: false, reason: "cold sender failed email authentication" };

    const challenge = await requestEmailChallenge(opts.store, fromEmail, {
      inbox: opts.inbox,
      challengePrefix: opts.challengePrefix,
    });
    if (!challenge.ok || !challenge.hash || !challenge.instructions) {
      return { ok: challenge.ok, reason: challenge.ok ? "already verified" : challenge.reason, verified: challenge.ok };
    }

    if (!challenge.minted) return { ok: true, challenged: false, reason: "challenge already pending" };
    await opts.sendColdStartReply({
      toEmail: challenge.email,
      hash: challenge.hash,
      instructions: challenge.instructions,
    });
    return { ok: true, challenged: true };
  }

  const senderAuth = await opts.verifySenderAuth({ fromEmail, emailId, message: opts.message });
  const confirmed = await confirmEmailChallenge(opts.store, { hash, fromEmail, senderAuth });
  return confirmed.ok
    ? { ok: true, verified: true }
    : { ok: false, reason: confirmed.reason };
}

