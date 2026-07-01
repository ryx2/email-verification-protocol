import { evaluateAuthResults, headerValues, rawHeaderValues, type InboundAuthVerdict } from "./auth-results.js";

const RESEND_RECEIVING_URL = "https://api.resend.com/emails/receiving";

export type FetchLike = typeof fetch;

export async function fetchResendReceivedEmail(opts: {
  apiKey: string;
  emailId: string;
  fetch?: FetchLike;
  timeoutMs?: number;
}): Promise<{ headers?: unknown; rawUrl?: string } | null> {
  const fetchImpl = opts.fetch ?? fetch;
  if (!opts.apiKey || !opts.emailId) return null;

  try {
    const response = await fetchImpl(`${RESEND_RECEIVING_URL}/${encodeURIComponent(opts.emailId)}`, {
      headers: { authorization: `Bearer ${opts.apiKey}` },
      signal: AbortSignal.timeout(opts.timeoutMs ?? 7000),
    });
    if (!response.ok) return null;
    const data = await response.json().catch(() => null) as { headers?: unknown; raw?: { download_url?: string } } | null;
    return data ? { headers: data.headers, rawUrl: data.raw?.download_url } : null;
  } catch {
    return null;
  }
}

export async function fetchRawMimeHead(url: string, opts: { fetch?: FetchLike; timeoutMs?: number } = {}): Promise<string | null> {
  const fetchImpl = opts.fetch ?? fetch;
  try {
    const response = await fetchImpl(url, { signal: AbortSignal.timeout(opts.timeoutMs ?? 7000) });
    if (!response.ok) return null;
    return (await response.text()).slice(0, 65_536);
  } catch {
    return null;
  }
}

export async function verifyResendInboundSenderAuth(opts: {
  apiKey: string;
  emailId?: string;
  fromEmail: string;
  trustedAuthservIds?: string[];
  fetch?: FetchLike;
  timeoutMs?: number;
}): Promise<InboundAuthVerdict> {
  const fromDomain = String(opts.fromEmail ?? "").split("@")[1]?.toLowerCase().replace(/\.$/, "") ?? "";
  if (!fromDomain) return { result: "unknown", detail: "no From domain" };
  if (!opts.emailId) return { result: "unknown", detail: "no email id to fetch received message" };

  let authResults: string[] = [];
  let receivedSpf: string[] = [];
  const received = await fetchResendReceivedEmail({
    apiKey: opts.apiKey,
    emailId: opts.emailId,
    fetch: opts.fetch,
    timeoutMs: opts.timeoutMs,
  });

  if (received) {
    authResults = headerValues(received.headers, "authentication-results");
    receivedSpf = headerValues(received.headers, "received-spf");
    if (!authResults.length && !receivedSpf.length && received.rawUrl) {
      const mime = await fetchRawMimeHead(received.rawUrl, { fetch: opts.fetch, timeoutMs: opts.timeoutMs });
      if (mime) {
        authResults = rawHeaderValues(mime, "authentication-results");
        receivedSpf = rawHeaderValues(mime, "received-spf");
      }
    }
  }

  return evaluateAuthResults({
    authResults,
    receivedSpf,
    fromDomain,
    trustedAuthservIds: opts.trustedAuthservIds,
  });
}

