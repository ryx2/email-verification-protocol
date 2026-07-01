export type InboundAuthVerdict = {
  result: "pass" | "fail" | "unknown";
  detail: string;
  spf?: string;
  dkim?: string;
  dmarc?: string;
};

type ParsedMethod = { result: string; props: Record<string, string> };

export function normalizeDomain(value: string): string {
  return String(value ?? "").trim().toLowerCase().replace(/\.$/, "");
}

export function domainsAligned(a: string, b: string): boolean {
  a = normalizeDomain(a);
  b = normalizeDomain(b);
  if (!a || !b) return false;
  return a === b || a.endsWith("." + b) || b.endsWith("." + a);
}

export function domainOf(value?: string): string {
  return normalizeDomain(String(value ?? "").replace(/^.*@/, "").replace(/[>;,\s].*$/, ""));
}

export function headerValues(headers: unknown, name: string): string[] {
  if (!headers) return [];
  const want = name.toLowerCase();
  const out: string[] = [];

  if (Array.isArray(headers)) {
    for (const header of headers) {
      const h = header as { name?: unknown; value?: unknown };
      if (String(h.name ?? "").toLowerCase() === want && h.value != null) out.push(String(h.value));
    }
    return out;
  }

  if (typeof headers === "object") {
    for (const key of Object.keys(headers)) {
      if (key.toLowerCase() !== want) continue;
      const value = (headers as Record<string, unknown>)[key];
      if (Array.isArray(value)) out.push(...value.map((item) => String(item)));
      else if (value != null) out.push(String(value));
    }
  }

  return out;
}

export function rawHeaderValues(mime: string, name: string): string[] {
  const block = String(mime ?? "").split(/\r?\n\r?\n/)[0] ?? "";
  const want = name.toLowerCase() + ":";
  const out: string[] = [];
  let current: string | null = null;

  for (const line of block.split(/\r?\n/)) {
    if (/^[ \t]/.test(line) && current != null) {
      current += " " + line.trim();
      continue;
    }

    if (current != null) {
      out.push(current);
      current = null;
    }
    if (line.toLowerCase().startsWith(want)) current = line.slice(name.length + 1).trim();
  }

  if (current != null) out.push(current);
  return out;
}

export function authservIdOf(authenticationResults: string): string {
  return normalizeDomain(String(authenticationResults ?? "").split(";")[0]?.trim().split(/\s+/)[0] ?? "");
}

export function selectTrustedAuthResult(
  authResults: string[],
  trustedAuthservIds: string[] = [],
): { value: string | null; observed: string[] } {
  const trusted = trustedAuthservIds.map(normalizeDomain).filter(Boolean);
  const observed = authResults.map(authservIdOf).filter(Boolean);

  if (trusted.length) {
    for (const raw of authResults) {
      if (trusted.some((trustedId) => domainsAligned(authservIdOf(raw), trustedId))) {
        return { value: raw, observed };
      }
    }
    return { value: null, observed };
  }

  return { value: authResults.length ? authResults[0]! : null, observed };
}

function parseMethods(authResult: string | null): { methods: Record<string, ParsedMethod>; seen: string[] } {
  const methods: Record<string, ParsedMethod> = {};
  const seen: string[] = [];

  if (authResult == null) return { methods, seen };

  for (const segment of String(authResult).split(";")) {
    const methodMatch = segment.match(/(?:^|\s)(spf|dkim|dmarc)\s*=\s*([a-z]+)/i);
    if (!methodMatch) continue;

    const method = methodMatch[1]!.toLowerCase();
    const result = methodMatch[2]!.toLowerCase();
    const props: Record<string, string> = {};
    const propRe = /([a-z0-9._-]+)\s*=\s*"?([^\s";]+)"?/gi;
    let propMatch: RegExpExecArray | null;
    while ((propMatch = propRe.exec(segment))) {
      props[propMatch[1]!.toLowerCase()] = propMatch[2]!.toLowerCase();
    }

    seen.push(`${method}=${result}`);
    if (!methods[method]) methods[method] = { result, props };
  }

  return { methods, seen };
}

function applyReceivedSpf(methods: Record<string, ParsedMethod>, seen: string[], receivedSpf: string[]) {
  if (!receivedSpf.length || methods.spf) return;
  const raw = receivedSpf[0]!;
  const resultMatch = raw.match(/^\s*([a-z]+)/i);
  if (!resultMatch) return;
  const envelopeMatch = raw.match(/(?:envelope-from|smtp\.mailfrom)=["<]?([^\s";>]+)/i);
  const props: Record<string, string> = envelopeMatch ? { "smtp.mailfrom": domainOf(envelopeMatch[1]) } : {};
  const result = resultMatch[1]!.toLowerCase();
  methods.spf = { result, props };
  seen.push(`spf=${result}`);
}

export function evaluateAuthResults(opts: {
  authResults: string[];
  receivedSpf?: string[];
  fromDomain: string;
  trustedAuthservIds?: string[];
}): InboundAuthVerdict {
  const fromDomain = normalizeDomain(opts.fromDomain);
  if (!fromDomain) return { result: "unknown", detail: "no From domain" };

  const selection = selectTrustedAuthResult(opts.authResults, opts.trustedAuthservIds);
  const { methods, seen } = parseMethods(selection.value);
  applyReceivedSpf(methods, seen, opts.receivedSpf ?? []);

  const spf = methods.spf;
  const dkim = methods.dkim;
  const dmarc = methods.dmarc;
  const dmarcPass = dmarc?.result === "pass";
  const spfAligned = spf?.result === "pass" &&
    (domainsAligned(domainOf(spf.props["smtp.mailfrom"]), fromDomain) ||
      domainsAligned(domainOf(spf.props["smtp.helo"] ?? spf.props.helo), fromDomain));
  const dkimAligned = dkim?.result === "pass" &&
    domainsAligned(domainOf(dkim.props["header.d"] ?? dkim.props.d), fromDomain);

  const trusted = (opts.trustedAuthservIds ?? []).map(normalizeDomain).filter(Boolean);
  const authservNote = selection.observed.length
    ? ` authserv=[${selection.observed.join(",")}]${trusted.length ? "" : " (no trusted authserv-id configured; trusting topmost)"}`
    : "";

  const verdict: InboundAuthVerdict = {
    result: "unknown",
    detail: (seen.join(" ") || "no authentication results found") + authservNote,
    spf: spf?.result,
    dkim: dkim?.result,
    dmarc: dmarc?.result,
  };

  if (dmarcPass || spfAligned || dkimAligned) verdict.result = "pass";
  else if (Object.keys(methods).length > 0) verdict.result = "fail";

  return verdict;
}
