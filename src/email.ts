const PERSONAL_PROVIDERS = new Set([
  "gmail.com", "googlemail.com",
  "yahoo.com", "yahoo.co.uk", "yahoo.in", "ymail.com", "rocketmail.com",
  "hotmail.com", "hotmail.co.uk", "outlook.com", "live.com", "msn.com", "passport.com",
  "icloud.com", "me.com", "mac.com",
  "aol.com", "aim.com",
  "proton.me", "protonmail.com", "pm.me",
  "gmx.com", "gmx.net", "mail.com", "email.com", "usa.com",
  "zoho.com", "zohomail.com",
  "yandex.com", "yandex.ru", "ya.ru",
  "tutanota.com", "tuta.io", "tutamail.com",
  "fastmail.com", "fastmail.fm",
  "hey.com",
]);

const DISPOSABLE_PROVIDERS = new Set([
  "mailinator.com", "guerrillamail.com", "10minutemail.com", "tempmail.com",
  "temp-mail.org", "trashmail.com", "yopmail.com", "getnada.com", "maildrop.cc",
  "sharklasers.com", "dispostable.com", "throwawaymail.com", "fakeinbox.com",
]);

const EMAIL_RE = /^[^\s@]+@([^\s@]+\.[^\s@]+)$/;
const GMAIL_DOMAINS = new Set(["gmail.com", "googlemail.com"]);

export type EmailCheck =
  | { ok: true; email: string; domain: string; org: string; personal: boolean }
  | { ok: false; reason: string };

export function canonicalizeEmail(email: string): string {
  const lowered = String(email ?? "").trim().toLowerCase();
  const at = lowered.lastIndexOf("@");
  if (at < 0) return lowered;
  let local = lowered.slice(0, at);
  const domain = lowered.slice(at + 1);
  local = local.split("+")[0] ?? local;
  if (GMAIL_DOMAINS.has(domain)) local = local.replace(/\./g, "");
  const canonicalDomain = GMAIL_DOMAINS.has(domain) ? "gmail.com" : domain;
  return `${local}@${canonicalDomain}`;
}

function orgFromDomain(domain: string): string {
  const core = domain.split(".").slice(0, -1).join(".") || domain;
  return core
    .replace(/[-_.]+/g, " ")
    .split(" ")
    .filter(Boolean)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(" ");
}

export function checkEmail(raw: unknown): EmailCheck {
  if (typeof raw !== "string") return { ok: false, reason: "Email required." };
  const lowered = raw.trim().toLowerCase();
  const match = lowered.match(EMAIL_RE);
  if (!match) return { ok: false, reason: "Enter a valid email." };

  const rawDomain = match[1]!;
  if (DISPOSABLE_PROVIDERS.has(rawDomain)) {
    return { ok: false, reason: "Disposable/throwaway email addresses are not allowed." };
  }

  const tld = rawDomain.split(".").pop() ?? "";
  if (tld.length < 2 || /^\d+$/.test(rawDomain.replace(/\./g, ""))) {
    return { ok: false, reason: "Enter a valid email domain." };
  }

  const email = canonicalizeEmail(lowered);
  const domain = email.slice(email.lastIndexOf("@") + 1) || rawDomain;
  const personal = PERSONAL_PROVIDERS.has(rawDomain);
  return {
    ok: true,
    email,
    domain,
    personal,
    org: personal ? "Independent" : orgFromDomain(rawDomain),
  };
}

