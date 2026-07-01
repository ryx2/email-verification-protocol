import { describe, expect, test } from "bun:test";
import { evaluateAuthResults, rawHeaderValues, selectTrustedAuthResult } from "../src/auth-results.js";

describe("authentication result evaluation", () => {
  test("accepts trusted dmarc pass", () => {
    const verdict = evaluateAuthResults({
      fromDomain: "example.com",
      authResults: [
        "mx.receiver.test; dmarc=pass header.from=example.com; spf=pass smtp.mailfrom=example.com",
      ],
    });
    expect(verdict.result).toBe("pass");
    expect(verdict.dmarc).toBe("pass");
  });

  test("does not let forged lower auth-results pass override topmost fail", () => {
    const verdict = evaluateAuthResults({
      fromDomain: "victim.com",
      authResults: [
        "mx.receiver.test; dmarc=fail header.from=victim.com; spf=fail smtp.mailfrom=attacker.com",
        "forged.attacker.test; dmarc=pass header.from=victim.com; dkim=pass header.d=victim.com",
      ],
    });
    expect(verdict.result).toBe("fail");
    expect(verdict.dmarc).toBe("fail");
  });

  test("uses configured trusted authserv id", () => {
    const selection = selectTrustedAuthResult([
      "forwarder.example; dmarc=pass header.from=example.com",
      "amazonses.com; dmarc=fail header.from=example.com",
    ], ["amazonses.com"]);
    expect(selection.value).toContain("dmarc=fail");
  });

  test("returns unknown when configured authserv id is absent", () => {
    const verdict = evaluateAuthResults({
      fromDomain: "example.com",
      trustedAuthservIds: ["amazonses.com"],
      authResults: ["mx.other.test; dmarc=pass header.from=example.com"],
    });
    expect(verdict.result).toBe("unknown");
  });

  test("accepts aligned dkim pass", () => {
    const verdict = evaluateAuthResults({
      fromDomain: "mail.example.com",
      authResults: ["mx.receiver.test; dkim=pass header.d=example.com"],
    });
    expect(verdict.result).toBe("pass");
  });

  test("falls back to topmost received-spf", () => {
    const verdict = evaluateAuthResults({
      fromDomain: "example.com",
      authResults: [],
      receivedSpf: [
        "pass (receiver: domain of example.com designates 192.0.2.1 as permitted sender) client-ip=192.0.2.1; envelope-from=example.com",
      ],
    });
    expect(verdict.result).toBe("pass");
    expect(verdict.spf).toBe("pass");
  });

  test("unfolds raw MIME headers", () => {
    const values = rawHeaderValues("Subject: hi\r\nAuthentication-Results: mx.receiver.test;\r\n dmarc=pass header.from=example.com\r\n\r\nbody", "authentication-results");
    expect(values).toEqual(["mx.receiver.test; dmarc=pass header.from=example.com"]);
  });
});

