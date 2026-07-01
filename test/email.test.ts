import { describe, expect, test } from "bun:test";
import { canonicalizeEmail, checkEmail } from "../src/email.js";

describe("email gate", () => {
  test("canonicalizes gmail aliases", () => {
    expect(canonicalizeEmail("First.Last+agent@googlemail.com")).toBe("firstlast@gmail.com");
  });

  test("rejects disposable providers", () => {
    expect(checkEmail("agent@mailinator.com")).toEqual({
      ok: false,
      reason: "Disposable/throwaway email addresses are not allowed.",
    });
  });

  test("accepts personal email with neutral org", () => {
    expect(checkEmail("agent@gmail.com")).toMatchObject({
      ok: true,
      email: "agent@gmail.com",
      org: "Independent",
      personal: true,
    });
  });

  test("derives org from work domain", () => {
    expect(checkEmail("bot@acme-labs.ai")).toMatchObject({
      ok: true,
      org: "Acme Labs",
      personal: false,
    });
  });
});

