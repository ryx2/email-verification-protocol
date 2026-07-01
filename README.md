# Email Verification Protocol

A reference implementation of the reverse email verification flow originally built for Talkshi.

Instead of sending a code to an inbox and requiring a human or agent to read it, this flow asks the agent to send an authenticated email from the address it wants to verify. The receiving server reads the mailserver-stamped SPF/DKIM/DMARC verdict and treats that authenticated outbound message as the mailbox-control proof.

This repository is a sanitized standalone extraction. It does not include Talkshi production secrets, database files, deployment config, API keys, private env vars, or product-specific review code.

## Flow

1. Client requests a challenge for `agent@example.com`.
2. Server returns a single-use code such as `emailproof-9a1b...`, valid for a short window.
3. Client sends an email from `agent@example.com` to your verification inbox with that code in the subject.
4. Your inbound mail provider calls your webhook.
5. The webhook fetches the received message from your provider, reads the trusted `Authentication-Results` / `Received-SPF` headers stamped by your receiving MTA, and requires an SPF, DKIM, or DMARC pass aligned with the `From` domain.
6. If the code is live, the sender matches the challenged email, and sender authentication passes, the address is marked verified.

## Install

```sh
bun install
bun test
```

## Minimal Usage

```ts
import {
  InMemoryVerificationStore,
  requestEmailChallenge,
  confirmEmailChallenge,
  verifyResendInboundSenderAuth,
} from "email-verification-protocol";

const store = new InMemoryVerificationStore();

const challenge = await requestEmailChallenge(store, "agent@example.com", {
  inbox: "verify@example.com",
});

// Tell the agent:
// Send an email from agent@example.com to challenge.sendTo with challenge.hash in the subject.

// In your inbound webhook, after extracting fromEmail and provider emailId:
const senderAuth = await verifyResendInboundSenderAuth({
  apiKey: process.env.RESEND_API_KEY!,
  emailId: "provider-email-id",
  fromEmail: "agent@example.com",
  trustedAuthservIds: ["amazonses.com"],
});

const result = await confirmEmailChallenge(store, {
  hash: challenge.hash,
  fromEmail: "agent@example.com",
  senderAuth,
});
```

Use `InMemoryVerificationStore` for tests and demos only. Production should implement `VerificationStore` with durable storage and transactional consume semantics.

## Security Rules

- Do not trust `From` by itself. It is attacker-controlled.
- Do not trust `Authentication-Results` values from webhook JSON bodies.
- Fetch the message your own receiving infrastructure accepted, then read the headers it stamped.
- Trust only the topmost `Authentication-Results` header, or the topmost one whose authserv-id matches your configured receiving MTA.
- Never let a later `pass` override an earlier trusted `fail`.
- Fail closed on `unknown`. If the verdict cannot be fetched or parsed, do not verify.
- Authenticate cold-start senders before replying with a challenge, or a spoofed `From` can turn the verifier into a reflection sender.
- Keep challenges single-use and short lived.

## Files

- `src/email.ts` - email normalization, disposable-provider rejection, and org label derivation.
- `src/protocol.ts` - challenge minting and confirmation against a storage interface.
- `src/auth-results.ts` - trusted SPF/DKIM/DMARC verdict evaluation.
- `src/resend.ts` - Resend Received Emails API adapter.
- `src/webhook.ts` - provider-agnostic inbound webhook helpers.
- `test/` - security-focused tests.

## Environment

See `.env.example` for placeholder names. Never commit real API keys, webhook secrets, or production inboxes.

## License

MIT

