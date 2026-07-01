# Protocol Spec

## Participants

- **Verifier**: the service that wants to verify mailbox control.
- **Agent**: the client controlling an outbound mailbox.
- **Inbound provider**: the mail service that receives verification emails and calls the verifier's webhook.
- **Receiving MTA**: the mailserver that evaluates SPF, DKIM, and DMARC and stamps `Authentication-Results`.

## Challenge

The verifier accepts an email address, normalizes it, rejects disposable providers, creates or reuses an unconsumed challenge, and returns:

```json
{
  "email": "agent@example.com",
  "verified": false,
  "hash": "emailproof-0123456789abcdef01234567",
  "sendTo": "verify@example.com",
  "expiresInMinutes": 10
}
```

The hash must be:

- generated from cryptographic randomness;
- hard to guess;
- single-use;
- short lived.

## Confirmation

The agent sends email from the exact challenged address to the verification inbox with the hash in the subject.

The verifier confirms only when all conditions hold:

- the hash exists, is unconsumed, and is not expired;
- the canonicalized inbound `From` address equals the canonicalized challenged email;
- the sender authentication verdict is `pass`;
- the pass comes from trusted receiving infrastructure, not attacker-supplied headers.

## Sender Authentication

The verifier fetches the provider's stored received message by provider message id. It reads `Authentication-Results` and `Received-SPF` from that server-side record or from the raw MIME download exposed by the provider.

Evaluation uses exactly one trusted `Authentication-Results` header:

- if trusted authserv-id values are configured, use the first header whose authserv-id aligns with one of them;
- otherwise use the topmost header, because receiving MTAs prepend their verdicts above sender-supplied headers.

Accept when one of these holds:

- DMARC passed;
- SPF passed and the authenticated `smtp.mailfrom` or HELO domain aligns with the `From` domain;
- DKIM passed and the signed domain aligns with the `From` domain.

Otherwise return `fail` when trusted auth results exist, or `unknown` when no trusted verdict can be found. Treat both `fail` and `unknown` as non-verifying outcomes.

## Cold Start

An optional shortcut lets an agent email the verification inbox with no code. The verifier may mint a challenge and reply with the hash.

Before sending that reply, the verifier must authenticate the cold sender. Without that check, a spoofed `From` can cause unsolicited challenge mail to be sent to a third party.

Cold-start replies should also reject obvious system senders and use daily plus per-domain caps.

