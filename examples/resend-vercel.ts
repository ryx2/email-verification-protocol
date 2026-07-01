import {
  InMemoryVerificationStore,
  handleInboundVerificationMessage,
  verifyResendInboundSenderAuth,
} from "../src/index.js";

const store = new InMemoryVerificationStore();

export default async function handler(req: any, res: any) {
  if (req.method !== "POST") return res.status(405).json({ error: "POST only" });
  if (req.query?.key !== process.env.INBOUND_WEBHOOK_SECRET) {
    return res.status(401).json({ error: "Unauthorized" });
  }

  const event = typeof req.body === "string" ? JSON.parse(req.body) : req.body;
  const message = event?.data ?? event;

  const result = await handleInboundVerificationMessage({
    store,
    message,
    inbox: process.env.VERIFY_INBOX ?? "verify@example.com",
    verifySenderAuth: ({ fromEmail, emailId }) => verifyResendInboundSenderAuth({
      apiKey: process.env.RESEND_API_KEY!,
      emailId,
      fromEmail,
      trustedAuthservIds: (process.env.INBOUND_AUTHSERV_ID ?? "").split(",").filter(Boolean),
    }),
  });

  // Return 200 so the inbound provider does not retry messages that cannot verify.
  return res.status(200).json(result);
}

