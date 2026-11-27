import { createHmac, timingSafeEqual } from "node:crypto";
import { NextResponse } from "next/server";

/*
 * OpenAI webhook receiver — POST /api/webhooks/openai
 *
 * OpenAI delivers events here (agent sessions, background responses, ...).
 * The endpoint is registered in the OpenAI Platform dashboard for the
 * "Codex" project. It answers 200 fast, checks OpenAI's Svix-style
 * signature when OPENAI_WEBHOOK_SECRET is set, and logs every event as
 * one standard JSON line so the other systems (n8n, JTCombs-Machine,
 * context-db) can all read the same shape later:
 *
 *   { "webhook_event": { "source": "openai", "type": "...",
 *     "id": "...", "received_at": "ISO-8601", "data": {...} } }
 *
 * Env: OPENAI_WEBHOOK_SECRET — the endpoint's signing secret (whsec_...)
 * from the OpenAI dashboard. Until it is set, events are accepted
 * unsigned (bootstrap only) and a warning is logged; once set,
 * verification is enforced and bad signatures get 401.
 *
 * This route is exempt from the login gate in proxy.ts — OpenAI's
 * delivery has no user session. It keeps no state and needs no
 * database, so it stays up even when the other systems are down.
 */

/* No `runtime` / `dynamic` segment config here: this project enables
 * `cacheComponents`, which rejects them. The POST handler reads the
 * request body and headers, so it stays dynamic on its own. */

const TOLERANCE_SECONDS = 5 * 60;

function getSecretKey(): Buffer | null {
  const raw = process.env.OPENAI_WEBHOOK_SECRET;
  if (!raw) {
    return null;
  }
  const base64 = raw.startsWith("whsec_") ? raw.slice("whsec_".length) : raw;
  return Buffer.from(base64, "base64");
}

function verifySignature(
  secretKey: Buffer,
  id: string,
  timestamp: string,
  signatureHeader: string,
  rawBody: string
): boolean {
  const signedPayload = `${id}.${timestamp}.${rawBody}`;
  const expected = createHmac("sha256", secretKey)
    .update(signedPayload, "utf8")
    .digest("base64");

  return signatureHeader
    .split(" ")
    .map((entry) => (entry.startsWith("v1,") ? entry.slice(3) : entry))
    .some((candidate) => {
      const a = Buffer.from(candidate, "base64");
      const b = Buffer.from(expected, "base64");
      return a.length === b.length && timingSafeEqual(a, b);
    });
}

export async function GET() {
  return NextResponse.json({
    ok: true,
    endpoint: "openai-webhook",
    status: "listening",
  });
}

export async function POST(request: Request) {
  const rawBody = await request.text();
  const webhookId = request.headers.get("webhook-id") ?? "";
  const webhookTimestamp = request.headers.get("webhook-timestamp") ?? "";
  const webhookSignature = request.headers.get("webhook-signature") ?? "";

  if (process.env.OPENAI_WEBHOOK_SECRET) {
    const timestampSeconds = Number.parseInt(webhookTimestamp, 10);
    const fresh =
      !Number.isNaN(timestampSeconds) &&
      Math.abs(Date.now() / 1000 - timestampSeconds) <= TOLERANCE_SECONDS;

    const secretKey = getSecretKey();
    const valid =
      fresh &&
      Boolean(webhookId) &&
      Boolean(webhookSignature) &&
      secretKey !== null &&
      verifySignature(
        secretKey,
        webhookId,
        webhookTimestamp,
        webhookSignature,
        rawBody
      );

    if (!valid) {
      return NextResponse.json({ error: "invalid signature" }, { status: 401 });
    }
  } else {
    console.warn(
      "[openai-webhook] OPENAI_WEBHOOK_SECRET not set — accepting unsigned event (set the secret to enforce verification)"
    );
  }

  let event: { type?: string; id?: string; data?: unknown };
  try {
    event = JSON.parse(rawBody);
  } catch {
    return NextResponse.json({ error: "invalid json" }, { status: 400 });
  }

  const record = {
    source: "openai",
    type: event.type ?? "unknown",
    id: event.id ?? webhookId,
    received_at: new Date().toISOString(),
    data: event.data ?? null,
  };

  console.log(JSON.stringify({ webhook_event: record }));

  return NextResponse.json({ received: true }, { status: 200 });
}
