// Browser calls to Cognito (sign-in) and the AgentCore harness (chat). Both endpoints allow cross-origin requests,
// so the SPA needs no server of its own. The access token lives in memory only; nothing is written to storage.
import { decodeFrames } from "./eventstream.ts";

const REGION = import.meta.env.VITE_REGION || "us-east-1";
const USER_CLIENT_ID = import.meta.env.VITE_USER_CLIENT_ID as string | undefined;
const HARNESS_ARN = import.meta.env.VITE_HARNESS_ARN as string | undefined;

export const configured = Boolean(USER_CLIENT_ID && HARNESS_ARN);

export type Session = { accessToken: string; username: string; groups: string[]; expiresAt: number };

function claims(jwt: string): Record<string, any> {
  const p = jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
  return JSON.parse(atob(p + "=".repeat((4 - (p.length % 4)) % 4)));
}

export class AuthError extends Error {}

/** USER_PASSWORD_AUTH with the public user client: the same sign-in the zs CLI does. */
export async function signIn(username: string, password: string): Promise<Session> {
  const r = await fetch(`https://cognito-idp.${REGION}.amazonaws.com/`, {
    method: "POST",
    headers: { "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "AWSCognitoIdentityProviderService.InitiateAuth" },
    body: JSON.stringify({ ClientId: USER_CLIENT_ID, AuthFlow: "USER_PASSWORD_AUTH", AuthParameters: { USERNAME: username, PASSWORD: password } }),
  });
  const body = await r.json().catch(() => ({}));
  if (!r.ok) throw new AuthError(body.__type?.includes("NotAuthorized") ? "Incorrect username or password." : body.message || `Sign-in failed (HTTP ${r.status}).`);
  if (body.ChallengeName) throw new AuthError(`This account needs a step this page does not support yet (${body.ChallengeName}).`);
  const token = body.AuthenticationResult.AccessToken as string;
  const c = claims(token);
  return { accessToken: token, username: c.username, groups: c["cognito:groups"] ?? [], expiresAt: c.exp * 1000 };
}

export const newSessionId = () => "zs-" + crypto.randomUUID().replace(/-/g, "");

/** Send one message to the harness as the signed-in user; calls onEvent for every event in the stream as it arrives. */
export async function invokeHarness(
  session: Session,
  sessionId: string,
  text: string,
  onEvent: (type: string, payload: Record<string, any>) => void,
  signal?: AbortSignal,
): Promise<void> {
  const url = `https://bedrock-agentcore.${REGION}.amazonaws.com/harnesses/invoke?harnessArn=${encodeURIComponent(HARNESS_ARN!)}`;
  const r = await fetch(url, {
    method: "POST",
    signal,
    headers: {
      "Content-Type": "application/json",
      Authorization: `Bearer ${session.accessToken}`,
      "X-Amzn-Bedrock-AgentCore-Runtime-Session-Id": sessionId,
    },
    body: JSON.stringify({ messages: [{ role: "user", content: [{ text }] }] }),
  });
  if (r.status === 401 || r.status === 403) throw new AuthError("Your sign-in was not accepted or has expired. Please sign in again.");
  if (!r.ok || !(r.headers.get("content-type") || "").includes("eventstream")) {
    throw new Error(`The assistant could not be reached (HTTP ${r.status}). ${(await r.text()).slice(0, 300)}`);
  }
  const reader = r.body!.getReader();
  const utf8 = new TextDecoder();
  let pending: Uint8Array = new Uint8Array(0);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    const buf = new Uint8Array(pending.length + value.length);
    buf.set(pending);
    buf.set(value, pending.length);
    const { frames, rest } = decodeFrames(buf);
    pending = rest;
    for (const f of frames) {
      const type = String(f.headers[":event-type"] ?? f.headers[":exception-type"] ?? "");
      let payload: Record<string, any> = {};
      try {
        payload = JSON.parse(utf8.decode(f.payload) || "{}");
      } catch {
        payload = { message: utf8.decode(f.payload) };
      }
      onEvent(type, payload);
    }
  }
  if (pending.length) throw new Error("The reply stream ended in the middle of a message.");
}
