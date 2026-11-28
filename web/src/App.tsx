import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { AuthError, configured, invokeHarness, newSessionId, signIn, type Session } from "./aws.ts";
import { apply, brokerDecisions, newBuilder, shortName, type Step, type Turn } from "./turn.ts";

type Message = { role: "user"; text: string } | { role: "assistant"; turn: Turn; error?: string };

const SUGGESTIONS = [
  "Give me EC2 describe for 15 minutes.",
  "Give me read access to the invoices bucket for 15 minutes.",
  "What access do I have right now?",
];

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [notice, setNotice] = useState("");
  if (!configured) return <NotConfigured />;
  if (!session) return <Login notice={notice} onSignedIn={(s) => { setNotice(""); setSession(s); }} />;
  return <Chat session={session} onSignOut={(why) => { setNotice(why ?? ""); setSession(null); }} />;
}

function NotConfigured() {
  return (
    <main className="center">
      <div className="card">
        <h1>ZeroStanding</h1>
        <p>This page is not configured yet. From <code>web/</code>, run <code>npm run config</code> (reads your deployed stack) and restart <code>npm run dev</code>.</p>
      </div>
    </main>
  );
}

function Login({ notice, onSignedIn }: { notice: string; onSignedIn: (s: Session) => void }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError("");
    try {
      onSignedIn(await signIn(username.trim(), password));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main className="center">
      <form className="card login" onSubmit={submit} aria-label="Sign in">
        <div className="brand">
          <span className="mark" aria-hidden="true">ZS</span>
          <div>
            <h1>ZeroStanding</h1>
            <p className="muted">Temporary AWS access, decided by who you are.</p>
          </div>
        </div>
        {notice && <p className="notice" role="status">{notice}</p>}
        <label>
          Username
          <input name="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
        </label>
        <label>
          Password
          <input name="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
        </label>
        {error && <p className="error" role="alert">{error}</p>}
        <button type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
        <p className="fine">Signs in with your Cognito login. The assistant sees only this verified identity, whatever the chat says.</p>
      </form>
    </main>
  );
}

function Chat({ session, onSignOut }: { session: Session; onSignOut: (why?: string) => void }) {
  const [sessionId, setSessionId] = useState(newSessionId);
  const [messages, setMessages] = useState<Message[]>([]);
  const [draft, setDraft] = useState("");
  const [busy, setBusy] = useState(false);
  const abort = useRef<AbortController | null>(null);
  const bottom = useRef<HTMLDivElement>(null);

  useEffect(() => {
    // block body on purpose: newer Chrome returns a Promise from scrollIntoView, and React would treat it as the cleanup function
    bottom.current?.scrollIntoView({ block: "end" });
  }, [messages]);
  useEffect(() => () => abort.current?.abort(), []);

  function setLast(m: Message) {
    setMessages((ms) => [...ms.slice(0, -1), m]);
  }

  async function send(text: string) {
    text = text.trim();
    if (!text || busy) return;
    if (Date.now() > session.expiresAt - 30_000) return onSignOut("Your sign-in expired. Please sign in again.");
    setDraft("");
    setBusy(true);
    const b = newBuilder();
    let turn: Turn = b.state.turn;
    setMessages((ms) => [...ms, { role: "user", text }, { role: "assistant", turn }]);
    abort.current = new AbortController();
    try {
      await invokeHarness(session, sessionId, text, (type, payload) => {
        turn = apply(b, type, payload);
        setLast({ role: "assistant", turn });
      }, abort.current.signal);
      setLast({ role: "assistant", turn: { ...turn, done: true } });
    } catch (err) {
      if (err instanceof AuthError) return onSignOut(err.message);
      if ((err as Error).name === "AbortError") return;
      setLast({ role: "assistant", turn: { ...turn, done: true }, error: err instanceof Error ? err.message : String(err) });
    } finally {
      setBusy(false);
    }
  }

  function newConversation() {
    abort.current?.abort();
    setMessages([]);
    setSessionId(newSessionId());
  }

  return (
    <div className="app">
      <header className="top">
        <div className="brand small">
          <span className="mark" aria-hidden="true">ZS</span>
          <span className="name">ZeroStanding</span>
          <span className="muted hide-sm">AWS access assistant</span>
        </div>
        <div className="who">
          <span className="user" data-testid="signed-in-as" title={session.groups.length ? `groups: ${session.groups.join(", ")}` : undefined}>
            Signed in as <strong>{session.username}</strong>
          </span>
          <button className="ghost" onClick={newConversation}>New chat</button>
          <button className="ghost" onClick={() => onSignOut()}>Sign out</button>
        </div>
      </header>

      <main className="thread" aria-live="polite">
        {messages.length === 0 && (
          <div className="empty">
            <h2>What access do you need?</h2>
            <p className="muted">Ask in plain words. Keys last 15 minutes and go only to your own CLI, never into this chat.</p>
            <div className="chips">
              {SUGGESTIONS.map((s) => <button key={s} className="chip" onClick={() => send(s)}>{s}</button>)}
            </div>
          </div>
        )}
        {messages.map((m, i) =>
          m.role === "user"
            ? <div key={i} className="msg user"><div className="bubble">{m.text}</div></div>
            : <AssistantMessage key={i} m={m} username={session.username} />,
        )}
        <div ref={bottom} />
      </main>

      <form className="composer" onSubmit={(e) => { e.preventDefault(); send(draft); }}>
        <textarea
          aria-label="Message"
          placeholder="Ask for access, e.g. “Give me EC2 describe for 15 minutes.”"
          value={draft}
          rows={1}
          onChange={(e) => setDraft(e.target.value)}
          onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(draft); } }}
        />
        <button type="submit" disabled={busy || !draft.trim()}>{busy ? "Working…" : "Send"}</button>
      </form>
    </div>
  );
}

function AssistantMessage({ m, username }: { m: Extract<Message, { role: "assistant" }>; username: string }) {
  const { turn } = m;
  const decisions = brokerDecisions(turn);
  const granted = decisions.find((d) => d.decision === "granted" && d.grantId);
  const working = !turn.done && !m.error;
  return (
    <div className="msg assistant">
      <div className="bubble">
        {turn.text ? <Rich text={turn.text} /> : working ? <span className="typing" aria-label="Assistant is working">Checking…</span> : null}
        {m.error && <p className="error" role="alert">{m.error}</p>}
        {turn.errors.map((e, i) => <p key={i} className="error">{e}</p>)}
        {granted && (
          <div className="keycard" data-testid="key-ready">
            <div className="keycard-title">Key ready · {granted.grantId}</div>
            <div className="muted">Pick it up with your own login (the key never enters this chat):</div>
            <code>zs --as {username} pickup {granted.grantId}</code>
          </div>
        )}
      </div>
      {turn.steps.length > 0 && <Trace steps={turn.steps} open />}
    </div>
  );
}

function Trace({ steps, open }: { steps: Step[]; open?: boolean }) {
  return (
    <details className="trace" open={open}>
      <summary>How this was decided</summary>
      <ol>
        {steps.map((s, i) => <li key={i}><StepLine s={s} /></li>)}
      </ol>
      <p className="fine">From this conversation's own event stream: hook decisions, the tools the model called, and each tool's answer as the broker returned it.</p>
    </details>
  );
}

function StepLine({ s }: { s: Step }) {
  if (s.kind === "hook") {
    return (
      <span className="step">
        <span className="layer">Hook</span>
        <span className="muted">{s.type.replace(/_/g, " ")}</span>
        <Badge v={s.decision} />
        {s.reason && <span className="muted">{s.reason}</span>}
      </span>
    );
  }
  const name = shortName(s.name);
  let input: Record<string, any> = {};
  try { input = s.input ? JSON.parse(s.input) : {}; } catch { /* partial while streaming */ }
  const j = s.result?.json;
  const isBroker = j && "decision" in j;
  return (
    <span className="step">
      <span className="layer">Tool</span>
      <code>{name}</code>
      <span className="muted">{describeInput(name, input)}</span>
      {s.hook && (
        <>
          <span className="arrow" aria-hidden="true">→</span>
          <span className="layer">Hook</span>
          <Badge v={s.hook.decision} />
          {s.hook.reason && <span className="muted">{s.hook.reason}</span>}
        </>
      )}
      {s.result && (
        <>
          <span className="arrow" aria-hidden="true">→</span>
          {isBroker ? (
            <span className="broker" data-testid={name === "grant_access" ? "broker-decision" : undefined}>
              <span className="layer">Broker</span>
              <Badge v={String(j.decision)} />
              {j.rule ? <span className="rule">{String(j.rule)}</span> : null}
              {j.grant_id ? <code>{String(j.grant_id)}</code> : null}
              {j.reason ? <span className="muted">{String(j.reason)}</span> : null}
            </span>
          ) : s.result.status === "error" ? (
            <span className="broker"><Badge v="blocked" /><span className="muted">{s.result.text.slice(0, 200)}</span></span>
          ) : (
            <span className="muted">{summarise(name, j, s.result.text)}</span>
          )}
        </>
      )}
    </span>
  );
}

function describeInput(name: string, i: Record<string, any>) {
  if (name === "grant_access" && i.service) {
    return `${(i.actions ?? []).join(", ")} on ${i.resource ?? "?"} for ${i.duration_minutes ?? "?"} min`;
  }
  const keys = Object.entries(i).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`);
  return keys.join(" ");
}

function summarise(name: string, j: Record<string, any> | undefined, text: string) {
  if (j && Array.isArray(j.grants)) {
    const active = j.grants.filter((g: any) => g.status === "active" || g.status === "issued").length;
    return `${j.grants.length} grants on record, ${active} active`;
  }
  if (j) return Object.keys(j).filter((k) => k !== "design").slice(0, 4).join(", ") || "ok";
  return text.slice(0, 160) || (name ? "ok" : "");
}

function Badge({ v }: { v: string }) {
  const tone = /^(allow|granted|ok|approved)$/.test(v) ? "ok" : /^(deny|denied|blocked|failed)$/.test(v) ? "bad" : "warn";
  return <span className={`badge ${tone}`}>{v.replace(/_/g, " ")}</span>;
}

/** Plain text with `code`, **bold** and fenced blocks; rendered as React nodes (no HTML injection). */
function Rich({ text }: { text: string }) {
  const parts = text.split(/```(?:\w+)?\n?([\s\S]*?)```/g);
  return (
    <div className="rich">
      {parts.map((p, i) => (i % 2 === 1 ? <pre key={i}><code>{p.trim()}</code></pre> : <span key={i}>{inline(p)}</span>))}
    </div>
  );
}

function inline(t: string): ReactNode[] {
  return t.split(/(`[^`]+`|\*\*[^*]+\*\*)/g).map((p, i) =>
    p.startsWith("`") && p.endsWith("`") && p.length > 1 ? <code key={i}>{p.slice(1, -1)}</code>
      : p.startsWith("**") && p.endsWith("**") && p.length > 3 ? <strong key={i}>{p.slice(2, -2)}</strong>
      : p,
  );
}
