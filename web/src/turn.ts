// Builds one agent turn from the harness event stream: the reply text plus what happened on the way
// (lifecycle hook decisions, tool calls the model made, and each tool's result as the broker returned it).
// Pure state, no I/O, so it can be tested offline with recorded events.

export type ToolResult = { status: string; text: string; json?: Record<string, unknown> };
export type Step =
  | { kind: "hook"; name: string; type: string; decision: string; reason?: string }
  | { kind: "tool"; id: string; name: string; input: string; hook?: { decision: string; reason?: string }; result?: ToolResult };
export type Turn = { text: string; steps: Step[]; errors: string[]; done: boolean; stop?: string };

export const emptyTurn = (): Turn => ({ text: "", steps: [], errors: [], done: false });

type State = { turn: Turn; role?: string; openTool?: string; openResult?: string };
export type TurnBuilder = { state: State };

export function newBuilder(): TurnBuilder {
  return { state: { turn: emptyTurn() } };
}

type Json = Record<string, any>;

function tool(turn: Turn, id?: string): Extract<Step, { kind: "tool" }> | undefined {
  for (let i = turn.steps.length - 1; i >= 0; i--) {
    const s = turn.steps[i];
    if (s.kind === "tool" && (id === undefined || s.id === id)) return s;
  }
  return undefined;
}

/** Apply one event; returns a fresh Turn object (safe to hand to React state). */
export function apply(b: TurnBuilder, eventType: string, p: Json): Turn {
  const st = b.state;
  const t = st.turn;
  switch (eventType) {
    case "messageStart":
      st.role = p.role;
      break;
    case "contentBlockStart": {
      const start = p.start ?? {};
      if (start.toolUse) {
        t.steps.push({ kind: "tool", id: start.toolUse.toolUseId, name: start.toolUse.name, input: "" });
        st.openTool = start.toolUse.toolUseId;
        st.openResult = undefined;
      } else if (start.toolResult) {
        const s = tool(t, start.toolResult.toolUseId);
        if (s) s.result = { status: start.toolResult.status ?? "", text: "" };
        st.openResult = start.toolResult.toolUseId;
        st.openTool = undefined;
      }
      break;
    }
    case "contentBlockDelta": {
      const d = p.delta ?? {};
      if (typeof d.text === "string" && st.role === "assistant") t.text += d.text;
      if (d.toolUse && st.openTool) {
        const s = tool(t, st.openTool);
        if (s) s.input += d.toolUse.input ?? "";
      }
      if (Array.isArray(d.toolResult) && st.openResult) {
        const s = tool(t, st.openResult);
        if (s?.result) s.result.text += d.toolResult.map((x: Json) => x.text ?? "").join("");
      }
      break;
    }
    case "contentBlockStop":
      if (st.openResult) {
        const s = tool(t, st.openResult);
        if (s?.result) {
          try {
            const j = JSON.parse(s.result.text);
            if (j && typeof j === "object" && !Array.isArray(j)) s.result.json = j;
          } catch {
            /* not JSON: keep the text (e.g. a Gateway or policy error) */
          }
        }
      }
      st.openTool = undefined;
      st.openResult = undefined;
      break;
    case "hookEvent": {
      // before_tool_call arrives after the model's tool call and before the tool runs: it belongs to that call, not after it
      const pendingTool = tool(t);
      if (p.type === "before_tool_call" && pendingTool && !pendingTool.result && !pendingTool.hook) {
        pendingTool.hook = { decision: p.decision ?? "", reason: p.reason || undefined };
        break;
      }
      t.steps.push({ kind: "hook", name: p.name ?? "", type: p.type ?? "", decision: p.decision ?? "", reason: p.reason || undefined });
      break;
    }
    case "messageStop":
      t.stop = p.stopReason;
      break;
    case "metadata":
      break;
    default:
      if (/xception|rror/.test(eventType)) t.errors.push(`${eventType}: ${p.message ?? JSON.stringify(p)}`);
  }
  st.turn = { ...t, steps: t.steps.map((s) => (s.kind === "tool" ? { ...s, hook: s.hook && { ...s.hook }, result: s.result && { ...s.result } } : { ...s })) };
  return st.turn;
}

export const shortName = (name: string) => name.replace(/^.*___/, "");

/** The broker's grant_access answers in this turn, as the broker returned them (not the model's wording). */
export function brokerDecisions(turn: Turn) {
  return turn.steps
    .filter((s): s is Extract<Step, { kind: "tool" }> => s.kind === "tool" && shortName(s.name) === "grant_access")
    .map((s) => ({
      decision: (s.result?.json?.decision as string | undefined) ?? (s.result ? (s.result.status === "error" ? "blocked" : "unknown") : "pending"),
      rule: (s.result?.json?.rule as string | undefined) ?? "",
      reason: (s.result?.json?.reason as string | undefined) ?? (s.result && !s.result.json ? s.result.text : ""),
      grantId: (s.result?.json?.grant_id as string | undefined) ?? "",
    }));
}
