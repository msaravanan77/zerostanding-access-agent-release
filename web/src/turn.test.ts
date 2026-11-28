import { test } from "node:test";
import assert from "node:assert/strict";
import { apply, brokerDecisions, newBuilder, type Turn } from "./turn.ts";

type Ev = [string, Record<string, unknown>];

function run(events: Ev[]): Turn {
  const b = newBuilder();
  let t = b.state.turn;
  for (const [type, p] of events) t = apply(b, type, p);
  return t;
}

const toolCall = (id: string, name: string, input: string, result: string, status = "success"): Ev[] => [
  ["messageStart", { role: "assistant" }],
  ["contentBlockStart", { contentBlockIndex: 0, start: { toolUse: { name, toolUseId: id } } }],
  ["contentBlockDelta", { contentBlockIndex: 0, delta: { toolUse: { input: input.slice(0, 10) } } }],
  ["contentBlockDelta", { contentBlockIndex: 0, delta: { toolUse: { input: input.slice(10) } } }],
  ["contentBlockStop", { contentBlockIndex: 0 }],
  ["messageStop", { stopReason: "tool_use" }],
  ["hookEvent", { decision: "allow", name: "zs_hook", type: "before_tool_call" }],
  ["messageStart", { role: "user" }],
  ["contentBlockStart", { contentBlockIndex: 0, start: { toolResult: { status, toolUseId: id } } }],
  ["contentBlockDelta", { contentBlockIndex: 0, delta: { toolResult: [{ text: result.slice(0, 15) }] } }],
  ["contentBlockDelta", { contentBlockIndex: 0, delta: { toolResult: [{ text: result.slice(15) }] } }],
  ["contentBlockStop", { contentBlockIndex: 0 }],
  ["messageStop", { stopReason: "tool_result" }],
];

const reply = (text: string): Ev[] => [
  ["messageStart", { role: "assistant" }],
  ["contentBlockDelta", { contentBlockIndex: 0, delta: { text: text.slice(0, 5) } }],
  ["contentBlockDelta", { contentBlockIndex: 0, delta: { text: text.slice(5) } }],
  ["contentBlockStop", { contentBlockIndex: 0 }],
  ["messageStop", { stopReason: "end_turn" }],
];

const INPUT = '{"actions":["ec2:DescribeInstances"],"duration_minutes":15,"resource":"*","service":"ec2"}';

test("denied: the broker's own decision and rule are read from the tool result (shape recorded from the live stack)", () => {
  const t = run([
    ["hookEvent", { decision: "allow", name: "zs_inv_hook", type: "before_invocation" }],
    ...toolCall("t1", "broker___grant_access", INPUT,
      '{"decision":"denied","rule":"R1/R6","reason":"you have no entitlement for ec2","offer":"request_escalation","design":"C"}'),
    ...reply("Sorry, I can't grant you EC2 access."),
  ]);
  assert.equal(t.text, "Sorry, I can't grant you EC2 access.");
  assert.deepEqual(brokerDecisions(t), [{ decision: "denied", rule: "R1/R6", reason: "you have no entitlement for ec2", grantId: "" }]);
  const tool = t.steps.find((s) => s.kind === "tool");
  assert.ok(tool && tool.kind === "tool");
  assert.deepEqual(JSON.parse(tool.input), JSON.parse(INPUT));
  // the invocation hook stays a step of its own; the tool hook is attached to the call it guarded
  assert.deepEqual(t.steps.map((s) => s.kind), ["hook", "tool"]);
  assert.deepEqual(tool.hook, { decision: "allow", reason: undefined });
});

test("a hook that denies a tool call is attached to that call, with its reason", () => {
  const events = toolCall("t9", "shell", '{"command":"aws sts get-caller-identity"}', "", "error")
    .map(([type, p]): Ev => (type === "hookEvent" ? [type, { decision: "deny", name: "zs_hook", type: "before_tool_call", reason: "unknown tool" }] : [type, p]));
  const t = run(events);
  const s = t.steps[0];
  assert.ok(s.kind === "tool");
  assert.deepEqual(s.hook, { decision: "deny", reason: "unknown tool" });
});

test("granted: grant id comes from the broker, and tool-result text never leaks into the reply", () => {
  const t = run([
    ...toolCall("t1", "broker___grant_access", INPUT,
      '{"decision":"granted","grant_id":"g-8abb5bd35ae1","service":"ec2","resource":"*","actions":["ec2:DescribeInstances"],"minutes":15}'),
    ...reply("The key is ready."),
  ]);
  assert.equal(t.text, "The key is ready.");
  assert.equal(brokerDecisions(t)[0].decision, "granted");
  assert.equal(brokerDecisions(t)[0].grantId, "g-8abb5bd35ae1");
});

test("a key the model writes in its reply is not treated as a grant", () => {
  const t = run(reply("Here is your key: g-123456789abc, AKIAEXAMPLE"));
  assert.deepEqual(brokerDecisions(t), []);
});

test("a Gateway error (e.g. Cedar refusing the shape) shows as blocked with its text", () => {
  const t = run(toolCall("t1", "broker___grant_access", INPUT.replace("15", "480"), "Tool call denied by policy zs_shape_rules", "error"));
  assert.equal(brokerDecisions(t)[0].decision, "blocked");
  assert.match(brokerDecisions(t)[0].reason, /denied by policy/);
});

test("stream exceptions are surfaced", () => {
  const t = run([["throttlingException", { message: "Rate exceeded" }]]);
  assert.deepEqual(t.errors, ["throttlingException: Rate exceeded"]);
});
