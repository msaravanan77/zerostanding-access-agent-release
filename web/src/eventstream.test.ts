import { test } from "node:test";
import assert from "node:assert/strict";
import { crc32, decodeFrames } from "./eventstream.ts";

const enc = new TextEncoder();

/** Encode one frame with string headers, the way the harness sends them. */
function frame(headers: Record<string, string>, payload: string): Uint8Array {
  const hs: number[] = [];
  for (const [k, v] of Object.entries(headers)) {
    const kb = enc.encode(k), vb = enc.encode(v);
    hs.push(kb.length, ...kb, 7, vb.length >> 8, vb.length & 0xff, ...vb);
  }
  const pb = enc.encode(payload);
  const total = 12 + hs.length + pb.length + 4;
  const out = new Uint8Array(total);
  const dv = new DataView(out.buffer);
  dv.setUint32(0, total);
  dv.setUint32(4, hs.length);
  dv.setUint32(8, crc32(out.subarray(0, 8)));
  out.set(hs, 12);
  out.set(pb, 12 + hs.length);
  dv.setUint32(total - 4, crc32(out.subarray(0, total - 4)));
  return out;
}

const concat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};

test("crc32 matches the standard check value", () => {
  assert.equal(crc32(enc.encode("123456789")), 0xcbf43926);
});

test("decodes consecutive frames with headers and payload", () => {
  const a = frame({ ":event-type": "messageStart", ":message-type": "event" }, '{"role":"assistant"}');
  const b = frame({ ":event-type": "messageStop" }, '{"stopReason":"end_turn"}');
  const { frames, rest } = decodeFrames(concat(a, b));
  assert.equal(rest.length, 0);
  assert.equal(frames.length, 2);
  assert.equal(frames[0].headers[":event-type"], "messageStart");
  assert.equal(frames[0].headers[":message-type"], "event");
  assert.deepEqual(JSON.parse(new TextDecoder().decode(frames[1].payload)), { stopReason: "end_turn" });
});

test("a frame split across network chunks is decoded once complete", () => {
  const a = frame({ ":event-type": "contentBlockDelta" }, '{"delta":{"text":"hello"}}');
  for (let cut = 1; cut < a.length; cut++) {
    const first = decodeFrames(a.slice(0, cut));
    assert.equal(first.frames.length, 0, `cut at ${cut}`);
    const second = decodeFrames(concat(first.rest, a.slice(cut)));
    assert.equal(second.frames.length, 1, `cut at ${cut}`);
    assert.equal(second.rest.length, 0);
  }
});

test("a corrupted frame is rejected, not silently misread", () => {
  const a = frame({ ":event-type": "contentBlockDelta" }, '{"delta":{"text":"granted"}}');
  const bad = a.slice();
  bad[bad.length - 8] ^= 0xff; // flip a payload byte
  assert.throws(() => decodeFrames(bad), /message checksum/);
  const badPrelude = a.slice();
  badPrelude[2] ^= 0x01;
  assert.throws(() => decodeFrames(badPrelude), /checksum|length/);
});
