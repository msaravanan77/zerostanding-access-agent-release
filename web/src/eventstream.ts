// Minimal decoder for the AWS event-stream framing the harness uses (application/vnd.amazon.eventstream).
// Frame: total length (4) | headers length (4) | prelude CRC32 (4) | headers | payload | message CRC32 (4), all big-endian.
// Frames can arrive split across network chunks, so decodeFrames returns the undecoded tail for the next call.

export type HeaderValue = string | number | boolean | bigint | Uint8Array;
export type Frame = { headers: Record<string, HeaderValue>; payload: Uint8Array };

const MAX_FRAME = 16 * 1024 * 1024;

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();

export function crc32(bytes: Uint8Array): number {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const utf8 = new TextDecoder();

function parseHeaders(b: Uint8Array): Record<string, HeaderValue> {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const out: Record<string, HeaderValue> = {};
  let o = 0;
  while (o < b.length) {
    const nameLen = b[o];
    const name = utf8.decode(b.subarray(o + 1, o + 1 + nameLen));
    o += 1 + nameLen;
    const type = b[o++];
    switch (type) {
      case 0: out[name] = true; break;
      case 1: out[name] = false; break;
      case 2: out[name] = dv.getInt8(o); o += 1; break;
      case 3: out[name] = dv.getInt16(o); o += 2; break;
      case 4: out[name] = dv.getInt32(o); o += 4; break;
      case 5: case 8: out[name] = dv.getBigInt64(o); o += 8; break;
      case 6: case 7: {
        const len = dv.getUint16(o);
        const v = b.subarray(o + 2, o + 2 + len);
        out[name] = type === 7 ? utf8.decode(v) : v.slice();
        o += 2 + len;
        break;
      }
      case 9: out[name] = b.slice(o, o + 16); o += 16; break;
      default: throw new Error(`event stream: unknown header type ${type}`);
    }
  }
  return out;
}

export function decodeFrames(buf: Uint8Array): { frames: Frame[]; rest: Uint8Array } {
  const frames: Frame[] = [];
  let off = 0;
  while (buf.length - off >= 12) {
    const dv = new DataView(buf.buffer, buf.byteOffset + off, buf.length - off);
    const total = dv.getUint32(0);
    const headersLen = dv.getUint32(4);
    if (total < 16 || total > MAX_FRAME || headersLen > total - 16) throw new Error("event stream: bad frame length");
    if (crc32(buf.subarray(off, off + 8)) !== dv.getUint32(8)) throw new Error("event stream: bad prelude checksum");
    if (buf.length - off < total) break;
    if (crc32(buf.subarray(off, off + total - 4)) !== dv.getUint32(total - 4)) throw new Error("event stream: bad message checksum");
    frames.push({
      headers: parseHeaders(buf.subarray(off + 12, off + 12 + headersLen)),
      payload: buf.slice(off + 12 + headersLen, off + total - 4),
    });
    off += total;
  }
  return { frames, rest: buf.slice(off) };
}
