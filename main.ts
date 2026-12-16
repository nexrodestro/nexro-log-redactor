// Fastest Log Secret Redactor: mask API keys, emails, cards in that exact
// order, byte-for-byte, leaving every other byte untouched.
//
// Method (copied from the leaderboard's winning approach, then pushed):
// latin1 whole-file read so bytes map 1:1 to chars and non-ASCII survives
// untouched; key pass anchored on indexOf('k_') (every prefix sk_/pk_/mfk_
// contains it) with a manual run scan; email pass anchored on indexOf('@')
// with manual local/domain scans (the email regex is the bottleneck:
// ~66ms vs ~2ms manual on the 1.8MB practice log); card pass as one
// unrolled regex replace (beats a hand scanner, digits are everywhere).
// Each pass rebuilds from slices only when it actually matches, and each
// pass sees the previous pass's replacements, exactly like the brief's
// three ordered replace calls.
import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Char-class bit table: 1=key run, 2=email local, 4=email domain, 8=letter.
const T = new Uint8Array(256);
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-') T[c.charCodeAt(0)] |= 1;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._%+-') T[c.charCodeAt(0)] |= 2;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789.-') T[c.charCodeAt(0)] |= 4;
for (const c of 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz') T[c.charCodeAt(0)] |= 8;

function keys(s) {
  let i = s.indexOf('k_');
  if (i < 0) return s;
  let parts = null, last = 0;
  const n = s.length;
  while (i >= 0) {
    let st = -1;
    const p = i > 0 ? s.charCodeAt(i - 1) : 0;
    if (p === 115 || p === 112) st = i - 1; // sk_ / pk_
    else if (p === 102 && i > 1 && s.charCodeAt(i - 2) === 109) st = i - 2; // mfk_
    if (st >= last && st >= 0) {
      let e = i + 2;
      while (e < n && (T[s.charCodeAt(e)] & 1)) e++;
      if (e - i >= 14) { // 'k_' plus at least 12 run chars
        if (!parts) parts = [];
        parts.push(s.slice(last, st) + '[KEY]');
        last = e;
        i = s.indexOf('k_', e);
        continue;
      }
    }
    i = s.indexOf('k_', i + 2);
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

function emails(s) {
  let i = s.indexOf('@');
  if (i < 0) return s;
  let parts = null, last = 0;
  const n = s.length;
  while (i >= 0) {
    // Local part: maximal run of local chars ending at the '@', never
    // crossing the end of the previous match.
    let st = i;
    while (st > last && (T[s.charCodeAt(st - 1)] & 2)) st--;
    let end = 0;
    if (st < i) {
      // Domain run, tracking the last dot that has >=2 letters right
      // after it: that gives the regex's leftmost-longest match end
      // (a@b.co1 -> [EMAIL]1, a@b.com.x@y.org -> [EMAIL][EMAIL]).
      let e = i + 1, run = 0, dotOk = false;
      while (e < n) {
        const c = s.charCodeAt(e);
        if (!(T[c] & 4)) break;
        if (c === 46) { dotOk = e > i + 1; run = 0; }
        else if (T[c] & 8) { run++; if (dotOk && run >= 2) end = e + 1; }
        else { run = 0; dotOk = false; }
        e++;
      }
    }
    if (end) {
      if (!parts) parts = [];
      parts.push(s.slice(last, st) + '[EMAIL]');
      last = end;
      i = s.indexOf('@', end);
    } else {
      i = s.indexOf('@', i + 1);
    }
  }
  if (!parts) return s;
  parts.push(s.slice(last));
  return parts.join('');
}

const CARD = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(s) {
  return emails(keys(s)).replace(CARD, '[CARD]');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
let files = null;
try { files = readdirSync(inDir); } catch { files = null; }
const name = files && files.find((f) => f.endsWith('.in'));
if (name) {
  const text = readFileSync(inDir + '/' + name, 'latin1');
  writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', redact(text), 'latin1');
} else {
  // Brief's public sample path: stdin -> stdout.
  process.stdout.write(redact(readFileSync(0, 'latin1')), 'latin1');
}
