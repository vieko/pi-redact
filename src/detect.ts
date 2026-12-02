// Vendored from github.com/ray-amjad/claude-code-mods
// plugins/transcript-redactor/hooks/detect.ts @ 812a5e9 (MIT, (c) 2026 Ray Amjad).
// Local changes are marked "pi-redact:". See NOTICE.

// The pure half of transcript-redactor: the config, the vault, the detectors,
// and the walkers. Nothing in here touches `$` or registers a hook, so another
// mod can vendor this file as it is and the tests can run it under plain node.
//
// The value is not deleted. It is put in a vault that lives in this module,
// in memory, for the session, and the transcript gets a placeholder in its
// place: `[REDACTED-SECRET-1a2b3c4d]`. Within one session the same value always
// mints the same placeholder, so the model can still tell one customer from
// another, and the placeholder is swapped back for the real value on the way
// into a tool that runs on this machine, so a `Bash` command or a `Write` still
// carries the real key.
//
// Nothing is written to disk. The vault dies with the session.

import { createHash, type Hash, randomBytes } from 'node:crypto'

export type Kind = 'SECRET' | 'EMAIL' | 'IP' | 'LITERAL'

export type Config = {
  secrets: boolean
  pii: boolean
  emails: boolean
  privateIps: boolean
  restore: boolean
  restoreTools: ReadonlySet<string>
  notify: boolean
  minEntropy: number
  minLength: number
  contextMinEntropy: number
  allow: ReadonlySet<string>
  allowEmails: readonly string[]
  allowPrefix: readonly string[]
  denyPrefix: readonly string[]
}

// The tools that run on this machine. A placeholder is only swapped back for
// its real value in these: a tool that hands its input to another model or to
// the network (Agent, WebFetch, WebSearch, SendMessage, an MCP tool) gets the
// placeholder as written.
export const DEFAULT_RESTORE_TOOLS = 'Bash,Write,Edit,MultiEdit,NotebookEdit'

// ---------------------------------------------------------------- the vault

const byValue = new Map<string, string>()
const byTag = new Map<string, string>()
let hidden = 0
let minted: Set<string> | null = null

const TAG = /\[REDACTED-(?:SECRET|EMAIL|IP|LITERAL)-[0-9a-f]{8}\]/g
const WHOLE_TAG = /^\[REDACTED-(?:SECRET|EMAIL|IP|LITERAL)-[0-9a-f]{8}\]$/

// pi-redact: a tag is a keyed hash of the value, not a random draw, so a
// reloaded or restarted process mints the same tag for the same value and
// the history it sends keeps its prompt-cache prefix. The host sets the key
// per session with setTagKey(); without one, each module load draws a random
// key, so tags stay unlinkable across processes as upstream intends.
let tagKey: Uint8Array = randomBytes(32)

// HMAC-SHA256 with the two padded key blocks hashed once and copied per tag:
// createHmac() per value made the vendored timing cases twice as slow.
// pi-redact: `innerState` and `outerState` are the same two hashes as SHA-256
// states, for the short path of tagHex().
type Pads = { inner: Hash; outer: Hash; innerState: Int32Array; outerState: Int32Array }
function hmacPads(key: Uint8Array): Pads {
  const block = Buffer.alloc(64)
  Buffer.from(key.length > 64 ? createHash('sha256').update(key).digest() : key).copy(block)
  const ipad = block.map(b => b ^ 0x36)
  const opad = block.map(b => b ^ 0x5c)
  const inner = createHash('sha256').update(ipad)
  const outer = createHash('sha256').update(opad)
  return { inner, outer, innerState: shaStateAfter(ipad), outerState: shaStateAfter(opad) }
}

// pi-redact: SHA-256 for one 64-byte block, for speed only (#20). A tag took
// two copies of a Hash object and two digests: about a sixth of the time of
// a scan that mints 380,000 passwords, and much of its garbage. A short
// message is one block after each padded key block, so tagHex() runs the two
// blocks here on typed arrays and allocates nothing. The tags are the same:
// test/stable-tags.test.ts and test/scrub-speed.test.ts compare them with
// createHmac().
const SHA_K = Int32Array.from([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be,
  0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa,
  0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85,
  0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
  0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f,
  0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
])
const SHA_INIT = Int32Array.from([0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19])
// The message schedule and the state of the block being hashed. `w[0..15]`
// is the block as big-endian words.
const shaW = new Int32Array(64)
const shaState = new Int32Array(8)

function shaBlock(st: Int32Array, w: Int32Array): void {
  for (let i = 16; i < 64; i++) {
    const x = w[i - 15]!
    const y = w[i - 2]!
    w[i] = (w[i - 16]! + w[i - 7]! + (((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3)) + (((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10))) | 0
  }
  let a = st[0]!, b = st[1]!, c = st[2]!, d = st[3]!, e = st[4]!, f = st[5]!, g = st[6]!, h = st[7]!
  for (let i = 0; i < 64; i++) {
    const t1 = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + SHA_K[i]! + w[i]!) | 0
    const t2 = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0
    h = g
    g = f
    f = e
    e = (d + t1) | 0
    d = c
    c = b
    b = a
    a = (t1 + t2) | 0
  }
  st[0] = (st[0]! + a) | 0
  st[1] = (st[1]! + b) | 0
  st[2] = (st[2]! + c) | 0
  st[3] = (st[3]! + d) | 0
  st[4] = (st[4]! + e) | 0
  st[5] = (st[5]! + f) | 0
  st[6] = (st[6]! + g) | 0
  st[7] = (st[7]! + h) | 0
}

// The SHA-256 state after one 64-byte block.
function shaStateAfter(block: Uint8Array): Int32Array {
  const st = Int32Array.from(SHA_INIT)
  for (let i = 0; i < 16; i++) shaW[i] = (block[4 * i]! << 24) | (block[4 * i + 1]! << 16) | (block[4 * i + 2]! << 8) | block[4 * i + 3]!
  shaBlock(st, shaW)
  return st
}

// pi-redact: this line stood above hmacPads(), under `tagKey`; the constants
// of shaBlock() must exist before it runs.
let pads = hmacPads(tagKey)

// pi-redact: the two hex digits of each byte, for the short path of tagHex().
const HEX_BYTE = Array.from({ length: 256 }, (_, b) => b.toString(16).padStart(2, '0'))

function tagHex(kind: Kind, value: string, attempt: number): string {
  // pi-redact: the message is `head` and then the value, as before. When it
  // is ASCII and at most 55 bytes long, it fills one block with its padding
  // (a 0x80 byte and the length in bits): see shaBlock(). The tag is the
  // first four bytes of the outer hash. Any other message takes the Hash
  // objects below, as before. `head` is always ASCII: a kind and a number.
  const head = `${kind}\u0000${attempt}\u0000`
  const n = head.length + value.length
  if (n <= 55) {
    const w = shaW
    w.fill(0, 0, 16)
    let i = 0
    for (; i < head.length; i++) w[i >> 2]! |= head.charCodeAt(i) << (24 - 8 * (i & 3))
    let ascii = true
    for (let j = 0; j < value.length; j++, i++) {
      const c = value.charCodeAt(j)
      if (c > 127) {
        ascii = false
        break
      }
      w[i >> 2]! |= c << (24 - 8 * (i & 3))
    }
    if (ascii) {
      w[n >> 2]! |= 0x80 << (24 - 8 * (n & 3))
      w[15] = (64 + n) * 8
      shaState.set(pads.innerState)
      shaBlock(shaState, w)
      // The outer message: the inner hash, 32 bytes, after the key block.
      for (let k = 0; k < 8; k++) w[k] = shaState[k]!
      w[8] = 0x80 << 24
      w.fill(0, 9, 15)
      w[15] = (64 + 32) * 8
      shaState.set(pads.outerState)
      shaBlock(shaState, w)
      const x = shaState[0]!
      return HEX_BYTE[x >>> 24]! + HEX_BYTE[(x >>> 16) & 255]! + HEX_BYTE[(x >>> 8) & 255]! + HEX_BYTE[x & 255]!
    }
  }
  const inner = pads.inner.copy().update(head + value).digest() // pi-redact: `head + value` was written as one template
  return pads.outer.copy().update(inner).digest('hex').slice(0, 8)
}

// pi-redact: swaps the tag key. A different key starts a new vault: tags
// minted under the old key would no longer match what a fresh process mints.
export function setTagKey(key: Uint8Array): void {
  if (Buffer.from(key).equals(Buffer.from(tagKey))) return
  tagKey = Uint8Array.from(key)
  pads = hmacPads(tagKey)
  byValue.clear()
  byTag.clear()
  keyed.clear()
  echo.clear()
  echoIndex = null
  echoNew.length = 0 // pi-redact: with the index gone there is nothing to add to
}

// pi-redact: placeholders minted for a value taken because of the name or
// flag in front of it (`password=`, `"secret":`, `--password`), whatever its
// shape. The host counts them as their own family. Holds placeholders only.
const keyed = new Set<string>()
export function hiddenByKey(tag: string): boolean {
  return keyed.has(tag)
}
function mintByKey(value: string): string {
  const tag = mint('SECRET', value)
  keyed.add(tag)
  return tag
}

// Swaps a value for its placeholder and remembers both. A value that already
// holds a placeholder from an earlier pass (a key inside a URL password) is
// stored with that placeholder put back, so one restore gives the real text.
export function mint(kind: Kind, raw: string): string {
  hidden++
  const value = kind === 'LITERAL' ? raw : restore(unpark(raw))
  const seen = byValue.get(value)
  if (seen) {
    if (kind === 'SECRET') remember(value)
    minted?.add(seen)
    return seen
  }
  let tag: string
  let attempt = 0
  do tag = `[REDACTED-${kind}-${tagHex(kind, value, attempt++)}]`
  while (byTag.has(tag))
  byValue.set(value, tag)
  byTag.set(tag, value)
  if (kind === 'SECRET') remember(value)
  minted?.add(tag)
  return tag
}

// A secret is hidden again wherever it turns up later: across the session
// when it is distinctive enough (echoable), and within the text being
// scanned right now when it is shorter but still not a plain word.
function remember(value: string): void {
  const echoes = echoable(value)
  if (echoes && !echo.has(value)) {
    echo.add(value)
    if (echoIndex) echoNew.push(value) // pi-redact: was `echoIndex = null`, see echoNew
  }
  if (local && (echoes || localWorthy(value))) local.add(value)
}

// One pass, on purpose: a LITERAL placeholder gives back the placeholder text
// it stands for, and that text must not then turn into the secret.
export function restore(text: string): string {
  if (byTag.size === 0 || !text.includes('[REDACTED-')) return text
  return text.replace(TAG, (tag) => byTag.get(tag) ?? tag)
}

// Hides a value the caller knows is secret wherever it turns up for the rest
// of the session, even one too short or too plain for the echo rule (a word
// password from .env). Values under PREFIX characters can't be indexed.
export function keepSecret(value: string): string {
  const tag = mint('SECRET', value)
  if (value.length >= PREFIX && !echo.has(value)) {
    echo.add(value)
    if (echoIndex) echoNew.push(value) // pi-redact: was `echoIndex = null`, see echoNew
  }
  return tag
}

// How many times a value has been hidden this session. A hook reads it before
// and after a scrub to learn whether anything changed.
export function hiddenCount(): number {
  return hidden
}

// Runs `fn` and hands back every placeholder it minted or reused, so a hook
// can count the values it hid without counting one value twice.
export function collect<T>(fn: () => T): { value: T; tags: Set<string> } {
  const outer = minted
  const tags = new Set<string>()
  minted = tags
  try {
    return { value: fn(), tags }
  } finally {
    minted = outer
    if (outer) for (const t of tags) outer.add(t)
  }
}

// A placeholder read back from a file or a log is quoted text, not a handle.
// Left alone it would turn into the real secret the next time the model
// copied that text into a command. So a live placeholder found in a tool's
// output is swapped for a LITERAL one, which restores to the placeholder text
// and nothing more. Run this before the detectors, so a key the tool printed
// still comes back as its live placeholder.
export function escapeLiteralTags(text: string): string {
  if (byTag.size === 0 || !text.includes('[REDACTED-')) return text
  return text.replace(TAG, (t) => (byTag.has(t) && !t.startsWith('[REDACTED-LITERAL-') ? mint('LITERAL', t) : t))
}

// ------------------------------------------------------- known value echoes

// A value hidden once because of where it sat (after `API_KEY=`, inside a
// URL) is hidden again wherever it turns up, even bare, where no detector
// would fire on it: a tool that echoes a restored key must not print it.
const echo = new Set<string>()
let echoIndex: EchoIndex | null = null
// pi-redact: the values put in `echo` since `echoIndex` was built (#20).
// Each new value used to throw the index away, and the next rehideKnown()
// built it again from every value in `echo`: a session of many short scrubs
// that each hide one new value (a token in each tool output) was quadratic,
// 48 s for 20,000 one-line scrubs. Now rehideKnown() adds these values to
// the index it has, see addToEchoIndex(). They wait here until then and are
// not added at once, so that the index holds what a rebuild held at the same
// moment. A value can turn up while rehideWith() scans with the index (a
// known value that quotes a placeholder is minted with the placeholder put
// back), and as before it is looked for from the next scrub on.
const echoNew: string[] = []
// The values minted during the current scan, to hide at their other spots.
let local: Set<string> | null = null

// Short or all-letter values (`postgres`) are left out: hiding every later
// `postgres` in unrelated output would make the session unreadable.
function echoable(value: string): boolean {
  if (countsUp(value)) return false
  // A slug or a dated name hidden once beside a key name is not worth hiding
  // everywhere: it would turn every path that holds it into a placeholder.
  if (value.split(/[^A-Za-z0-9]+/).every((p) => p === '' || isSlugPart(p))) return false
  if (value.includes('\n')) return value.length >= 40
  return value.length >= 20 || (value.length >= 10 && /[0-9]/.test(value) && /[A-Za-z]/.test(value))
}

// A value too short to hide across the session is still hidden at its other
// spots in the same text, unless it is a plain word or slug (`postgres`
// hidden once in a URL must not turn every `postgres://` into a placeholder).
function localWorthy(value: string): boolean {
  if (value.length < PREFIX || value.length > 400 || value.includes('\n') || countsUp(value)) return false
  if (value.split(/[^A-Za-z0-9]+/).every((p) => p === '' || isSlugPart(p))) return false
  return /[0-9]/.test(value) || /[^A-Za-z0-9]/.test(value) || value.length >= 12
}

// The known values are found with a rolling hash over their first PREFIX
// characters, so the cost of the scan does not grow with the vault. A regex
// of every value joined by `|` took 40 s on 200 KB once a long session had
// hidden a few thousand values.
const PREFIX = 8
// Under each prefix the values are kept by length, longest first, so a
// prefix that thousands of values share costs one set lookup per length,
// not a walk of the whole list.
type ByLength = { lengths: number[]; values: Set<string> }
// pi-redact: three changes to the index, for speed only (#20: 380,000 values
// minted in one 8 MB scan took 1.2 s to index and look for). The same values
// are found at the same places.
// - `bits` is a bit table in place of a Set of the prefix hashes: the scan
//   asks it at every character of the text, and a typed array answers faster
//   than a Set and is built faster. A hash picks one 32-bit word and two bits
//   in it, and there are two words or more for each prefix, so of the offsets
//   that start no prefix fewer than one in three hundred goes on to
//   `byPrefix`, and fails there.
// - a prefix that one value has (nearly all of them) holds the value itself,
//   not a ByLength with a list and a Set of one.
// - the hash is kept as a signed 32-bit number (`| 0`, was `>>> 0`): the
//   same 32 bits, which the scan adds and multiplies faster.
type EchoIndex = { bits: Int32Array; mask: number; byPrefix: Map<string, string | ByLength>; top: number }

function prefixHash(text: string, at: number): number {
  let h = 0
  for (let i = 0; i < PREFIX; i++) h = (Math.imul(h, 31) + text.charCodeAt(at + i)) | 0 // pi-redact: was `>>> 0`
  return h
}

// pi-redact: puts one value under its prefix, and says whether the prefix is
// new (#20). It was the body of the loop in buildEchoIndex(); as a function
// it also serves addToEchoIndex(). The lengths under a prefix are put in
// order here, longest first, as each one arrives: buildEchoIndex() sorted
// them once at its end, and an index that takes more values later is never
// at its end.
function indexValue(byPrefix: Map<string, string | ByLength>, v: string): boolean {
  const p = v.slice(0, PREFIX)
  const entry = byPrefix.get(p)
  // pi-redact: the first value under a prefix is stored as it is.
  if (entry === undefined) {
    byPrefix.set(p, v)
    return true
  }
  if (typeof entry === 'string') {
    if (entry !== v) byPrefix.set(p, { lengths: entry.length === v.length ? [v.length] : entry.length > v.length ? [entry.length, v.length] : [v.length, entry.length], values: new Set([entry, v]) })
    return false
  }
  if (!entry.lengths.includes(v.length)) {
    let at = entry.lengths.length
    while (at > 0 && entry.lengths[at - 1]! < v.length) at--
    entry.lengths.splice(at, 0, v.length)
  }
  entry.values.add(v)
  return false
}

// pi-redact: the bit table for a set of prefixes (#20), the second half of
// buildEchoIndex() as a function, so that addToEchoIndex() can make the
// table again when it grows. A power of two of 32-bit words, two or more for
// each prefix.
function prefixBits(byPrefix: Map<string, string | ByLength>): Int32Array {
  let words = 1024
  while (words < 2 * byPrefix.size) words *= 2
  const bits = new Int32Array(words)
  const mask = words - 1
  for (const p of byPrefix.keys()) {
    const h = prefixHash(p, 0)
    bits[(h >>> 5) & mask]! |= (1 << (h & 31)) | (1 << (h >>> 27))
  }
  return bits
}

function buildEchoIndex(values: Iterable<string>): EchoIndex {
  const byPrefix = new Map<string, string | ByLength>()
  for (const v of values) indexValue(byPrefix, v)
  const bits = prefixBits(byPrefix)
  // 31 to the power PREFIX - 1, to take the oldest character out of the hash.
  let top = 1
  for (let i = 0; i < PREFIX - 1; i++) top = Math.imul(top, 31) >>> 0
  return { bits, mask: bits.length - 1, byPrefix, top }
}

// pi-redact: adds values to an index that is in use (#20), so that a new
// value costs the same whatever the number of values before it. Each value
// goes under its prefix, and a new prefix sets its two bits in the table.
// When the table then holds fewer than two words for each prefix, it is
// made again from the prefixes, once, at the size buildEchoIndex() gives it
// (twice the size or more). The size doubles each time, so the cost for
// each value stays constant on average. The index is then the one that
// buildEchoIndex() makes from the same values, table size and all.
function addToEchoIndex(ix: EchoIndex, values: string[]): void {
  for (const v of values) {
    if (!indexValue(ix.byPrefix, v)) continue
    const h = prefixHash(v, 0)
    ix.bits[(h >>> 5) & ix.mask]! |= (1 << (h & 31)) | (1 << (h >>> 27))
  }
  if (ix.bits.length < 2 * ix.byPrefix.size) {
    ix.bits = prefixBits(ix.byPrefix)
    ix.mask = ix.bits.length - 1
  }
}

function rehideKnown(text: string): string {
  if (echo.size === 0 || text.length < PREFIX) return text
  // pi-redact: the index is built once and then added to, see echoNew.
  if (!echoIndex) echoIndex = buildEchoIndex(echo)
  else if (echoNew.length > 0) {
    addToEchoIndex(echoIndex, echoNew)
    echoNew.length = 0
  }
  return rehideWith(text, echoIndex)
}

// The values minted in one scan, hidden at their other spots in it. A few
// values are found faster one by one than by the rolling hash.
function rehideLocal(text: string, values: Set<string>): string {
  if (values.size > 64) return rehideWith(text, buildEchoIndex(values))
  let out = text
  for (const v of [...values].sort((a, b) => b.length - a.length)) if (out.includes(v)) out = out.split(v).join(mint('SECRET', v))
  return out
}

// pi-redact: the scan loop of rehideWith(), as a function of its own (#20,
// for speed only). It returns the first offset from `from` up to, but not
// including, `to` whose PREFIX characters may be a prefix of the index, or
// -1. rehideWith() calls it for SCAN_STEP offsets at a time. As one loop
// over the whole text, in a function that is called once per text, the scan
// often ran in a slower tier of the JavaScript compiler, three times as long
// (0.6 s more on 22 MB); a small function that is called often is compiled
// once and stays compiled.
const SCAN_STEP = 4096
function nextPrefix(text: string, ix: EchoIndex, from: number, to: number): number {
  const bits = ix.bits
  const mask = ix.mask
  const top = ix.top
  let h = prefixHash(text, from)
  for (let i = from; ; ) {
    const both = (1 << (h & 31)) | (1 << (h >>> 27))
    if ((bits[(h >>> 5) & mask]! & both) === both) return i // pi-redact: was `ix.hashes.has(h)`
    if (++i >= to) return -1
    h = (Math.imul((h - Math.imul(text.charCodeAt(i - 1), top)) | 0, 31) + text.charCodeAt(i + PREFIX - 1)) | 0 // pi-redact: was `>>> 0`, twice
  }
}

function rehideWith(text: string, ix: EchoIndex): string {
  if (text.length < PREFIX) return text
  const parts: string[] = []
  let last = 0
  // pi-redact: the offsets are walked as before: each one in turn, and past
  // a value that is found. nextPrefix() skips those that start no prefix.
  const end = text.length - PREFIX + 1
  for (let i = 0; i < end; ) {
    const to = Math.min(end, i + SCAN_STEP)
    i = nextPrefix(text, ix, i, to)
    if (i < 0) {
      i = to
      continue
    }
    const entry = ix.byPrefix.get(text.slice(i, i + PREFIX))
    let found: string | undefined
    // pi-redact: the one value under this prefix, see EchoIndex.
    if (typeof entry === 'string') {
      if (text.startsWith(entry, i)) found = entry
    } else if (entry) {
      for (const n of entry.lengths) {
        const v = text.slice(i, i + n)
        if (v.length === n && entry.values.has(v)) {
          found = v
          break
        }
      }
    }
    if (found) {
      parts.push(text.slice(last, i), mint('SECRET', found))
      i += found.length
      last = i
      continue
    }
    i++
  }
  if (last === 0) return text
  parts.push(text.slice(last))
  return parts.join('')
}

// ------------------------------------------------------------------ parking

// Some spans are known not to be secrets and are big enough to drown the
// transcript in placeholders: an image in a data: URI, a lockfile hash, a
// thinking-block signature, a base64 attachment. They are parked behind a
// marker for the scan and put back after it. The marker is a character the
// text does not contain; if every candidate is taken, nothing is parked and
// the scan simply hides more.
type Parked = { mark: string; spans: string[]; re: RegExp }
let parked: Parked | null = null
const MARKS = ['\u0000', '\uE000', '\uE001', '\uFDD0']

function startParking(text: string): Parked | null {
  const mark = MARKS.find((m) => !text.includes(m))
  return mark ? { mark, spans: [], re: new RegExp(`${mark}(\\d+)${mark}`, 'g') } : null
}

function park(span: string): string {
  if (!parked) return span
  parked.spans.push(span)
  return `${parked.mark}${parked.spans.length - 1}${parked.mark}`
}

function unpark(text: string): string {
  const p = parked
  if (!p || !text.includes(p.mark)) return text
  let out = text
  for (let i = 0; i < 3 && out.includes(p.mark); i++) out = out.replace(p.re, (_m, n: string) => p.spans[Number(n)] ?? '')
  return out
}

// ------------------------------------------------------------- small tools

// Bits per character. Counted in a reused array for plain ASCII, since the
// scan calls this for every candidate token.
const COUNTS = new Int32Array(128)

function entropy(text: string): number {
  let ascii = true
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i)
    if (c >= 128) {
      ascii = false
      break
    }
  }
  if (!ascii) {
    const counts = new Map<string, number>()
    for (const ch of text) counts.set(ch, (counts.get(ch) ?? 0) + 1)
    let h = 0
    for (const n of counts.values()) h -= (n / text.length) * Math.log2(n / text.length)
    return h
  }
  COUNTS.fill(0)
  for (let i = 0; i < text.length; i++) COUNTS[text.charCodeAt(i)]!++
  let h = 0
  for (let c = 0; c < 128; c++) {
    const n = COUNTS[c]!
    if (n > 0) h -= (n / text.length) * Math.log2(n / text.length)
  }
  return h
}

const B64_TABLE = (() => {
  const t = new Int16Array(128).fill(-1)
  const abc = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
  for (let i = 0; i < abc.length; i++) t[abc.charCodeAt(i)] = i
  t['-'.charCodeAt(0)] = 62
  t['_'.charCodeAt(0)] = 63
  return t
})()

// Decodes the start of a base64 text into one character per byte. The hooks
// run with no Buffer and no atob, so this is done by hand.
function decodeBase64Head(text: string, max = 8192): string {
  let out = ''
  let acc = 0
  let bits = 0
  for (let i = 0; i < text.length && out.length < max; i++) {
    const c = text.charCodeAt(i)
    if (c === 61) break
    const v = c < 128 ? B64_TABLE[c]! : -1
    if (v < 0) continue
    acc = ((acc << 6) | v) & 0xffffff
    bits += 6
    if (bits >= 8) {
      bits -= 8
      out += String.fromCharCode((acc >> bits) & 0xff)
    }
  }
  return out
}

// Ranges of the text that the token scan skips. A `soft` range is skipped
// only when no key name stands in front of the token.
type Span = [start: number, end: number, soft: boolean]

class Spans {
  private list: Span[] = []
  private i = 0
  add(start: number, end: number, soft = false): void {
    if (end > start) this.list.push([start, end, soft])
  }
  seal(): this {
    this.list.sort((a, b) => a[0] - b[0])
    return this
  }
  // Offsets are asked in ascending order, so a cursor keeps this linear.
  at(offset: number): 'hard' | 'soft' | null {
    const l = this.list
    while (this.i < l.length && l[this.i]![1] <= offset) this.i++
    let found: 'hard' | 'soft' | null = null
    for (let j = this.i; j < l.length && l[j]![0] <= offset; j++) {
      if (l[j]![1] > offset) {
        if (!l[j]![2]) return 'hard'
        found = 'soft'
      }
    }
    return found
  }
}

// ------------------------------------------------------------ secret tests

// Escapes that end in a letter or digit and may sit right before a key:
// quoted-printable `=3D`, URL `%3D`, and the `\n` or `"` of escaped JSON.
const ESC = String.raw`[%=]3D|\\[nrtfbv]|\\u[0-9A-Fa-f]{4}`
const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'

// A vendor prefix only counts at the start of a word, or right after one of
// those escapes. Without this, `task-runner-for-the-build` reads as `sk-`.
// The prefix is written first and the boundary checked behind it, so the
// regex engine can jump between occurrences of the prefix instead of
// testing the boundary at every character of the text.
function word(prefix: string, body: string, edge = 'A-Za-z0-9'): string {
  return String.raw`${prefix}(?<=(?:^|[^${edge}]|${ESC})${prefix})${body}`
}

// Shapes that belong to one vendor and mean one thing. These are hidden on
// sight, whatever their entropy. Each has a hint, a cheap test that the text
// could hold one, so a 10 MB log pays only for the shapes it might contain.
// Every quantifier is bounded: an open `{n,}` over a run of millions of
// characters overflows the regex stack.
type Shape = { hint: string | RegExp; re: string }
const VENDOR_SHAPES: readonly Shape[] = [
  { hint: 'sk-ant-', re: word('sk-ant-', '[A-Za-z0-9_-]{16,4096}') },
  // A real OpenAI key has a digit or a capital early on; a kebab word does not.
  { hint: 'sk-', re: word('sk-', '(?=[a-z_-]{0,200}[0-9A-Z])[A-Za-z0-9_-]{20,4096}') },
  { hint: /gh[pousr]_/, re: word('gh[pousr]_', '[A-Za-z0-9]{20,4096}') },
  { hint: 'github_pat_', re: word('github_pat_', '[A-Za-z0-9_]{20,4096}') },
  // pi-redact: `c` added, the Slack session token a browser holds
  // (`xoxc-<digits>-<digits>-<digits>-<64 hex>`). It has no upper case, so
  // with no key name before it nothing else hid it.
  { hint: 'xox', re: word('xox[baprsec]-', '[A-Za-z0-9-]{10,4096}') },
  // pi-redact: `xoxd-`, the Slack session cookie that goes with it: base64,
  // URL-encoded or not. Without `%` in the body it was cut at each escape.
  { hint: 'xoxd-', re: word('xoxd-', '[A-Za-z0-9%+/=-]{20,4096}') },
  { hint: 'xapp-', re: word('xapp-', '[0-9]-[A-Za-z0-9-]{10,4096}') },
  { hint: /A[KS]IA/, re: word('A(?:KIA|SIA)', '[0-9A-Z]{16}(?![A-Za-z0-9])') },
  // pi-redact: an AWS session token (STS, SSO, an instance role): one base64
  // run that starts with a fixed header and decodes to binary. With no key
  // name before it, parkMedia took a long one for media and left it. The
  // header must start the base64 run: inside a run (media) it is not one.
  { hint: /F[wQ]oGZXIvYXdz|IQoJb3JpZ2luX2Vj/, re: word('(?:F[wQ]oGZXIvYXdz|IQoJb3JpZ2luX2Vj)', '[A-Za-z0-9+/]{100,16384}={0,2}', 'A-Za-z0-9+/') },
  { hint: /[sr]k_(?:live|test)_/, re: word('[sr]k_(?:live|test)_', '[A-Za-z0-9]{16,4096}') },
  { hint: 'whsec_', re: word('whsec_', '[A-Za-z0-9]{16,4096}') },
  { hint: 'AIza', re: word('AIza', '[0-9A-Za-z_-]{30,4096}') },
  { hint: 'ya29.', re: word(String.raw`ya29\.`, '[A-Za-z0-9_-]{20,4096}') },
  { hint: 'npm_', re: word('npm_', '[A-Za-z0-9]{30,4096}') },
  { hint: 'dop_v1_', re: word('dop_v1_', '[a-f0-9]{40,4096}') },
  { hint: 'glpat-', re: word('glpat-', '[A-Za-z0-9_-]{16,4096}') },
  { hint: 'shpat_', re: word('shpat_', '[a-f0-9]{32,4096}') },
  { hint: 'SG.', re: word(String.raw`SG\.`, String.raw`[A-Za-z0-9_-]{16,4096}\.[A-Za-z0-9_-]{16,4096}`) },
  { hint: 'hooks.slack.com', re: String.raw`https://hooks\.slack\.com/services/[A-Za-z0-9/+_-]{16,4096}` },
  { hint: '/api/webhooks/', re: String.raw`https://discord(?:app)?\.com/api/webhooks/[0-9]{1,30}/[A-Za-z0-9_-]{16,4096}` },
  // Prefixes built from words, which the name test would otherwise excuse.
  { hint: 'vercel_blob_rw_', re: word('vercel_blob_rw_', '[A-Za-z0-9]{16}_[A-Za-z0-9]{30}') },
  { hint: 'tskey-', re: word('tskey-', '[a-z]{1,20}-[A-Za-z0-9_-]{20,4096}') },
  { hint: 'pscale_', re: word('pscale_', '(?:tkn|pw|oauth)_[A-Za-z0-9_-]{32,4096}') },
  { hint: 'pdl_', re: word('pdl_', '(?:live|sdbx)_apikey_[A-Za-z0-9_-]{20,4096}') },
  { hint: 'pypi-AgE', re: word('pypi-AgE', '[A-Za-z0-9_-]{50,4096}') },
  { hint: 'sntrys_eyJ', re: word('sntrys_eyJ', '[A-Za-z0-9+/=_-]{50,4096}') },
  { hint: 'pcsk_', re: word('pcsk_', '[A-Za-z0-9_-]{40,4096}') },
  { hint: 'HRKU-AA', re: word('HRKU-AA', '[A-Za-z0-9_-]{40,4096}') },
  { hint: 'dckr_', re: word('dckr_', '(?:pat|oat)_[A-Za-z0-9_-]{20,4096}') },
  { hint: 'figd_', re: word('figd_', '[A-Za-z0-9_-]{30,4096}') },
  { hint: 'GOCSPX-', re: word('GOCSPX-', '[A-Za-z0-9_-]{20,4096}') },
  { hint: /gl(?:rt|dt|ptt|cbt|imt|ft|soat|oas|agent)-/, re: word('gl(?:rt|dt|ptt|cbt|imt|ft|soat|oas|agent)-', '[A-Za-z0-9_-]{20,4096}') },
  { hint: 'bb_live_', re: word('bb_live_', '[A-Za-z0-9_-]{20,4096}') },
  { hint: 'sb_secret_', re: word('sb_secret_', '[A-Za-z0-9_-]{20,4096}') },
  { hint: 'ATATT3', re: word('ATATT3', '[A-Za-z0-9_=-]{100,4096}') },
  // Keys whose secret half sits after a `.`, `:` or `/`.
  { hint: 'pat', re: word('pat', String.raw`[A-Za-z0-9]{14}\.[a-f0-9]{64}`) },
  { hint: /[st]k\.eyJ/, re: word(String.raw`[st]k\.eyJ`, String.raw`[A-Za-z0-9_-]{10,4096}\.[A-Za-z0-9_-]{20,4096}`) },
  { hint: 'st.', re: word(String.raw`st\.`, String.raw`(?:[0-9a-f]{24}|${UUID})\.[0-9a-f]{32}\.[0-9a-f]{32}`) },
  { hint: /\/[0-9]{8}[0-9/]*:[0-9a-f]{32}/, re: String.raw`(?<![0-9])[0-9]/[0-9]{8,30}(?:/[0-9]{8,30})?:[0-9a-f]{32}` },
  { hint: /-[0-9a-f]{12}:[0-9a-f]{32}/, re: String.raw`(?<![0-9A-Fa-f])${UUID}:[0-9a-f]{32}` },
  // Hugging Face tokens are letters only, so no entropy rule can see them.
  { hint: /(?:hf|api_org)_/, re: word('(?:hf|api_org)_', '[A-Za-z0-9]{34}(?![A-Za-z0-9_])') },
  { hint: 'ops_eyJ', re: word('ops_eyJ', '[A-Za-z0-9+/=_-]{50,4096}') },
  { hint: /fm[12][ar]?_/, re: word('fm[12][ar]?_', '[A-Za-z0-9+/=,_-]{50,4096}') },
  { hint: 'sig=', re: String.raw`(?<=[?&]sig=)[A-Za-z0-9%+/]{30,4096}` },
  { hint: 'AAAAAAAAAAAAAAAAAAAAA', re: word('AAAAAAAAAAAAAAAAAAAAA', '[A-Za-z0-9]{0,200}%[A-Za-z0-9%]{30,4096}') },
  { hint: 'Q~', re: String.raw`[A-Za-z0-9_~.-]{3}[0-9][A-Za-z0-9_~.-]Q~[A-Za-z0-9_~.-]{31,34}` },
  // Lowercase and hex shapes that one vendor owns.
  { hint: 'e2b_', re: word('e2b_', String.raw`[a-f0-9]{40}(?![\w-])`) },
  { hint: 'lsv2_', re: word('lsv2_', String.raw`(?:pt|sk)_[a-f0-9]{32}_[a-f0-9]{10}(?![\w-])`) },
  { hint: /[0-9a-f]-us[0-9]/, re: String.raw`(?:(?<=${ESC})|(?<![A-Za-z0-9]))[a-f0-9]{32}-us[0-9]{1,2}(?![\w-])` },
  { hint: /-[a-f0-9]{8}-[a-f0-9]{8}(?![\w-])/, re: String.raw`(?:(?<=${ESC})|(?<![A-Za-z0-9]))[a-f0-9]{32}-[a-f0-9]{8}-[a-f0-9]{8}(?![\w-])` },
  { hint: /xa[ap]t-/, re: word('xa[ap]t-', String.raw`${UUID}(?![\w-])`) },
  { hint: 'SK', re: word('SK', String.raw`[0-9a-f]{32}(?![\w-])`) },
  { hint: 'tvly-', re: word('tvly-', '(?:dev-|prod-)?[A-Za-z0-9]{32,4096}') },
  { hint: 'tr_', re: word('tr_', '(?:dev|prod|stg|pat)_[A-Za-z0-9]{20,4096}', 'A-Za-z0-9_') },
  { hint: ':AA', re: String.raw`(?<![0-9])[0-9]{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])` },
  { hint: /a[ks]-/, re: word('a[ks]-', '[A-Za-z0-9]{22}(?![A-Za-z0-9_-])', 'A-Za-z0-9_-') },
  // Keys that reuse a Stripe id prefix: Resend `re_`, Stripe client secrets.
  { hint: 're_', re: word('re_', '[A-Za-z0-9]{8}_[A-Za-z0-9]{24}(?![A-Za-z0-9_])', 'A-Za-z0-9_') },
  { hint: '_secret_', re: word('(?:pi|seti)_', '[A-Za-z0-9]{14,64}_secret_[A-Za-z0-9]{16,4096}', 'A-Za-z0-9_') },
  // A Klaviyo private key is `pk_` and 34 alnum. Stripe and Clerk publishable
  // keys always carry `live_` or `test_` after `pk_`, so they do not match.
  { hint: 'pk_', re: word('pk_', '[A-Za-z0-9]{34}(?![A-Za-z0-9_])', 'A-Za-z0-9_') },
  // An age identity (SOPS reads it from keys.txt) is upper case and digits.
  { hint: 'AGE-SECRET-KEY-1', re: word('AGE-SECRET-KEY-1', '[0-9A-Z]{58}') },
  { hint: 'AGE-PLUGIN-', re: word('AGE-PLUGIN-[A-Z0-9]{1,40}-1', '[0-9A-Z]{20,4096}') },
  // pi-redact: a 1Password Secret Key: `A3-` and groups of 6, 6, 5, 5, 5, 5,
  // upper case and digits only.
  { hint: 'A3-', re: word('A3-', '[A-Z0-9]{6}-[A-Z0-9]{6}(?:-[A-Z0-9]{5}){4}(?![A-Za-z0-9_-])') },
  // Tokens that are not mixed case, so no entropy rule sees them alone.
  { hint: /NR(?:AK|II|JS|AA|RA)-/, re: word('NR(?:AK|II|JS|AA|RA)-', '[A-Za-z0-9_-]{27,40}') },
  { hint: 'dt0c01.', re: word(String.raw`dt0c01\.`, String.raw`[A-Z0-9]{24}\.[A-Z0-9]{64}`) },
  { hint: /pat-(?:na|eu|ap)[0-9]-/, re: word('pat-(?:na|eu|ap)[0-9]-', String.raw`${UUID}(?![\w-])`) },
  { hint: /(?:sdk|api)-[0-9a-f]{8}-/, re: word('(?:sdk|api)-', String.raw`${UUID}(?![\w-])`) },
  { hint: 'lin_oauth_', re: word('lin_oauth_', '[a-f0-9]{64}') },
  // pi-redact: Linear API keys and Vercel AI Gateway keys. Entropy already
  // catches both; naming them makes the history scan see them as vendor keys.
  { hint: 'lin_api_', re: word('lin_api_', '[A-Za-z0-9]{32,4096}') },
  { hint: 'vck_', re: word('vck_', '[A-Za-z0-9]{40,4096}') },
  { hint: 'shippo_', re: word('shippo_(?:live|test)_', '[a-f0-9]{40}') },
  { hint: 'dapi', re: word('dapi', String.raw`[a-f0-9]{32}(?:-[0-9]{1,2})?(?![\w-])`) },
  { hint: ':fx', re: String.raw`(?<![0-9a-f-])${UUID}:fx(?!\w)` },
  { hint: 'access_token$', re: String.raw`access_token\$(?:production|sandbox)\$[a-z0-9]{16}\$[a-f0-9]{32}` },
  // A Twilio auth token is plain hex; it is known by the account SID beside it.
  { hint: /AC[0-9a-f]{32}["']?[ \t]*[,:]/, re: String.raw`(?<=\bAC[0-9a-f]{32}["']?[ \t]*[,:][ \t]*["']?)[0-9a-f]{32}(?![0-9A-Za-z])` },
]

// Each shape also takes in the rest of its token, so a match that stops at a
// `-` or `_` inside a key cannot leave the tail of the key on screen.
const VENDOR = VENDOR_SHAPES.map((s) => ({ hint: s.hint, re: new RegExp(`(?:${s.re})[A-Za-z0-9_-]{0,4096}`, 'g') }))

// pi-redact: `xox[bp]-` became `xox[bcp]-`, for a glued Slack session token.
const GLUED = /(lin_api_(?=[A-Za-z0-9]{32})|vck_(?=[A-Za-z0-9]{40})|npm_(?=[A-Za-z0-9]{36}(?![A-Za-z0-9_]))|gh[pousr]_(?=[A-Za-z0-9]{36}(?![A-Za-z0-9_]))|sk-ant-(?=[A-Za-z0-9_-]{80})|xox[bcp]-(?=[0-9]{6,}-))[A-Za-z0-9_-]{0,4096}/g

// pi-redact: every vendor-shaped key and private key block in `text`, with
// the shape's hint as its family. Nothing is minted; the history scan uses it
// to rewrite old session files with high-confidence matches only.
export function findVendorKeys(text: string): { value: string; family: string }[] {
  const found: { value: string; family: string }[] = []
  for (const { hint, re } of VENDOR) {
    if (typeof hint === 'string' ? !text.includes(hint) : !hint.test(text)) continue
    for (const m of text.matchAll(re)) if (!m[0].includes('[REDACTED-')) found.push({ value: m[0], family: typeof hint === 'string' ? hint : hint.source })
  }
  if (text.includes('PRIVATE KEY')) for (const m of text.matchAll(PRIVATE_KEY)) found.push({ value: m[0], family: 'PRIVATE KEY' })
  // Prefixes distinctive enough to trust mid-word, as in `token=set<key>`
  // where shell output glued a key to a word. Live scrubbing catches these by
  // entropy; the history scan only trusts shapes.
  for (const m of text.matchAll(GLUED)) if (!found.some((f) => f.value.includes(m[0]))) found.push({ value: m[0], family: m[1]! })
  return found
}

function scrubVendors(text: string, cfg: Config): string {
  let out = text
  for (const { hint, re } of VENDOR) {
    if (typeof hint === 'string' ? !out.includes(hint) : !hint.test(out)) continue
    out = out.replace(re, (m) => (cfg.allow.has(m) || m.includes('[REDACTED-') ? m : mint('SECRET', m)))
  }
  return out
}

// A private key block, up to its END line (never past the next BEGIN, so a
// file of BEGIN lines is not scanned again for each one). When the END line
// is missing (`head key.pem`), the base64 lines that follow the BEGIN line
// are still taken, and only those.
const PRIVATE_KEY =
  /-----BEGIN[^\n-]{0,40}PRIVATE KEY(?: BLOCK)?-----(?:(?:(?!-----BEGIN)[\s\S]){0,65536}?-----END[^\n-]{0,40}PRIVATE KEY(?: BLOCK)?-----|(?:\r?\n(?:[A-Za-z][A-Za-z-]{0,40}: [^\n]*|[ \t]*))*(?:\r?\n[A-Za-z0-9+/=]{4}[A-Za-z0-9+/=]*(?=\r?\n|$))+)/g
const PUTTY_PRIVATE = /(Private-Lines: \d+\r?\n)((?:[A-Za-z0-9+/=]{1,80}(?:\r?\n|$))+)/g

// A run of dot-separated parts, where a JWT may hide. It has one starting
// point per run, so a long run is scanned once. A JWT regex of its own went
// quadratic on base64 JSON, where every row starts with `eyJ`.
// pi-redact: two parts are enough, for a JWT cut after its payload.
const DOTTED = /(?<![A-Za-z0-9_-])[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+/g
// pi-redact: a JWE compact token with an empty key part (`alg: dir`):
// `<header>..<iv>.<ciphertext>.<tag>`. DOTTED ends at the `..`, so the header
// and the ciphertext were hidden apart and the IV and the tag stayed on
// screen. Each part ends at a `.`, so the match is linear, and word() keeps
// it to one starting point per run.
// pi-redact: the caller takes the match only when the header is a JWE
// header, so that a git range (`eyJsonParser..release-2026.1.candidate`)
// is kept.
const JWE_DIRECT = new RegExp(
  word('eyJ', String.raw`[A-Za-z0-9_-]{8,4096}\.\.[A-Za-z0-9_-]{8,64}\.[A-Za-z0-9_-]{1,16384}\.[A-Za-z0-9_-]{8,128}(?![A-Za-z0-9_-])`, 'A-Za-z0-9_-'),
  'g',
)
// pi-redact: a JWE compact token with an empty ciphertext (an empty
// plaintext, or a detached one): `<header>.<key>.<iv>..<tag>` and, with
// `alg: dir`, `<header>..<iv>..<tag>`. DOTTED ends at the `..` before the
// tag and JWE_DIRECT wants a ciphertext, so the auth tag stayed on screen
// (and the IV too, when the key part was empty). The caller takes the match
// only when the header is a JWE header. Each part ends at a `.`, so the
// match is linear, and word() keeps it to one starting point per run.
const JWE_NO_TEXT = new RegExp(
  word('eyJ', String.raw`[A-Za-z0-9_-]{8,4096}\.(?:[A-Za-z0-9_-]{8,4096})?\.[A-Za-z0-9_-]{8,64}\.\.[A-Za-z0-9_-]{8,128}(?![A-Za-z0-9_-])`, 'A-Za-z0-9_-'),
  'g',
)

// The password inside a connection string: postgres://user:PASSWORD@host.
// The user may be empty (redis://:pw@host), and the password may hold `/` or
// `@`: it ends at the `@` that is followed by a host.
const URL_PASSWORD =
  /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s/@:[\]]{0,80}):(?!\d{1,5}(?:[/?#]|$))([^\s"'`<>]{3,200}?)@(?=[A-Za-z0-9.-]{1,253}(?::\d{1,5})?(?:[/?#\s"'`<>]|$))/gi

// A token used alone as the userinfo: `https://<token>@dev.azure.com/...`,
// the documented clone form for Azure DevOps, GitHub and Bitbucket tokens.
const URL_USERINFO = /\b([a-z][a-z0-9+.-]{1,20}:\/\/)([A-Za-z0-9_-]{20,200})@(?=[A-Za-z0-9.-]{1,253}(?::\d{1,5})?[/:])/g

// A credential in a URL query: ?api_key=, &sig=, ?accessToken=. The value may
// be percent-encoded, so it is decoded before it is judged.
const URL_KEYWORD =
  '(?:[Aa]pi[_-]?[Kk]ey|API[_-]?KEY|[Aa]pikey|[Kk]ey|KEY|[Tt]oken|TOKEN|[Ss]ecret|SECRET|[Ss]ig|SIG|[Ss]ignature|SIGNATURE|[Pp]assword|PASSWORD|[Pp]asswd|[Pp]wd|PWD|[Aa]uth|AUTH|[Cc]redential|CREDENTIAL)'
const URL_PARAM = new RegExp(
  String.raw`([?&;](?:[A-Za-z0-9._-]*[_.-]|[a-z0-9]+(?=[A-Z]))?${URL_KEYWORD}=)((?:[A-Za-z0-9+_~-]|%[0-9A-Fa-f]{2}){8,400}={0,2})(?=[&#\s"'<>)\]]|$)`,
  'g',
)

// Values after a password-like key, judged by the key and not by entropy:
// a human password (`Summer2024!`, `hunter2hunter2`) has too little.
const PW_WORD = String.raw`(?:password|passwd|passphrase|secret|secret[_-]?key|client[_-]?secret|api[_-]?key|apikey|private[_-]?key|secret[_-]?access[_-]?key|access[_-]?key|auth[_-]?token)`
// Short password names (`pass`, `pw`, `pwd`, `passcode`). They count only as
// the whole key or after a separator, so `compass` and `bypass` are left.
const SHORT_PW = String.raw`(?:pass(?:[_-]?code)?|pwd?)`
const SHORT_KEY = new RegExp(String.raw`(?:^|[_.-])${SHORT_PW}$`, 'i')
// A short key (`pass:`) with a number or a short word after it is a count
// or a status, not a password.
const shortKeyStatus = (key: string, v: string): boolean => SHORT_KEY.test(key) && (/^[0-9]+$/.test(v) || /^[a-z]{1,8}$/.test(v))
// pi-redact: the quote that ends a quoted value. A quote behind a backslash
// escape is part of the value: `\"` in JSON, `\\\"` in JSON inside a JSON
// string. An even run of backslashes before `"`, or a run of four before
// `\"`, escapes nothing. So is a doubled `''` in single quotes (YAML, SQL,
// PowerShell). Each test looks ahead for the quote first, so a run of
// backslashes or quotes is walked back once.
const QUOTE_END = String.raw`(?:(?=")(?<=(?<!\\)(?:\\\\)*)|(?='(?!'))(?<=(?<!')(?:'')*)(?<=(?<!\\)(?:\\\\)*)|(?=\\["'])(?<=(?<!\\)(?:\\{4})*))\4`
// pi-redact: the key may be a PowerShell `$env:NAME` or a quoted index
// (`os.environ["NAME"] =`), and the value ends at QUOTE_END. When the line
// has no such quote (a shell `'...\'`), it ends at the first quote as before.
const STRONG_QUOTED = new RegExp(
  String.raw`((?:^|[\s{,;(\[])(?:\$env:)?(\\?["']?)((?:[A-Za-z0-9._-]*[_.-]|pg)?${PW_WORD}|(?:[A-Za-z0-9._-]*[_.-])?${SHORT_PW})\2(?:(?<=["'])\])?[ \t]*[:=][ \t]*)(\\?["'])([^\n]{3,200}?(?=${QUOTE_END})|[^\n]{3,200}?)\4`,
  'gim',
)
// A YAML list item (`- password: x`, compose `- DB_PASS=x`) counts too.
// pi-redact: the blanks that end the line are looked at and no longer taken
// into the match (#20; was `[ \t]*$`). They stood outside every group, so
// the replacement dropped them: `password: x` and two blanks came back with
// no blanks, hidden or kept, and did not restore to the input. The same
// change is in APP_PASSWORD, ENV_PASS, BLOCK_PASSWORD and YAML_NAME_VALUE.
const STRONG_LINE = new RegExp(
  String.raw`^([ \t]*(?:-[ \t]+)?(?:export[ \t]+)?([A-Za-z0-9._-]*${PW_WORD}|(?:[A-Za-z0-9._-]*[_.-])?${SHORT_PW})[ \t]*[:=][ \t]*)([^\s"'#;][^\s"';]{2,199})(?=[ \t]*$)`,
  'gim',
)
// pi-redact: the same keys later on a line, as an item of a `,` or `;` list
// (`user: deploy, password: x`). The value is one word that ends the line or
// the item; a bracket that closes the list is not part of it.
// pi-redact: blanks may stand before that bracket (`{ user: u, password: x }`,
// #20), after a value that does not end in a bracket itself.
// pi-redact: the value does not end before the `]` that closes a placeholder
// (#20; NOT_IN_TAG). A value that was hidden in an earlier scrub is a
// placeholder by the time this pattern reads the text (rehideKnown runs
// first), and its `]` was read as a bracket that closes the list: in
// `user: deploy, password: [REDACTED-SECRET-1a2b3c4d]` the value was the
// placeholder without its `]`. That cut text was hidden as a new value, with
// the `]` left after the new placeholder, and the text restored to the first
// placeholder and not to the input. So a line of this form restored the
// first time a scrub met its value and not the second time. Now the `]` is
// part of the value: a whole placeholder is left as it is, and a value that
// ends in one (`x-[REDACTED-...]`) is hidden as one value.
const NOT_IN_TAG = String.raw`(?!\](?<=\[REDACTED-(?:SECRET|EMAIL|IP|LITERAL)-[0-9a-f]{8}\]))`
const LIST_PASSWORD = new RegExp(
  String.raw`([,;][ \t]*([A-Za-z0-9._-]*${PW_WORD}|(?:[A-Za-z0-9._-]*[_.-])?${SHORT_PW})[ \t]*:[ \t]*)([^\s"'#;,][^\s"';,]{2,199}?)${NOT_IN_TAG}(?=(?:(?<![)}\]])[ \t]{1,40})?([)}\]]{0,8})[ \t]*(?:([,;])|\r?$))`,
  'gim',
)
// pi-redact: the same keys at the start of a line, with more text after the
// value (`password: x, user: deploy`). STRONG_LINE only takes a value that
// ends the line. The value is one word that ends at a `,` or `;` with text
// after it. It holds no opening bracket, so a call or an index
// (`hash(pw, salt)`, `parts[1]`) is not cut in two. One start per line.
const LINE_ITEM_PASSWORD = new RegExp(
  String.raw`^([ \t]*(?:-[ \t]+)?(?:export[ \t]+)?([A-Za-z0-9._-]*${PW_WORD}|(?:[A-Za-z0-9._-]*[_.-])?${SHORT_PW})[ \t]*:[ \t]*)([^\s"'#;,(\[{][^\s"';,(\[{]{2,199})(?=[ \t]*[,;][ \t]*\S)`,
  'gim',
)
// pi-redact: the same keys after a word (`the db password: x`). The value is
// one word that ends the line, so `the password: see the vault` is left. A
// short name needs a prefix here (`db_pass`): `first pass: 3.2s` is prose.
// The match starts at the last character of the word before the blanks, so
// a run of blanks or of key characters is walked from one place only.
const WORD_PASSWORD = new RegExp(
  String.raw`([A-Za-z0-9][ \t]+([A-Za-z0-9._-]*${PW_WORD}|[A-Za-z0-9._-]*[_.-]${SHORT_PW})[ \t]*:[ \t]*)([^\s"'#;][^\s"';]{2,199})(?=[ \t]*\r?$)`,
  'gim',
)
// pi-redact: what keeps a value of these two forms on screen. Letters with
// only `-`, `_`, `.`, `/` or `'` between them are prose, in brackets or
// Markdown marks or not (`invalid password: mismatch`, `case-sensitive`,
// `(optional)`, `n/a`), and so is a link. After a word, a declaration is
// code (`let password: Uint8Array`).
const PROSE_VALUE = /^[(\[`*]{0,2}[A-Za-z][A-Za-z_.\/'-]*[)\]`*]{0,2}[,:]?$|^[a-z][a-z0-9+.-]*:\/\//i
const DECLARATION = /(?<![\w$])(?:const|let|var|val|private|public|protected|readonly|static|pub|mut|final|declare)$/
// pi-redact: the same keys right after a quote, with the value in the other
// kind of quote or in an escaped one: `echo 'password="x"'`,
// `echo "password='x'"`, `"password=\"x\""`. STRONG_QUOTED reads the first
// quote as one around the key. The key is inside a string here, so the value
// cannot hold the quote that opened the string: `'password="' + pw + '"'` is
// left. One start per quote; the value is bounded as in STRONG_QUOTED.
const INNER_QUOTED = new RegExp(
  String.raw`((["'])((?:[A-Za-z0-9._-]*[_.-]|pg)?${PW_WORD}|(?:[A-Za-z0-9._-]*[_.-])?${SHORT_PW})[ \t]*[:=][ \t]*)(?!\2)(\\?["'])((?:(?!\2)[^\n]){3,200}?(?=${QUOTE_END})|(?:(?!\2)[^\n]){3,200}?)\4`,
  'gi',
)
// pi-redact: the same keys right after a quote, with a bare value (#20):
// `echo 'password=x' > f`, `curl -d "password=x&user=u"`,
// `echo "DB_PASS=x" >> .env`, `echo 'password: x' >> f`. INNER_QUOTED needs
// the value in quotes of its own, and KV_PASSWORD a blank or a `,;&?` before
// the key, so the quote kept the password on screen. One start per quote;
// the key, the blanks and the value are bounded. The run of key characters
// is read first and must stand before a `:` or `=`; only then is its end
// looked back at for a password name, so a string that is not a key costs a
// few steps. What ends the value, and what is kept, is judged in quoteBare().
const QUOTE_BARE = new RegExp(
  String.raw`((["'])([A-Za-z0-9._-]{1,90})(?=[ \t]{0,8}[:=])(?<=${PW_WORD}|["'_.-]${SHORT_PW})[ \t]{0,8}[:=][ \t]{0,8})([^\s"'&;,]{3,200})`,
  'gi',
)
// pi-redact: the key and separator of KV_PASSWORD (#20). After a quote this
// key takes its value as it does after a blank: the value may end at a blank
// or at `&`, `;`, `,` (`'password=x&user=u'`). Any other key, a `:` and a
// separator with blanks take a value that runs to the quote that closes the
// string, as STRONG_LINE takes one that runs to the end of the line.
const KV_HEAD = /^["'](?:[A-Za-z0-9._-]*[_.-]|pg)?(?:password|passwd)=$/i
// pi-redact: a `:` with no blank after it, in a string, is not a key and its
// value (#20): a sort order (`'password:asc'`), a scope (`"secret:read"`), a
// kind (`"apiKey:header"`), a flag of its own (`"--password:env"`).
const GLUED_COLON = /:$/
// pi-redact: escapes that stand before the closing quote and are not part of
// the value (#20): the `\` of `\"` in a JSON string, a `\n` in a printf format.
const TAIL_ESCAPES = /(?:\\+[nrt])*\\*$/
// pi-redact: what a string holds in place of a value (#20): a format
// (`'password=%s\n'`), an interpolation (`f"password={pw!r}"`, `#{pw}`,
// `\(pw)`, a shell command in backticks), a pattern (`grep 'password=.*'`,
// `"password=(\S+)"`, `'password=[^&]+'`), a bound parameter
// (`"password=:password"`, `@password`).
const TEMPLATE_VALUE = /^[%{\\(\[`]|^#\{|^\.[*+]|^[:@][A-Za-z_]+$/
// pi-redact: the same keys right after an opening brace (#20):
// `{password: x, user: u}`, `{ password: x }`, `db: {password: x}`, a YAML
// flow map or a map as Dart prints it, and `{password=x, user=u}`, a map as
// Java prints it. No other form reads a key after `{`. The value is one word
// that ends at a `,` or at the closing brace, so `{password: see below}` is
// left; it holds no bracket, so a call or an index is not cut in two. A `=`
// has no blank around it: `{ password = input }` is a block of code. Not
// after `$` (`${PASSWORD:-default}` is a shell expansion). One start per
// brace, and every repeat before the value is bounded; the key is read as in
// QUOTE_BARE, the run first and the password name by a look back.
const BRACE_PASSWORD = new RegExp(
  String.raw`((?<!\$)\{[ \t]{0,40}([A-Za-z0-9._-]{1,90})(?=[ \t]{0,40}:|=)(?<=${PW_WORD}|[{ \t_.-]${SHORT_PW})(?:[ \t]{0,40}:[ \t]{0,40}|=))([^\s"'#;,(){}\[\]][^\s"';,({}\[]{2,199})(?=[ \t]{0,40}[,}])`,
  'gi',
)
// pi-redact: a value after a brace that is a name in code, not a password
// (#20). `{ password: x }` is also a JavaScript object, where a bare `x` is a
// variable. Kept: letters and `_` only with a `_`, a capital after a small
// letter or capitals only (`resolvedKey`, `hashed_password`, `API_KEY`); a
// Ruby symbol or instance variable (`:all`, `@password`); an optional chain
// or a `??`; and a closed list of names for a password in code, the short
// key names among them (`pass`, `pwd`, `hash`, `value`). One small word that
// is not on the list (`sunflower`), a capital and small letters (`Sunflower`)
// and a word with a digit (`hunter2`) are hidden.
const CODE_NAME = new RegExp(
  String.raw`^[@:]?(?:[A-Za-z_]*(?:_|[a-z][A-Z])[A-Za-z_]*|[A-Z]+)$|^[@:][A-Za-z]+$|\?[.?]|^(?:${SHORT_PW}|hash|hashed|digest|value|val|key|credential|input|plain)$`,
)
// pi-redact: what keeps a value later in a list (#20). A plain name
// before a `,`, `;` or a closing bracket is code (`{ user: u, password: pw }`,
// `login(user, password: pass)`). Inside a brace map on the line
// (`{user: u, password: x}`) the value is judged as BRACE_PASSWORD judges the
// first key: a name in code (CODE_NAME) and the brace of a destructuring are
// kept, a plain word (`sunflower`) or a word with a digit is hidden. A `(` or
// `[` after the brace is code, and so is a `;` before the key (a type,
// `{ user: string; password: Hash }`): there the old rule holds.
const PLAIN_NAME = /^[A-Za-z_$][\w$.]*$/
function listCodeValue(sep: string, v: string, offset: number, whole: string): boolean {
  const seg = whole.slice(whole.lastIndexOf('\n', offset - 1) + 1, offset)
  const open = seg.lastIndexOf('{')
  const inMap = open >= 0 && seg.lastIndexOf('}') < open && seg.charAt(open - 1) !== '$' && !/[(\[]/.test(seg.slice(open))
  if (!inMap || sep === ';') return PLAIN_NAME.test(v)
  return CODE_NAME.test(v) || DECLARATION.test(seg.slice(Math.max(0, open - 16), open).trimEnd())
}
// pi-redact: a comment after a value (#20): a `#` or `//` after a blank.
// With no blank before it, the `#` is part of the value (`abc#123`).
const COMMENT = String.raw`[ \t]+(?:#|\/\/)`
// pi-redact: the keys of STRONG_LINE with a comment after the value (#20):
// `password: x # prod`, `password: x  // old`, `DB_PASS=x # rotated`.
// STRONG_LINE only takes a value that ends the line, so the comment kept the
// password on screen. The value is one word, and the comment stays as it is.
// Anchored at `^`, so one start per line; the value is bounded.
const COMMENT_PASSWORD = new RegExp(
  String.raw`^([ \t]*(?:-[ \t]+)?(?:export[ \t]+)?([A-Za-z0-9._-]*${PW_WORD}|(?:[A-Za-z0-9._-]*[_.-])?${SHORT_PW})[ \t]*([:=])[ \t]*)([^\s"'#;][^\s"';]{2,199})(?=${COMMENT})`,
  'gim',
)
// pi-redact: the key of ENV_PASS (#20). Before a comment its value is judged
// as ENV_PASS judges it at the end of a line: the digits in
// `DB_PASS=<digits> # rotated` are a password, not a count.
const ENV_PASS_KEY = /^[A-Z0-9_]*_PASS$/
// pi-redact: the keys of WORD_PASSWORD and LIST_PASSWORD with a comment
// after the value (#20): `- name: db  password: x  // old`,
// `user: deploy, password: x # prod`. COMMENT_PASSWORD is anchored at the
// start of the line and those two only take a value that ends the line or
// the item, so a comment kept a password later on a line on screen. Only
// `:` is read: after `=`, KV_PASSWORD already takes `password=x # rotated`
// anywhere on a line. The second group is empty after a `,` or `;` and unset
// after a word. The key starts where a run of key characters starts (the
// character before it is a blank, a `,` or a `;`), so one start per run, and
// every repeat before the value is bounded: nothing unbounded stands before
// the key. The two one-character tests come first, so the bounded look back
// over the blanks runs once per run and not at each blank.
const MID_COMMENT_PASSWORD = new RegExp(
  String.raw`((?<=[ \t,;])(?=[A-Za-z0-9._-])(?:(?<=[,;][ \t]{0,40})()|(?<=[A-Za-z0-9][ \t]{1,40}))([A-Za-z0-9._-]{0,80}${PW_WORD}|(?:[A-Za-z0-9._-]{0,80}[_.-])?${SHORT_PW})[ \t]{0,40}:[ \t]{0,40})([^\s"'#;][^\s"';]{2,199})(?=${COMMENT})`,
  'gi',
)
// pi-redact: a short name with no prefix (#20). After a word it is prose
// (`first pass: 3.2s # warm`), as in WORD_PASSWORD.
const BARE_SHORT_KEY = new RegExp(String.raw`^${SHORT_PW}$`, 'i')
// pi-redact: MID_COMMENT_PASSWORD with `=` (#20): `run with db_pass=x # staging`,
// `host=pg1 secret=x // old`, `user=deploy, db_pass=x # prod`.
// COMMENT_PASSWORD reads `=` at the start of a line only, KV_PASSWORD reads
// `password=` and `passwd=` only, and MID_COMMENT_PASSWORD reads `:` only, so
// the value under any other key stayed on screen after a word. No blank may
// stand on either side of the `=`: `the db_pass= line # see docs` is prose,
// and `secret = other // ...` is code. The key starts as in
// MID_COMMENT_PASSWORD (one start per run of key characters, the second
// group empty after a `,` or `;` and unset after a word), and every repeat
// is bounded. The look ahead asks for the `=` at the end of the run first
// (a key is at most 97 characters), so a word of prose is read once and not
// once per key name.
const MID_COMMENT_ASSIGN = new RegExp(
  String.raw`((?<=[ \t,;])(?=[A-Za-z0-9._-]{1,100}=)(?:(?<=[,;][ \t]{0,40})()|(?<=[A-Za-z0-9][ \t]{1,40}))([A-Za-z0-9._-]{0,80}${PW_WORD}|(?:[A-Za-z0-9._-]{0,80}[_.-])?${SHORT_PW})=)([^\s"'#;][^\s"';]{2,199})(?=${COMMENT})`,
  'gi',
)
// pi-redact: the same keys as a Markdown bold label (#20): `**password:** x`,
// `**Password**: x`, `- **db password:** x`, also with `__`. No other form
// reads a key between the marks. Up to three words may stand before the key
// inside the marks. A short name needs a prefix (`db_pass`), as in
// WORD_PASSWORD: `**first pass:** 3.2s` is prose. The value is one word that
// ends the line or stands before a comment, so `**Password:** see the vault`
// is left. One start per run of marks (the lookbehind), and every repeat
// before the value is bounded, so a long run of marks, words or key
// characters costs a fixed amount per start.
// pi-redact: the value may also be one word in quotes (#20):
// `**Password:** "x"`, `**db password:** 'x'`. The bare form stops at a
// quote, so the password stayed on screen. Groups 4 and 5 are the quote and
// the word in it; the quotes stay and the word is judged like a bare one.
// A blank inside the quotes is prose (`"see the vault"`): no match. The word
// is bounded and ends at the first quote of its kind.
const BOLD_PASSWORD = new RegExp(
  String.raw`((?<![\w*])(\*\*|__)((?:[A-Za-z0-9._-]{1,40}[ \t]{1,4}){0,3}?[A-Za-z0-9._-]{0,40}(?:${PW_WORD}|[_.-]${SHORT_PW}))[ \t]{0,4}(?::\2|\2[ \t]{0,4}:)[ \t]{0,40})(?:(["'])((?:(?!\4)\S){3,200})\4|([^\s"'#;][^\s"';]{2,199})(?=[ \t]*\r?$|${COMMENT}))`,
  'gim',
)
// pi-redact: a Markdown code span around the value of a bold label (#20):
// the backticks stay on screen and the value between them is judged.
const CODE_SPAN = /^`([^`]{3,})`$/
// `DB_PASS=`: upper case with a separator only, so prose `Pass:` is left.
// pi-redact: the blanks that end the line stay in the text (#20), see STRONG_LINE.
const ENV_PASS = /^([ \t]*(?:-[ \t]+)?(?:export[ \t]+)?()[A-Z0-9_]*_PASS[ \t]*[:=][ \t]*)([^\s"'#;][^\s"';]{2,199})(?=[ \t]*$)/gm
// A Gmail app password written unquoted: four groups of four letters.
// pi-redact: the blanks that end the line stay in the text (#20), see STRONG_LINE.
const APP_PASSWORD = new RegExp(
  String.raw`^([ \t]*(?:-[ \t]+)?(?:export[ \t]+)?[A-Za-z0-9._-]*${PW_WORD}[ \t]*[:=][ \t]*)([a-z]{4}(?: [a-z]{4}){3})(?=[ \t]*$)`,
  'gim',
)
// The line after a YAML block indicator: `password: |` then the value.
// pi-redact: the blanks that end the line stay in the text (#20), see STRONG_LINE.
const BLOCK_PASSWORD = new RegExp(
  String.raw`^([ \t]*(?:-[ \t]+)?["']?[A-Za-z0-9._-]*${PW_WORD}["']?[ \t]*:[ \t]*[|>][-+]?[0-9]?[ \t]*\r?\n[ \t]+)(\S[^\n]{2,199}?)(?=[ \t]*\r?$)`,
  'gim',
)
// SQL: `CREATE USER x WITH PASSWORD '...'`, MySQL `IDENTIFIED BY '...'`.
const SQL_PASSWORD =
  /(\b(?:(?:with|encrypted|unencrypted)[ \t]+password|identified[ \t]+(?:with[ \t]+\S+[ \t]+)?by(?:[ \t]+password)?)[ \t]+)'([^'\n]{3,200})'/gi
// Terraform: the default of a variable whose name says it is a password.
const HCL_DEFAULT = new RegExp(String.raw`(\bvariable[ \t]+"[\w-]*${PW_WORD}"[ \t]*\{[^{}]{0,400}?\bdefault[ \t]*=[ \t]*")([^"\n]{3,200})"`, 'gi')
// Terraform state: the result of a random_password (usually a database
// master password), and an output that sits under a password-like name.
const TF_RESULT = /("result"\s*:\s*")((?:[^"\\\n]|\\.){3,400})"/g
const TF_OUTPUT = new RegExp(
  String.raw`("([\w.-]{1,100})"\s*:\s*\{\s*(?:"(?:sensitive|type)"\s*:\s*[^,{}]{1,40},\s*){0,4}"value"\s*:\s*")((?:[^"\\\n]|\\.){3,400})"`,
  'g',
)
// A name and its value as sibling fields: a HAR header or form field, a
// Kubernetes env entry. The name decides; the value sits apart from it.
const JSON_NAME_VALUE = /("name"\s*:\s*"([^"\n]{1,100})"\s*,\s*"value"\s*:\s*")((?:[^"\\\n]|\\.){3,400})"/g
const JSON_VALUE_NAME = /("value"\s*:\s*")((?:[^"\\\n]|\\.){3,400})("\s*,\s*"name"\s*:\s*"([^"\n]{1,100})")/g
// pi-redact: the blanks that end the `value:` line stay in the text (#20),
// see STRONG_LINE: `value: MASTER` and two blanks came back with no blanks.
const YAML_NAME_VALUE =
  /^([ \t]*)(-[ \t]+name:[ \t]*["']?([\w.-]{1,100})["']?[ \t]*\r?\n\1[ \t]+value:[ \t]*(["']?))([^\n"']{3,200}?)\4(?=[ \t]*\r?$)/gm
const PW_NAME = new RegExp(String.raw`^[\w.-]*${PW_WORD}$|^(?:[\w.-]*[_.-])?${SHORT_PW}$`, 'i')
// SQL: an INSERT whose column list names a key or a password.
const SQL_INSERT = /\bINSERT[ \t]+INTO[ \t]+[\w."`[\]]{1,100}[ \t]*\(([^()\n]{1,1000})\)\s*VALUES\s*/gi
// `PGPASSWORD=x psql` is the one common env name with no separator.
const KV_PASSWORD = /((?:^|[\s;&?,])-{0,2}(?:[A-Za-z0-9._-]*[_.-]|pg)?(?:password|passwd)=|[;&?]pwd=)([^\s"'&;,]{3,200})/gim

// A generated password in quotes, with no name beside it: upper, lower,
// digit and a symbol from the Terraform and password-manager sets, no space,
// no path or regex characters. The token scan cuts such a value at each
// symbol, so it is judged whole here.
// The opening quote must follow a space, `=`, `:`, `(`, `,`, `[` or `{`, so
// the text between two strings (`"0"=20cellpadding=3D"`) is not taken.
const QUOTED_VALUE = /(?<=^|[\s:=(,[{])(["'])([^\s"'\\/.,;`]{12,128})\1/gm
const PW_SYMBOL = /[!#$%&*()=+[\]{}<>:?@^~]/
// pi-redact: a string that ends in a password key, a `=` or `:` and the
// placeholder of its value (#20): `DB_PASS=[REDACTED-...]`, `a&pwd=[...]`.
const KEY_AND_TAG = new RegExp(String.raw`(?:${PW_WORD}|${SHORT_PW})[:=]\[REDACTED-SECRET-[0-9a-f]{8}\]$`, 'i')

function looksGenerated(v: string): boolean {
  if (!/[A-Z]/.test(v) || !/[a-z]/.test(v) || !/[0-9]/.test(v) || !PW_SYMBOL.test(v)) return false
  if (/\$\{|\{\{|%\(|^\^|\$$|[A-Za-z]-[A-Za-z]\]|=>|::|\(\)|<\/?[a-z]|=[0-9A-F]{2}|[0-9]{6}/.test(v)) return false
  // Real words in it: code, a format, a shortcut (`Ctrl+Alt+F12`), a payee
  // with an order number (`Merchant#a12345`).
  const words = v.match(/[A-Za-z]{4,}/g)?.filter((w) => WORDY.test(w)) ?? []
  if (words.length >= 2 || words.some((w) => w.length >= 6)) return false
  // Mostly letters and digits: a run of symbols is binary or markup.
  if ((v.match(/[A-Za-z0-9]/g)?.length ?? 0) * 5 < v.length * 3) return false
  return entropy(v) >= 3.5
}

// Things that stand in for a value without being one: a variable, a call, a
// template, a placeholder, a type, the key's own name, a path.
// A call has to close (`getSecret("x")`), and a YAML tag is a word
// (`!Ref DbPassword`), so a generated password that starts `ab(` or `!` is
// not taken for one.
const REFERENCE =
  /^[A-Za-z_$][\w$.]*\(.*\)[,;]?$|^\$|^\{\{|^<.*>$|^%\(|^!!?[A-Za-z][\w:]*(?:[ \t]|$)|^\*+$|^(?:true|false|null|none|nil|undefined|required|optional|string|str|bool|int|number)$|^(?:process\.env|os\.environ|env\.|config\.|settings\.)|^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/i
const SELF_REF =
  /^[{`(]?(?:[a-z][A-Za-z0-9]*)?(?:Password|Passwd|Secret|Key|Token|Pwd)[A-Za-z0-9]*[)},`]*$|^(?:password|passwd|secret|apikey|api_key|pwd|token)[),}]*,?$/
const PLACEHOLDER = /^(?:x{3,}|\.{3,}|…|(?:your|my|<)[_ -]?[a-z_ -]*(?:key|password|secret|token)[a-z_ -]*>?)$/i

function isStandIn(v: string): boolean {
  return (
    REFERENCE.test(v) ||
    SELF_REF.test(v) ||
    PLACEHOLDER.test(v) ||
    /^(?:[/~]|\.\.?\/)/.test(v) ||
    /^\{[\w$.]+\}$/.test(v) ||
    // A test fixture made of words: `test-internal-key`, `fake_secret`.
    (/^(?:[a-z]+[_-])*(?:test|fake|dummy|mock|sample|example|placeholder|changeme)(?:[_-][a-z]+)*$/.test(v) && /[_-]/.test(v)) ||
    // `password: pw,` in an object literal is code, not a value.
    /^[A-Za-z_$][\w$]*,$/.test(v)
  )
}

// Credentials on a command line: `--password x`, `curl -u user:pw`,
// `mysql -pPW`, a .pgpass line, a .netrc entry, `gh secret set --body`.
// pi-redact: `--passphrase` (gpg), `-storepass` and `-keypass` (keytool).
// pi-redact: `(?:src|dest)?` before those two, for the source and destination
// passwords of `keytool -importkeystore`: `-srcstorepass`, `-deststorepass`,
// `-srckeypass`, `-destkeypass`. They were left on the command line.
const CLI_FLAG =
  /((?:^|\s)--?(?:password|passwd|pass|passphrase|(?:src|dest)?(?:storepass|keypass)|api-key|apikey|api_key|token|client-secret|auth-token|access-token)(?:=|[ \t]+)(["']?))(?![$<{%])([^\s"'=-][^\s"']{2,200})\2/g
// pi-redact: a word of prose after a password flag is not its value: `use
// -srcstorepass and -deststorepass`, `set --password only when`, `the
// -storepass or -keypass flag` had `and`, `only`, `flag` hidden. The words
// kept are a closed list: English function words (conjunctions, prepositions,
// auxiliaries, determiners, a few adverbs) and the nouns for a flag itself.
// Lowercase only, the whole value, at most one closing `.,;:)` after it.
const FLAG_PROSE = new Set(
  (
    'and or nor but to for with without from into in on at by of as via ' +
    'if when then than unless until while where since because before after ' +
    'is are was were be has have had does do did can could will would should must may might ' +
    'the this that these those any all both each either neither every no not ' +
    'only also too instead here there again once twice itself alone which ' +
    'flag flags option options argument arguments parameter parameters switch switches'
  ).split(' '),
)
// Only a bare word after blanks is read as prose: `--password=only` and
// `--password "only"` are written as a value and stay hidden.
function isFlagProse(head: string, quote: string, v: string): boolean {
  if (quote !== '' || head.endsWith('=')) return false
  return FLAG_PROSE.has(/[.,;:)]$/.test(v) ? v.slice(0, -1) : v)
}
// pi-redact: MYSQL_P, GH_SECRET and SMB_USER always match once they have found
// their command, as CMD_PW does (see the comment there), so a long line is
// read once and not once per command name on it (#20: `mysql ` 50,000 times
// on one line took about 9 s). Each had the shape
// `(<command><gap><flag>)(<value>)`, which failed only at the end of the line
// when a command had no flag, and began again at the next command name. Now
// group 1 is the command and the gap, and the match ends at the first of: the
// flag (group 2) with its value (the last group; it is hidden), a `|`, `;`,
// `&` or newline, or the end of the text (the groups after the first are
// unset, and the text is put back as it was). The same values are hidden and
// kept as before. In MYSQL_P the flag may still be the first word of the next
// line (`\s` before it): that is tried before the newline ends the match.
//
// pi-redact: every `-u user:pw` of a curl command is hidden (#20), also on a
// continuation line. Before, one pattern read a command up to its first flag
// and ended it at the first line break, and two values stayed visible:
// - a second flag of the command: in `curl -u host:8080 x -u admin:PW` the
//   first flag holds a port and is kept, and the read stopped there; in
//   `curl --user admin:PW --proxy-user proxy:PW2` the proxy password stayed;
// - a flag on a continuation line, when blanks come before it
//   (`curl https://a \` and then `    -u admin:PW`).
// Now scrubUserPass reads a command once, from its name (CLI_USERPASS_CMD) to
// its end, and hides the value of each flag (CLI_USERPASS) on the way. A
// command ends at a `|`, `;` or `&`, or at a line break. It goes on past a
// line break that has a backslash right before it, and, as before, past one
// that has a flag with a value right after it. All that was hidden before is
// still hidden, and a value with no `:`, a variable and a `host:port` are
// kept as before. The command is read by a loop over its characters and not
// by a pattern: a pattern that repeats a group once per backslash runs out of
// stack on a line of a few million of them. CLI_USERPASS is tried where a `-`
// follows (the `y` flag: at that place only), so a long line is still read
// once.
const CLI_USERPASS_CMD = /\b(?:curl|wget|http|https|xh|httpie|lftp|ftp)\b/g
const CLI_USERPASS = /(\s(?:-u|-U|--user|--proxy-user)(?:[ \t]+|=)["']?[^\s:"'$]+:)(?!\$)([^\s"'`]{3,200})/y
const MYSQL_P =
  /(\b(?:mysql(?:dump|admin|import|sh|check|slap|binlog)?|mariadb(?:-dump|-admin)?)\b[^\n|;&]*?)(?:(\s-p)(?!\$)([^\s`-][^\s`]{2,200})|(?=[\n|;&])|$)/g
const PGPASS =
  /^((?:\*|[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\]):(?:\d{1,5}|\*):(?![0-9]+:)[A-Za-z0-9_$*.-]+:[A-Za-z0-9_$*.@-]+:)(?!\/\/)(\S{3,200})$/gm
// pi-redact: six groups of two hex digits are a MAC address, not an IP
// address and not a .pgpass line.
const MAC = /^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$/
const NETRC =
  /((?:^|\n)[ \t]*(?:machine[ \t]+\S+|default)(?:\s+(?:login|account|port)[ \t]+\S+)*\s+password[ \t]+)(\S{3,200})(?=[ \t]*(?:\r?\n|$)|\s+(?:machine|default|login|account|macdef)\b)/g
// pi-redact: always matches at its command, so a long line is read once; see
// MYSQL_P.
const GH_SECRET =
  /(\bgh[ \t]+secret[ \t]+set\b[^\n;&|]*?)(?:([ \t](?:-b|--body)(?:[ \t]+|=)(["']?))([^\s"']{3,400})(?=\3)|(?=[\n;&|])|$)/g
// Short password flags that only mean a password for one command:
// `sshpass -p`, `docker login -p`, `mongosh -p`, `7z -pPW`, `sqlcmd -P`,
// `zip -P`, `redis-cli -a`, `ldapsearch -w`. Each is anchored at its command.
const CMD_PW_TOOLS: [cmd: string, flag: string][] = [
  [String.raw`sshpass|(?:docker|podman|nerdctl|helm[ \t]+registry)[ \t]+login|mongo(?:sh|dump|restore|import|export)?`, String.raw`-p[ \t]*`],
  [String.raw`7za?|7zz`, '-p'],
  [String.raw`sqlcmd|zip`, String.raw`-P[ \t]+`],
  [String.raw`redis-cli|valkey-cli`, String.raw`-a[ \t]+`],
  [String.raw`ldap[a-z]+`, String.raw`-w[ \t]+`],
]
// pi-redact: each pattern always matches once it has found its command, so a
// long line is read once and not once per command name on it (#20: `sshpass `
// 50,000 times on one line took about 33 s). Before, a command with no flag
// after it failed only at the end of the line, and the search began again at
// the next command name. Now the match ends at the first of: the flag with its
// value (groups 2 to 4 are set, and the value is hidden), a `|`, `;`, `&` or
// newline, or the end of the text (the groups are unset, and the text is put
// back as it was). The search then goes on from there. The command names it
// passes over had no flag before that point either, so the same values are
// hidden and kept as before. The gap between a command and its flag has no
// bound.
const CMD_PW = CMD_PW_TOOLS.map(
  ([cmd, flag]) =>
    new RegExp(String.raw`(\b(?:${cmd})\b[^\n|;&]*?)(?:([ \t]${flag}(["']?))(?![$-])([^\s"']{3,200})\3|(?=[\n|;&])|$)`, 'g'),
)
const CMD_PW_GATE = /sshpass|login|mongo|7z|sqlcmd|zip|redis-cli|valkey-cli|ldap/
// pi-redact: the passphrases of ssh-keygen: `-N <new>`, and `-P <old>`, which
// was left visible (`ssh-keygen -p -P <old> -N <new> -f key`). Read in two
// steps and not as rows of CMD_PW_TOOLS (where `-N` was), so that both flags
// of one command are hidden and a long line stays linear: SSH_KEYGEN takes a
// command once, up to the end of its line or a `|`, `;`, `&`, and
// SSH_KEYGEN_PW hides the value after each ` -N ` and ` -P ` in it. `-P` of
// any other command (`rsync -P`, `cp -P`) is never read.
const SSH_KEYGEN = /\bssh-keygen\b[^\n|;&]*/g
const SSH_KEYGEN_PW = /([ \t]-[NP][ \t]+(["']?))(?![$-])([^\s"']{3,200})\2/g
// `openssl ... -passout pass:PW`, `smbclient -U user%PW`, `htpasswd -b file
// user PW`, `rabbitmqctl add_user user PW`.
const OPENSSL_PASS = /(-pass(?:in|out)?[ \t]+pass:)([^\s"']{3,200})/g
// pi-redact: always matches at its command, so a long line is read once; see
// MYSQL_P.
const SMB_USER = /(\bsmbclient\b[^\n|;&]*?)(?:([ \t]-U[ \t]+["']?[^\s%"']+%)([^\s"']{3,200})|(?=[\n|;&])|$)/g
// pi-redact: in HTPASSWD, NET_USER and RABBIT_USER the quote that opens the
// value is now in group 1 (#20), as in CLI_FLAG. It stood outside it, and was
// dropped from the text: `net user alice "sunflower" /add` came back as
// `net user alice <placeholder>" /add`, and did not restore to the input.
const HTPASSWD = /(\bhtpasswd[ \t]+-[a-zA-Z]*b[a-zA-Z]*[ \t]+(?:-[a-zA-Z]+[ \t]+)*\S+[ \t]+\S+[ \t]+(["']?))([^\s"']{3,200})\2/g
// pi-redact: not after a dot, so prose about a ".NET user" is left.
// pi-redact: the opening quote is in group 1, see HTPASSWD.
const NET_USER = /((?<!\.)\bnet[ \t]+user[ \t]+(?:"[^"\n]{1,64}"|\S+)[ \t]+(["']?))((?!\/)[^\s"'*]{3,200})\2/gi
// pi-redact: the opening quote is in group 1, see HTPASSWD.
const RABBIT_USER = /(\brabbitmqctl[ \t]+(?:add_user|change_password)[ \t]+\S+[ \t]+(["']?))([^\s"']{3,200})\2/g

// Cookies: every value in a Cookie header, curl -b, or cookies.txt.
const COOKIE = /((?:^|["'\s])(?:(?:set-)?cookie["']?[ \t]*:|-b|--cookie)[ \t]*["']?)([^"'\n]*)/gim
const COOKIE_PAIR = /(^|;[ \t]*)([^=;\s]+=)([^;\s]{16}[^;\s]*)/g
const COOKIE_ATTR = /^(?:path|domain|expires|max-age|samesite|priority)=$/i
const COOKIE_VALUE = /^(?:s%3A)?([A-Za-z0-9_+%-]{16}[A-Za-z0-9_+%-]*)(?:\.[A-Za-z0-9_+%/-]{16}[A-Za-z0-9_+%/-]*)?={0,2}$/i
const COOKIES_TXT =
  /^((?:#HttpOnly_)?\.?[\w.-]+\t(?:TRUE|FALSE)\t\S+\t(?:TRUE|FALSE)\t\d+\t[^\t\n]+\t)([^\t\r\n]{16}[^\t\r\n]*)$/gm
const HAR_COOKIE = /("name"\s*:\s*"[^"]*(?:sess|sid|token|auth)[^"]*"\s*,\s*"value"\s*:\s*")([^"]{16}[^"]*)"/gi

// Basic auth and Docker `auth`: base64 of `user:password`, often short.
const BASIC_AUTH = /((?:["']auth["'][ \t]*:[ \t]*["']|\b[Bb]asic[ \t]+))([A-Za-z0-9+/]{8,200}={0,2})(?![A-Za-z0-9+/=])/g
// A Kubernetes bootstrap token: `abcdef.0123456789abcdef`.
const BOOTSTRAP = /\b([a-z0-9]{6})\.([a-z0-9]{16})\b/g

// Inline media in a data: URI. Only media types: a key put in a JSON or text
// data URI is still scanned. The length floor stops a short key placed after
// a fake image prefix from being excused.
const DATA_URI =
  /data:(?:(?:image|font|audio|video)\/[\w.+-]+|application\/(?:x-)?font-[\w.+-]+|application\/vnd\.ms-fontobject)(?:;[\w-]+=[\w.-]+)*;base64,[A-Za-z0-9+/]{64}[A-Za-z0-9+/]*={0,2}/g

// A base64 blob: one long run, or three or more wrapped lines (a PEM bundle,
// a MIME part). A trailing short line is only taken when a blank line, a
// `--boundary` or the end of the text follows it.
const B64_LINE = String.raw`[A-Za-z0-9+/]{40}[A-Za-z0-9+/]*={0,2}\r?\n`
const BLOB = new RegExp(
  String.raw`(?<![A-Za-z0-9+/=])(?:(?:${B64_LINE}){3}(?:${B64_LINE})*(?:[A-Za-z0-9+/]+={0,2}(?=\r?\n[\r\n-]|\r?\n?$))?|[A-Za-z0-9+/]{256}[A-Za-z0-9+/]*={0,2})`,
  'g',
)
const BLOB_NAME =
  /(?:key|token|secret|password|passwd|credential|auth|private|signature|session|cookie|dsn|cert[_-]?key)[\w.-]*["'\]\s]{0,4}[:=]{1,2}\s*["'`]?\s*$/i
const BLOB_INNER = /PRIVATE KEY|OPENSSH|"private_key"|"client_secret"|"refresh_token"|"password"|"auths"/

// A Claude thinking-block signature, and a redacted thinking block: opaque
// to everyone and useless as a credential. Only the value is parked; the
// thinking text beside it is still scanned.
const THINKING_SIG =
  /("type"\s*:\s*"thinking"\s*,\s*"thinking"\s*:\s*"[^"\\]*(?:\\.[^"\\]*)*"\s*,\s*"signature"\s*:\s*")([A-Za-z0-9+/]{200}[A-Za-z0-9+/]*={0,2})(?=")/g
const REDACTED_THINKING = /("type"\s*:\s*"redacted_thinking"\s*,\s*"data"\s*:\s*")([A-Za-z0-9+/]{100}[A-Za-z0-9+/]*={0,2})(?=")/g

// A lockfile or SRI integrity hash: exact digest lengths only, so a key
// glued after `sha256-` is still judged.
const SRI = /\bsha(?:1-[A-Za-z0-9+/]{27}=|256-[A-Za-z0-9+/]{43}=|384-[A-Za-z0-9+/]{64}|512-[A-Za-z0-9+/]{86}==)(?![A-Za-z0-9+/=])/g

// Public font files: the file name is a hash, not a secret. Path characters
// only, so a query string on the same URL is still scanned.
const PUBLIC_URL = /https:\/\/fonts\.gstatic\.com\/[A-Za-z0-9_/.-]+/g

// Mail: an optional `cat -n`, Read or `grep -n` prefix on each line.
const PFX = String.raw`(?:[ \t]*\d+\t|[^\s:]+:\d+[:-])?`
const PFX_RE = new RegExp(`^${PFX}`)
const CTE = new RegExp(String.raw`^${PFX}Content-Transfer-Encoding:[ \t]*base64[ \t]*\r?$`, 'gim')
const CONTENT_TYPE = new RegExp(String.raw`^${PFX}Content-Type:[ \t]*(?:\r?\n${PFX}[ \t]+)?([^;\s]+)`, 'im')
const MAIL_HEADER_NAMES =
  'DKIM-Signature|X-Google-DKIM-Signature|ARC-Seal|ARC-Message-Signature|ARC-Authentication-Results|Authentication-Results|Message-I[Dd]|References|In-Reply-To|Feedback-ID|X-SG-EID|X-SG-ID|X-MSFBL|X-Gm-Message-State|X-Google-Smtp-Source|X-Gm-Gg|X-Gm-Features|X-Received|Received-SPF|Return-Path|Received'
const MAIL_HEADER = new RegExp(String.raw`^${PFX}(?:${MAIL_HEADER_NAMES}):[^\n]*(?:\r?\n${PFX}[ \t][^\n]*){0,12}`, 'gm')
const HEADER_LINE = new RegExp(String.raw`^${PFX}[A-Z][A-Za-z0-9-]*:`)
const ENCODED_WORD = /=\?[\w-]+\?[Bb]\?[A-Za-z0-9+/=]{4}[A-Za-z0-9+/=]*\?=/g
const BOUNDARY = /Content-Type:[ \t]*multipart\/[^\n]*?(?:\r?\n[ \t][^\n]*?)?\bboundary="?([^"\s;]+)"?/gi

// The generic scan. A slash-bearing base64 run (an AWS secret, `openssl rand
// -base64`) is judged whole first; anything else is cut into candidate
// tokens. `/` and `.` are left out of a candidate on purpose: with them in,
// every long file path becomes one. A token never starts inside a `%XX`
// escape, and `=` only counts as padding when nothing follows it.
const CAND_BODY = String.raw`[A-Za-z0-9+_-]{12,200}(?:={1,2}(?![A-Za-z0-9=]))?`
const CANDIDATE_SRC = String.raw`(?<=%[0-9A-Fa-f]{2})(?<!%25)${CAND_BODY}|(?<=%25[0-9A-Fa-f]{2})${CAND_BODY}|(?<!%[0-9A-Fa-f]?|%25[0-9A-Fa-f]?)${CAND_BODY}`
const SLASHED_SRC = String.raw`(?<![A-Za-z0-9+/_.%~-])[A-Za-z0-9+/]{20,300}={0,2}(?![A-Za-z0-9+/=_.%~-])`
const CANDIDATE = new RegExp(CANDIDATE_SRC, 'g')
const SCAN = new RegExp(`(${SLASHED_SRC})|${CANDIDATE_SRC}`, 'g')

// A name to the left of the candidate that says the candidate is a key:
// `API_KEY=`, `"token":`, an escaped `\"token\":`, `&quot;token&quot;:`,
// `Authorization: Bearer `, `Authorization: <any scheme> `, `--api-key `, a
// table cell, a YAML block, a Go header map `X-Api-Key:[`, a Python header
// tuple `('X-Api-Key', '`. `PAT` is a personal access token, not `PATH`.
const NAME_WORDS =
  'key|token|secret|password|passwd|pwd|credential|auth|bearer|private|signature|session|cookie|dsn|salt|nonce|otp|sess(?:ion)?[_-]?id|(?<![A-Za-z])sid|(?<![A-Za-z])sig|(?<![A-Za-z])pat(?![a-z])'
const Q = String.raw`(?:\\{0,3}["'${'`'}]|&(?:quot|apos|#0*3[49]|#x0*2[27]);|\\u00(?:22|27))`
// pi-redact: a name that ends in "key" does not always name a credential.
// Before `:` or `=`, these do not lower the bar for the value:
// - a data key: `partition_key`, `sortKey`, `cache-key`;
// - an English word that only ends in "key": `monkey=`.
const DATA_KEY = 'partition|sort|range|shard|row|cache|foreign'
const KEY_WORD = 'monkey|donkey|turkey|hockey|jockey|whiskey|lackey|flunkey|hickey|mickey|smokey|pokey|hokey|malarkey|hotkey|turnkey|latchkey'
const NOT_KEY_NAME = String.raw`(?<!(?<![A-Za-z])(?:${DATA_KEY})[_.-]?key)(?<!(?<![A-Za-z])(?:${KEY_WORD}))`
const NAMED = new RegExp(
  '(?:' +
    // pi-redact: NOT_KEY_NAME added.
    String.raw`(?:${NAME_WORDS})(?:(?<=key)[_-]?id)?${NOT_KEY_NAME}(?:${Q}|\]|\s){0,6}[:=]{1,2}(?:${Q}|\s){0,4}\[?` +
    String.raw`|(?:${NAME_WORDS})[\w-]{0,20}${Q}[ \t]*,[ \t]*${Q}` +
    String.raw`|\bbearer[ \t]+["']?` +
    String.raw`|authorization["']?[ \t]*[:=][ \t]*["']?(?:[A-Za-z][\w-]{0,31}[ \t]+)?` +
    String.raw`|(?:^|\s)--?(?![a-z_-]*(?:public|pub|cache|idempotency|signing|recv)[_-]?key)[a-z_-]*(?:key|token|secret|password|passwd|pw|auth)[ \t]+["']?` +
    String.raw`|\|[ \t]*[\w.-]*(?:key|token|secret|password)[ \t]*\|[ \t]*` +
    String.raw`|(?:key|token|secret|password|passwd|pwd|credential|auth)[\w-]*["']?[ \t]*:[ \t]*[>|][-+1-9]{0,2}[ \t]*\r?\n[ \t]+` +
    ')$',
  'i',
)

// A sibling field name that makes its value a key: the value is then
// judged as if the name stood right before it.
const KEY_NAME = new RegExp(String.raw`(?:${NAME_WORDS}|authorization)`, 'i')

const HEX_ONLY = /^[0-9a-f]+$/i
const PREFIXED_KEY = /^[a-z]{2,12}(?:_v[0-9])?[_-]([a-z0-9]{32,})$/
const DIGITS_ONLY = /^[0-9]+$/
const LETTERS_ONLY = /^[A-Za-z]+$/

// Public ids with a shape rather than a prefix: a YouTube channel or
// playlist, a Monzo transaction, a Vercel deployment, team or project, an
// OpenAI org, a Claude Code session, environment or server tool call. Exact
// lengths only, and the Anthropic ids start `01`, so any other token after
// the same prefix is still judged.
const PUBLIC_SHAPE =
  /^(?:UC[A-Za-z0-9_-]{22}|PL[A-Za-z0-9_-]{16,32}|(?:tx|mm|acc|pot|merch|user)_0000[A-Za-z0-9]{18}|dpl_[A-Za-z0-9]{24,32}|org-[A-Za-z0-9]{24}|team_[A-Za-z0-9]{24}|prj_[A-Za-z0-9]{28}|(?:session|env|srvtoolu)_01[A-Za-z0-9]{22})$/

// Prefixes that name a PUBLIC object id, not a key. Stripe hands these out in
// dashboards, invoices and source code; hiding them makes a session useless
// and protects nothing. `pk_live_` is Stripe's publishable key, also public.
const PUBLIC_PREFIX =
  /^(?:price|prod|cus|sub|sched|in|ch|pi|cs|py|re|txn|il|si|seti|evt|acct|promo|coupon|plan|card|ba|src|dp|du|iv|ii|rcpt|file|link|pm|tok|pk|test|toolu|msg|req|run|wf)_/i
// A public id is the prefix, maybe `live_` or `test_`, then one alnum body.
// `prod_api_key_<random>` is not that shape, so it is judged like any token.
const PUBLIC_ID_BODY = /^(?:(?:live|test)_)?[A-Za-z0-9]+$/
// A WooCommerce consumer secret reuses Stripe's `cs_`; Stripe's never is
// 40 lowercase hex.
// A Klaviyo private key reuses `pk_`, with no `live_` or `test_` after it.
const NOT_PUBLIC = /^cs_[a-f0-9]{40}$|^pk_(?!live_|test_)[A-Za-z0-9]{34}$/
// Generic prefixes a key name in front may override (`API_KEY=test_...`).
const SOFT_PUBLIC = /^(?:test|tok)_/i

// A name written in code (`archived-modules-marker`, `handleCheckoutSession`,
// `lesson_article_outline_open_v1`) reads as high entropy but is a word list.
// A key is not built out of words.
const WORD_PART = /^(?:[a-z]+[0-9]{0,3}|[A-Z][a-z]+[0-9]{0,3}|[A-Z]{2,})$/
const ALNUM_ONLY = /^[A-Za-z0-9]+$/
const SEGMENTS = /[A-Z]+(?![a-z])|[A-Z]?[a-z]+|[0-9]+/g
const WORDY = /^[A-Za-z]?[a-z]{2,}$/
const SLASH_WORD = /^(?:[a-z]+[0-9]{0,3}|[A-Z][a-z]+[0-9]{0,3})$/
const STRICT_CAMEL = /^(?:[a-z]{2,}|[A-Z][a-z]{2,})(?:[A-Z][a-z]{2,})+[0-9]{0,3}$/

// `playerEventBatchV1Schema` splits into six segments of which four are
// words; a random key splits into many segments of which almost none are.
// A camel name has a capital in it: an all-lowercase token with a digit run
// in the middle is a random value more often than a name.
function isCamelName(token: string): boolean {
  if (!ALNUM_ONLY.test(token) || !/[A-Z]/.test(token)) return false
  const segs = token.match(SEGMENTS)
  if (!segs || segs.join('') !== token) return false
  const words = segs.filter((seg) => WORDY.test(seg)).length
  return words >= 2 && words >= segs.length - 2
}

// Every character used once AND mostly in alphabet order: a charset constant.
// The order test matters: a random 24-character key has all distinct
// characters about 1% of the time.
function isAlphabet(token: string): boolean {
  if (token.length < 20) return false
  let runs = 0
  for (let i = 1; i < token.length; i++) if (token.charCodeAt(i) === token.charCodeAt(i - 1) + 1) runs++
  return runs * 2 >= token.length && new Set(token).size === token.length
}

// Half or more of the characters follow the one before in code order:
// `0123456789abcdef`, the base64 alphabet. A sample in docs, never a key.
function countsUp(s: string): boolean {
  let runs = 0
  for (let i = 1; i < s.length; i++) if (s.charCodeAt(i) === s.charCodeAt(i - 1) + 1) runs++
  return runs * 2 >= s.length
}

function isMixed(s: string): boolean {
  return /[a-z]/.test(s) && /[A-Z]/.test(s) && /[0-9]/.test(s)
}

// One word, or a number of up to four digits (a year, a month, a day).
function isSlugPart(part: string): boolean {
  return WORD_PART.test(part) || /^[0-9]{1,4}$/.test(part)
}

// A part made only of words, short acronyms and short numbers: `expenseID`,
// `2026`, `v2Final`. It names something; it is not a random remainder.
function isWordish(part: string): boolean {
  const segs = part.match(SEGMENTS)
  if (!segs || segs.join('') !== part) return false
  return segs.every((seg) => WORDY.test(seg) || /^[A-Z]{2,4}$/.test(seg) || /^[0-9]{1,4}$/.test(seg))
}

function looksLikeName(token: string, named: boolean): boolean {
  if (isCamelName(token)) return true
  // A name beside the token outweighs the alphabet rule.
  if (!named && isAlphabet(token)) return true
  const parts = token.split(/[_-]/)
  if (parts.length < 2) return false
  // Beside a key's name, one key-like part makes the whole token a key:
  // `django-insecure-<random>`, `live-secret-<random>`.
  if (named && parts.some((p) => p.length >= 16 && /[0-9]/.test(p) && /[A-Za-z]/.test(p) && entropy(p) >= 3.0)) return false
  // A long random remainder outweighs any words in front of it
  // (`vercel_blob_rw_<random>`, `dckr_pat_<random>`). Mixed case is asked
  // for, so a hex cache key or a timestamp is not a remainder.
  const residue = parts.filter((p) => !WORD_PART.test(p) && !isCamelName(p) && !isWordish(p)).join('')
  // Words plus one long number (a LinkedIn post slug, a Zoom recording, an
  // Amazon ref tag): the number is an id, not part of a random remainder.
  // Only the parts that are neither words, numbers nor date stamps count,
  // and camel parts are not excused here, since a random string can pass
  // the camel test.
  const longNumber = !named && parts.some((p) => /^[A-Z]{0,4}[0-9]{6,}$/.test(p))
  const randomPart = longNumber ? parts.filter((p) => !WORD_PART.test(p) && !/^[0-9]{1,4}$/.test(p) && !DIGITS_ONLY.test(p) && !DATE_STAMP.test(p)).join('') : ''
  if ((longNumber ? (randomPart.length >= 8 ? 16 : 0) : residue.length) >= 16 && isMixed(residue)) return false
  // Words, dates and short numbers only (`2025-08-26-lesson`): a slug.
  if (parts.every(isSlugPart)) return true
  // Three or more separated parts, two of them plain words: a naming
  // convention (`META_Conv_Lookalike-Customers_FreeTrial_2024Q1`), not a key.
  if (parts.length >= 3 && parts.filter((p) => /^[A-Za-z]{4,}$/.test(p)).length >= 2) return true
  return longNumber && randomPart.length < 8
}
const DATE_STAMP = /^[A-Z]{0,4}(?:19|20)[0-9]{6}$/

function isPublicId(token: string, named: boolean, cfg: Config): boolean {
  if (PUBLIC_SHAPE.test(token)) return true
  if (cfg.allowPrefix.some((p) => token.startsWith(p))) return true
  if (!PUBLIC_PREFIX.test(token) || NOT_PUBLIC.test(token)) return false
  if (cfg.denyPrefix.some((p) => token.startsWith(p))) return false
  if (named && SOFT_PUBLIC.test(token)) return false
  return PUBLIC_ID_BODY.test(token.replace(PUBLIC_PREFIX, ''))
}

// A letters-only key (no digit at all) splits into many short camel
// segments; a camel name of the same length splits into a few long ones.
function lettersLookRandom(token: string, named: boolean, h: number): boolean {
  if (!LETTERS_ONLY.test(token) || !/[a-z]/.test(token) || !/[A-Z]/.test(token)) return false
  const segs = token.match(SEGMENTS) ?? []
  if (named && token.length >= 20 && h >= 3.6 && segs.length * 4 >= token.length) return true
  return token.length >= 24 && h >= 4.0 && segs.length * 3 >= token.length
}

// Claude Code transcripts and most analytics put a `sessionId` UUID on every
// line. A UUID beside that name is an identifier, not a credential; a real
// session cookie is random text, and the cookie rules hide it on their own.
const SESSION_UUID = new RegExp(`^${UUID}$`, 'i')
const SESSION_ID_NAME = new RegExp(String.raw`sess(?:ion)?[_-]?id(?:${Q}|\s){0,6}[:=]{1,2}(?:${Q}|\s){0,4}$`, 'i')

// pi-redact: pi names session files `<ISO time with dashes>Z_<uuid>`. The
// T and Z make the run mixed case, but it is a file name, not a key.
const PI_SESSION_FILE = new RegExp(`^(?:19|20)[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}(?:-[0-9]{3})?Z_${UUID}(?:\\.jsonl)?$`, 'i')

// pi-redact: a bare `key` (`Cache restored from key: `, not `api_key:`) still
// lowers the bar, but a cache key after it is kept: three or more words
// joined by `-`, two of them letters only, then a hex run
// (`node-cache-Linux-x64-npm-<64 hex>`). Under any other name, and for any
// other value under a bare `key`, the name decides as before.
const BARE_KEY = new RegExp(String.raw`(?<![A-Za-z0-9_.-])key(?:${Q}|\]|\s){0,6}[:=]{1,2}(?:${Q}|\s){0,4}\[?$`, 'i')
function isCacheKey(token: string): boolean {
  const words = token.split('-')
  const hash = words.pop()!
  if (words.length < 3 || !/^[0-9a-f]{8,}$/i.test(hash)) return false
  return words.every((w) => WORD_PART.test(w)) && words.filter((w) => LETTERS_ONLY.test(w)).length >= 2
}

function looksSecret(token: string, before: string, cfg: Config): boolean {
  if (token.startsWith('REDACTED-')) return false
  if (PI_SESSION_FILE.test(token)) return false
  if (cfg.allow.has(token) || DIGITS_ONLY.test(token)) return false
  const named = NAMED.test(before)
  if (isPublicId(token, named, cfg)) return false
  // `invoice+statements+acct_<id>`: a mail sender address made of words and
  // a public id. Each `+` part has to be one, so base64 is still judged.
  if (token.includes('+') && token.split('+').every((p) => p === '' || WORD_PART.test(p) || isPublicId(p, named, cfg))) return false
  if (named && SESSION_UUID.test(token) && SESSION_ID_NAME.test(before)) return false
  if (named && isCacheKey(token) && BARE_KEY.test(before)) return false // pi-redact: see BARE_KEY
  if (looksLikeName(token, named)) return false

  const h = entropy(token)

  // A bare hex run is a git SHA or a checksum far more often than it is a
  // key, so hex needs a name beside it before it is hidden.
  if (HEX_ONLY.test(token)) return named && token.length >= 24 && h >= cfg.contextMinEntropy

  // A short lowercase prefix and a long random body (imp_ and 40 hex): a
  // vendor key no rule names. A git SHA has no prefix, so it is not caught here.
  const prefixed = token.match(PREFIXED_KEY)
  if (prefixed && /[0-9]/.test(prefixed[1]!) && /[a-z]/.test(prefixed[1]!) && entropy(prefixed[1]!) >= cfg.contextMinEntropy) return true

  if (isMixed(token) && token.length >= cfg.minLength && h >= cfg.minEntropy) return true
  if (lettersLookRandom(token, named, h)) return true
  // Next to a key's name the bar is lower, but the token still has to look
  // like a key: letters and digits together, not a word.
  const alnum = /[0-9]/.test(token) && /[A-Za-z]/.test(token)
  return named && alnum && token.length >= 16 && h >= cfg.contextMinEntropy
}

// A slash-bearing base64 run, judged on the parts that are not words, so a
// path like `uploads/2026/10/12/Report2Final` stays a path.
// pi-redact: the macOS per-user temp dir (`/var/folders/1s/<random>/T/`).
// Its random segment is a path every tool prints, not a key.
const MAC_TEMP_DIR = /^\/*(?:private\/)?var\/folders\/[A-Za-z0-9_+-]{2}\/[A-Za-z0-9_+-]{8,64}\/[TCX](?:\/|$)/

function slashedSecret(run: string, named: boolean, cfg: Config): boolean {
  if (cfg.allow.has(run)) return false
  if (MAC_TEMP_DIR.test(run)) return false
  const body = run.replace(/=+$/, '').replace(/^\/+/, '')
  if (!body.includes('/') || !isMixed(body) || countsUp(body)) return false
  const parts = body.split('/').filter(Boolean)
  const isWord = (p: string): boolean => SLASH_WORD.test(p) || STRICT_CAMEL.test(p) || DIGITS_ONLY.test(p)
  const words = parts.filter(isWord).length
  if (words * 2 >= parts.length) return false
  if (!isMixed(parts.filter((p) => !isWord(p)).join(''))) return false
  const h = entropy(body)
  return (body.length >= 32 && h >= 4.3) || (named && body.length >= 16 && h >= 3.6)
}

// -------------------------------------------------------------- the passes

// pi-redact: the length of the start of a placeholder at the end of `value`
// (`...[REDACTED-SEC`), or 0. A pattern's length bound can cut a value inside
// a placeholder an earlier scrub put there; minted whole, the value would
// keep half a placeholder and restore to the placeholder text.
const TAG_HEADS = ['SECRET', 'EMAIL', 'IP', 'LITERAL'].map((k) => `[REDACTED-${k}-`)
export function cutTagLength(value: string): number {
  const at = value.lastIndexOf('[')
  if (at < 0 || value.length - at > 26) return 0
  const s = value.slice(at)
  for (const h of TAG_HEADS) {
    if (s.length <= h.length ? h.startsWith(s) : s.startsWith(h) && /^[0-9a-f]{0,8}$/.test(s.slice(h.length))) return s.length
  }
  return 0
}

// Mints `value` unless it is already a placeholder, allowed, or a stand-in.
function pairOut(cfg: Config, head: string, value: string, tail = ''): string {
  // pi-redact: a value cut inside a placeholder gives the cut part back to the text
  const cut = cutTagLength(value)
  if (cut) {
    const kept = value.slice(value.length - cut)
    return cut === value.length ? head + value + tail : pairOut(cfg, head, value.slice(0, -cut), kept + tail)
  }
  if (WHOLE_TAG.test(value) || cfg.allow.has(value) || isStandIn(value)) return head + value + tail
  return head + mintByKey(value) + tail // pi-redact: was mint('SECRET', value)
}

function parkOpaque(text: string): string {
  let out = text
  if (out.includes('"signature"')) out = out.replace(THINKING_SIG, (_m, head: string, sig: string) => head + park(sig))
  if (out.includes('redacted_thinking')) out = out.replace(REDACTED_THINKING, (_m, head: string, data: string) => head + park(data))
  if (out.includes('sha')) out = out.replace(SRI, (m) => park(m))
  return out
}

function scrubKeyBlocks(text: string, cfg: Config): string {
  let out = text
  if (out.includes('PRIVATE KEY')) out = out.replace(PRIVATE_KEY, (m) => (cfg.allow.has(m) ? m : mint('SECRET', m)))
  if (out.includes('Private-Lines:')) out = out.replace(PUTTY_PRIVATE, (_m, head: string, body: string) => head + mint('SECRET', body))
  return out
}

// pi-redact: tells a JWE header from a JWT header, so that five parts are
// taken as one token only for a JWE: a JWE header must name its content
// encryption (`"enc"`), and a JWT (JWS) header has no such field. Only the
// first 4096 bytes of the header are decoded, and the repeat is bounded.
const JWE_ENC = /"enc"\s{0,8}:/
function isJweHeader(header: string): boolean {
  return JWE_ENC.test(decodeBase64Head(header, 4096))
}

// Walks the dot-separated parts of a run: a part holding `eyJ` and the two
// parts after it are a JWT, when each is long enough.
function scrubJwtChain(chain: string, cfg: Config): string {
  if (!chain.includes('eyJ')) return chain
  const segs = chain.split('.')
  const out: string[] = []
  let k = 0
  while (k < segs.length) {
    const i = k + 2 < segs.length ? segs[k]!.indexOf('eyJ') : -1
    if (i >= 0 && segs[k]!.length - i >= 11 && segs[k + 1]!.length >= 8 && segs[k + 2]!.length >= 8) {
      // pi-redact: a JWE compact token with a key part (`alg: A256KW`,
      // RSA-OAEP): `<header>.<encrypted key>.<iv>.<ciphertext>.<tag>`. Its
      // first three parts were hidden as a JWT, and the auth tag stayed on
      // screen. When the header is a JWE header, the ciphertext and the tag
      // (or what is left of them in a cut token) belong to the same value.
      const parts = k + 3 < segs.length && isJweHeader(segs[k]!.slice(i)) ? Math.min(5, segs.length - k) : 3
      const jwt = `${segs[k]!.slice(i)}.${segs.slice(k + 1, k + parts).join('.')}` // pi-redact: was the three parts, written out
      out.push(segs[k]!.slice(0, i) + (cfg.allow.has(jwt) ? jwt : mint('SECRET', jwt)))
      k += parts // pi-redact: was `k += 3`
    } else if (k + 2 === segs.length && segs[k]!.startsWith('eyJ') && segs[k]!.length >= 11 && segs[k + 1]!.startsWith('eyJ') && segs[k + 1]!.length >= 8) {
      // pi-redact: a JWT cut after its payload (a truncated description).
      // Hidden as one value, so its header does not become a known value
      // that splits every later JWT with the same header.
      const head = `${segs[k]}.${segs[k + 1]}`
      out.push(cfg.allow.has(head) ? head : mint('SECRET', head))
      k += 2
    } else {
      out.push(segs[k]!)
      k += 1
    }
  }
  return out.join('.')
}

// `postgres://user:PASSWORD@host` in docs: the word itself stands in for one.
const URL_PASSWORD_WORD = /^(?:password|passwd|pass|pw|pwd|secret|<[^>]*>)$/i

function scrubUrls(text: string, cfg: Config): string {
  let out = text
  if (out.includes('://')) {
    out = out.replace(URL_PASSWORD, (m, head: string, password: string) =>
      WHOLE_TAG.test(password) || cfg.allow.has(password) || URL_PASSWORD_WORD.test(password) ? m : `${head}:${mint('SECRET', password)}@`,
    )
    out = out.replace(URL_USERINFO, (m, head: string, user: string) => {
      if (cfg.allow.has(user) || !/[0-9]/.test(user) || !/[A-Za-z]/.test(user) || looksLikeName(user, true)) return m
      return entropy(user) >= cfg.contextMinEntropy ? `${head}${mint('SECRET', user)}@` : m
    })
  }
  if (out.includes('=')) {
    out = out.replace(URL_PARAM, (m, head: string, value: string) => (urlParamSecret(value, cfg) ? head + mint('SECRET', value) : m))
  }
  return out
}

function urlParamSecret(raw: string, cfg: Config): boolean {
  if (cfg.allow.has(raw)) return false
  let v = raw
  try {
    v = decodeURIComponent(raw)
  } catch {
    // A broken escape: judge it as it stands.
  }
  if (cfg.allow.has(v) || v.length < 12) return false
  if ([/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length < 2) return false
  if (looksLikeName(v, true)) return false
  return entropy(v) >= cfg.contextMinEntropy
}

// pi-redact: hides the value after every `-u user:`, `-U user:`,
// `--user user:` and `--proxy-user user:` of a curl, wget, httpie, lftp or ftp
// command (#20), also on its continuation lines; see CLI_USERPASS. Each
// character of a command is read once, and a text with no value to hide is
// not copied.
function scrubUserPass(text: string, cfg: Config): string {
  let out = ''
  let done = 0
  CLI_USERPASS_CMD.lastIndex = 0
  while (CLI_USERPASS_CMD.test(text)) {
    let i = CLI_USERPASS_CMD.lastIndex
    for (; i < text.length; i++) {
      const c = text.charCodeAt(i)
      if (c === 124 || c === 59 || c === 38) break // `|`, `;`, `&`: the command ends
      // A backslash right before a line break (LF or CR LF): the command goes
      // on, on the next line. `i` moves to the LF, which may start a flag.
      let goesOn = false
      if (c === 92) {
        const next = text.charCodeAt(i + 1)
        if (next === 10) i += 1
        else if (next === 13 && text.charCodeAt(i + 2) === 10) i += 2
        else continue
        goesOn = true
      }
      if (text.charCodeAt(i + 1) === 45) {
        // A `-` is next: a flag with a value, when a blank or a line break is
        // here. A port alone (`-u host:8080`) is no password.
        CLI_USERPASS.lastIndex = i
        const flag = CLI_USERPASS.exec(text)
        if (flag !== null) {
          const v = flag[2]!
          if (!DIGITS_ONLY.test(v)) {
            out += text.slice(done, i) + pairOut(cfg, flag[1]!, v)
            done = CLI_USERPASS.lastIndex
          }
          // The command goes on after the value.
          i = CLI_USERPASS.lastIndex - 1
          continue
        }
      }
      if (c === 10 && !goesOn) break // a line break: the command ends
    }
    // The command names inside a command are not read again.
    CLI_USERPASS_CMD.lastIndex = i
  }
  return done === 0 ? text : out + text.slice(done)
}

function scrubCommandLines(text: string, cfg: Config): string {
  let out = text
  // pi-redact: storepass and keypass added, and the same two after `src` or
  // `dest`, or the keytool -importkeystore flags never reach CLI_FLAG.
  if (/-(?:pass|api|token|client|auth|access|(?:src|dest)?(?:storepass|keypass))/.test(out)) {
    out = out.replace(CLI_FLAG, (m, head: string, quote: string, v: string) => {
      if (/^[A-Z][A-Z0-9_]*$/.test(v) || /^[A-Za-z_]+=/.test(v) || /^[A-Za-z]+(?:[-_][A-Za-z]+)+$/.test(v)) return m
      // pi-redact: `--password only when`, `-keypass flag`: prose, see FLAG_PROSE.
      if (isFlagProse(head, quote, v)) return m
      return pairOut(cfg, head, v, quote)
    })
  }
  if (/\s-(?:u|U|-user|-proxy-user)\b/.test(out)) {
    // pi-redact: every flag of a command, also on its continuation lines;
    // see CLI_USERPASS.
    out = scrubUserPass(out, cfg)
  }
  // pi-redact: a match with no value is put back; see MYSQL_P.
  if (/mysql|mariadb/.test(out)) {
    out = out.replace(MYSQL_P, (m, cmd: string, flag?: string, v?: string) => (v === undefined ? m : pairOut(cfg, cmd + (flag ?? ''), v)))
  }
  // pi-redact: a MAC address alone on a line has the five fields of a .pgpass line.
  if (out.includes(':')) out = out.replace(PGPASS, (m, head: string, v: string) => (MAC.test(m) ? m : pairOut(cfg, head, v)))
  if (out.includes('password')) out = out.replace(NETRC, (_m, head: string, v: string) => pairOut(cfg, head, v))
  // pi-redact: a match with no value is put back; see MYSQL_P.
  if (out.includes('gh')) {
    out = out.replace(GH_SECRET, (m, cmd: string, flag?: string, _q?: string, v?: string) => (v === undefined ? m : pairOut(cfg, cmd + (flag ?? ''), v)))
  }
  if (CMD_PW_GATE.test(out)) {
    // pi-redact: a match with no value is a command that has no password
    // flag, and is put back as it was; see CMD_PW.
    for (const re of CMD_PW) {
      out = out.replace(re, (m, cmd: string, flag?: string, q?: string, v?: string) => (v === undefined ? m : pairOut(cfg, cmd + (flag ?? ''), v, q)))
    }
  }
  // pi-redact: ssh-keygen -N and -P, see SSH_KEYGEN.
  if (out.includes('ssh-keygen')) {
    out = out.replace(SSH_KEYGEN, (cmd) => cmd.replace(SSH_KEYGEN_PW, (_m, head: string, q: string, v: string) => pairOut(cfg, head, v, q)))
  }
  if (out.includes('pass:')) out = out.replace(OPENSSL_PASS, (_m, head: string, v: string) => pairOut(cfg, head, v))
  // pi-redact: a match with no value is put back; see MYSQL_P.
  if (out.includes('smbclient')) {
    out = out.replace(SMB_USER, (m, cmd: string, flag?: string, v?: string) => (v === undefined ? m : pairOut(cfg, cmd + (flag ?? ''), v)))
  }
  if (out.includes('htpasswd')) out = out.replace(HTPASSWD, (_m, head: string, q: string, v: string) => pairOut(cfg, head, v, q))
  if (/net[ \t]+user/i.test(out)) out = out.replace(NET_USER, (_m, head: string, q: string, v: string) => pairOut(cfg, head, v, q))
  if (out.includes('rabbitmqctl')) out = out.replace(RABBIT_USER, (_m, head: string, q: string, v: string) => pairOut(cfg, head, v, q))
  return out
}

// pi-redact: true when `text` holds `a` or `b` (#20, for speed only). Ten of
// the patterns in scrubAssignments() cannot match without one character or
// short word: a quote, a `,` or `;`, a `#` or `//`, `**` or `__`, `_PASS`, a
// `|` or `>`, an `=`. A text without it is not read for that pattern: there
// is nothing in it to find. On 8 MB of `password: x` lines those ten passes
// took about 0.45 s and found nothing.
const holds = (text: string, a: string, b: string): boolean => text.includes(a) || text.includes(b)

// pi-redact: judges a match of QUOTE_BARE (#20). `next` is the character
// after the match. The escapes before a closing quote go back outside the
// value. A value that does not run to the closing quote is taken only after
// `password=` (KV_HEAD); a `:` needs a blank after it (GLUED_COLON); a
// format, an interpolation or a pattern is kept (TEMPLATE_VALUE). The value
// of a `DB_PASS` key is not read as a count or a status, as in ENV_PASS.
function quoteBare(m: string, head: string, q: string, key: string, raw: string, next: string, value: (head: string, key: string, v: string, tail?: string) => string): string {
  const closed = next === q
  const v = closed ? raw.replace(TAIL_ESCAPES, '') : raw
  if (v.length < 3 || (!closed && !KV_HEAD.test(head)) || GLUED_COLON.test(head) || TEMPLATE_VALUE.test(v)) return m
  return value(head, ENV_PASS_KEY.test(key) ? '' : key, v, raw.slice(v.length))
}

function scrubAssignments(text: string, cfg: Config): string {
  let out = text
  // A value under a key that says it is public is left: a publishable key.
  const value = (head: string, key: string, v: string, tail = ''): string => {
    if (/public|publishable/i.test(key)) return head + v + tail
    if (PUBLIC_PREFIX.test(v) && !/secret|private/i.test(key) && isPublicId(v, false, cfg)) return head + v + tail
    if (shortKeyStatus(key, v)) return head + v + tail
    return pairOut(cfg, head, v, tail)
  }
  // A value whose name sits in a sibling field.
  const sibling = (head: string, name: string, v: string, tail = ''): string => {
    if (PW_NAME.test(name)) return value(head, name, v, tail)
    if (KEY_NAME.test(name) && !/public|publishable/i.test(name) && looksSecret(v, 'api_key=', cfg)) return head + mint('SECRET', v) + tail // pi-redact: was 'key=', which now reads as a bare key (BARE_KEY)
    return head + v + tail
  }
  if (/pass|secret|key|token|pw/i.test(out)) {
    // pi-redact: `if (holds(...))` or `if (out.includes(...))` before ten of
    // these passes, see holds(). STRONG_QUOTED needs a quote.
    if (holds(out, '"', "'")) out = out.replace(STRONG_QUOTED, (_m, head: string, _q: string, key: string, quote: string, v: string) => value(head + quote, key, v, quote))
    out = out.replace(APP_PASSWORD, (_m, head: string, v: string) => pairOut(cfg, head, v))
    out = out.replace(STRONG_LINE, (_m, head: string, key: string, v: string) => value(head, key, v))
    // pi-redact: a name before `,`, `;` or a closing bracket is code
    // (`{ user: u, password: pw }`), as `password: pw,` is on a line.
    if (holds(out, ',', ';')) out = out.replace(LIST_PASSWORD, (m, head: string, key: string, v: string, close: string, sep: string | undefined, offset: number, whole: string) =>
      (close || sep) && listCodeValue(head.charAt(0), v, offset, whole) ? m : value(head, key, v), // pi-redact: was a plain name alone, see listCodeValue
    )
    // pi-redact: three more places for the key (#20): the start of a line
    // with more text after the value, after a word, and right after a quote.
    // A plain name before the `,` is code, as in LIST_PASSWORD.
    if (holds(out, ',', ';')) out = out.replace(LINE_ITEM_PASSWORD, (m, head: string, key: string, v: string) =>
      /^[A-Za-z_$][\w$.]*$/.test(v) || PROSE_VALUE.test(v) ? m : value(head, key, v),
    )
    out = out.replace(WORD_PASSWORD, (m, head: string, key: string, v: string, offset: number, whole: string) =>
      PROSE_VALUE.test(v) || DECLARATION.test(whole.slice(Math.max(0, offset - 15), offset + 1)) ? m : value(head, key, v),
    )
    if (holds(out, '"', "'")) out = out.replace(INNER_QUOTED, (_m, head: string, _q: string, key: string, quote: string, v: string) => value(head + quote, key, v, quote))
    // pi-redact: two more places for the key (#20): right after a quote with
    // a bare value, and right after an opening brace. After a brace a name
    // is code (CODE_NAME), and so is the brace of a destructuring
    // (`const { password: plain, ...rest } = body`).
    if (holds(out, '"', "'")) out = out.replace(QUOTE_BARE, (m, head: string, q: string, key: string, v: string, offset: number, whole: string) => quoteBare(m, head, q, key, v, whole.charAt(offset + m.length), value))
    if (out.includes('{')) out = out.replace(BRACE_PASSWORD, (m, head: string, key: string, v: string, offset: number, whole: string) =>
      CODE_NAME.test(v) || DECLARATION.test(whole.slice(Math.max(0, offset - 16), offset).trimEnd()) ? m : value(head, key, v),
    )
    // pi-redact: two more places for the key (#20): before a comment, and
    // as a Markdown bold label. After a `:` a prose value is kept, as in the
    // forms above (PROSE_VALUE): `password: required # min 12 chars`. After
    // `=` there is no prose, and the value is judged as at the end of a line.
    if (holds(out, '#', '//')) out = out.replace(COMMENT_PASSWORD, (m, head: string, key: string, sep: string, v: string) =>
      sep === ':' && PROSE_VALUE.test(v) ? m : value(head, ENV_PASS_KEY.test(key) ? '' : key, v),
    )
    // pi-redact: the same key later on a line, before a comment (#20). What
    // is kept is what WORD_PASSWORD and LIST_PASSWORD keep at the end of a
    // line: a prose value, and after a word a declaration and a short name
    // with no prefix. After a `,` or `;` the line may be code, so a value
    // with an opening bracket (a call, an index, a type: `Optional[str]):`)
    // and a plain name before the bracket that closes the list are kept;
    // that bracket stays outside the placeholder. A value that starts with a
    // placeholder was taken by an earlier pass.
    if (holds(out, '#', '//')) out = out.replace(MID_COMMENT_PASSWORD, (m, head: string, list: string | undefined, key: string, v: string, offset: number, whole: string) => {
      if (PROSE_VALUE.test(v) || v.startsWith('[REDACTED-')) return m
      if (list === undefined) {
        if (BARE_SHORT_KEY.test(key) || DECLARATION.test(whole.slice(Math.max(0, offset - 56), offset).trimEnd())) return m
        return value(head, key, v)
      }
      if (/[(\[{]/.test(v)) return m
      const close = /[)}\]]{1,8}$/.exec(v.slice(3))?.[0] ?? ''
      const core = v.slice(0, v.length - close.length)
      return close && listCodeValue(whole.slice(0, offset).trimEnd().slice(-1), core, offset, whole) ? m : value(head, key, core, close) // pi-redact: see listCodeValue
    })
    // pi-redact: a word in `_` marks after a bold label (#20) is Markdown
    // italic, so it is prose too: `**Password:** _redacted_`.
    // pi-redact: a word in quotes after a bold label (#20) is judged the
    // same way, and the quotes stay around the placeholder.
    if (holds(out, '**', '__')) out = out.replace(BOLD_PASSWORD, (m, head: string, _mark: string, key: string, quote: string | undefined, quoted: string | undefined, bare: string | undefined) => {
      const v = quoted ?? bare!
      if (PROSE_VALUE.test(v) || PROSE_VALUE.test(v.replace(/^_{1,2}|_{1,2}$/g, ''))) return m
      if (quote) return value(head + quote, key, v, quote)
      const span = v.match(CODE_SPAN)
      return span ? value(head + '`', key, span[1]!, '`') : value(head, key, v)
    })
    if (out.includes('_PASS')) out = out.replace(ENV_PASS, (_m, head: string, _k: string, v: string) => value(head, '', v))
    if (holds(out, '|', '>')) out = out.replace(BLOCK_PASSWORD, (_m, head: string, v: string) => pairOut(cfg, head, v))
    if (out.includes('=')) out = out.replace(KV_PASSWORD, (_m, head: string, v: string) => pairOut(cfg, head, v))
    // pi-redact: `key=value` later on a line, before a comment (#20). The
    // value is judged as COMMENT_PASSWORD judges it after `=` at the start of
    // a line: no prose test, and digits under an upper-case `_PASS` key are a
    // password. After a word a short name with no prefix is kept
    // (`pass=10 # of 12`), as in MID_COMMENT_PASSWORD, and so is a value in
    // round brackets, the parameter of a Ruby setter
    // (`def secret=(value) # :nodoc:`). After a `,` or `;` the line may be
    // code (`f(a, secret=value)  # ...`, `def f(self, secret=None):  # ...`),
    // so a value with an opening bracket and a plain name, or fewer than
    // three characters, before the bracket that closes the list are kept;
    // that bracket stays outside the placeholder. This runs after
    // KV_PASSWORD, so what that took (`password=`, `passwd=`) is a
    // placeholder by now and stays as it is.
    if (out.includes('=') && holds(out, '#', '//')) out = out.replace(MID_COMMENT_ASSIGN, (m, head: string, list: string | undefined, key: string, v: string) => {
      if (v.startsWith('[REDACTED-')) return m
      const name = ENV_PASS_KEY.test(key) ? '' : key
      if (list === undefined) return BARE_SHORT_KEY.test(key) || /^\(.*\)$/.test(v) ? m : value(head, name, v)
      if (/[(\[{]/.test(v)) return m
      const close = /[)}\]]{1,8}[:,]?$/.exec(v)?.[0] ?? ''
      const core = v.slice(0, v.length - close.length)
      return close && (core.length < 3 || /^[A-Za-z_$][\w$.]*$/.test(core)) ? m : value(head, name, core, close)
    })
  }
  if (PW_SYMBOL.test(out)) {
    out = out.replace(QUOTED_VALUE, (m, q: string, v: string, offset: number, whole: string) => {
      if (!looksGenerated(v) || isStandIn(v) || cfg.allow.has(v)) return m
      // pi-redact: a key and the placeholder of its value (#20, QUOTE_BARE:
      // `'DB_PASS=[REDACTED-...]'`) were read above. The hex of a placeholder
      // made such a string look generated, and the key was hidden with it;
      // `'a&pwd=x'`, read by KV_PASSWORD, lost its key the same way.
      if (KEY_AND_TAG.test(v)) return m
      // A MIME boundary is random by design and public.
      if (/boundary=$/i.test(whole.slice(Math.max(0, offset - 9), offset))) return m
      return q + mint('SECRET', v) + q
    })
  }
  if (/password|identified/i.test(out)) out = out.replace(SQL_PASSWORD, (_m, head: string, v: string) => pairOut(cfg, head + "'", v, "'"))
  if (out.includes('variable')) out = out.replace(HCL_DEFAULT, (_m, head: string, v: string) => pairOut(cfg, head, v, '"'))
  if (out.includes('"value"')) {
    out = out.replace(JSON_NAME_VALUE, (_m, head: string, name: string, v: string) => sibling(head, name, v, '"'))
    out = out.replace(JSON_VALUE_NAME, (_m, head: string, v: string, tail: string, name: string) => sibling(head, name, v, tail))
    out = out.replace(TF_OUTPUT, (_m, head: string, name: string, v: string) => (PW_NAME.test(name) ? value(head, name, v, '"') : _m))
  }
  if (/"random_(?:password|string)"/.test(out)) {
    out = out.replace(TF_RESULT, (m, head: string, v: string) => (WHOLE_TAG.test(v) || cfg.allow.has(v) ? m : `${head}${mint('SECRET', v)}"`))
  }
  if (/-[ \t]+name:/.test(out)) {
    out = out.replace(YAML_NAME_VALUE, (_m, indent: string, head: string, name: string, q: string, v: string) => sibling(indent + head, name, v, q))
  }
  if (/INSERT[ \t]+INTO/i.test(out)) out = scrubSqlInserts(out, cfg)
  return out
}

// The VALUES rows after an INSERT whose columns name a key or a password:
// the value in that column is hidden. Bounded to 100 rows and 20,000
// characters per INSERT. Quoted values only; a number is never a key.
function scrubSqlInserts(text: string, cfg: Config): string {
  const ranges: [number, number, boolean][] = [] // pi-redact: third item, true under a password column
  for (const m of text.matchAll(SQL_INSERT)) {
    const names = m[1]!.split(',').map((c) => c.trim().replace(/^[`"[]|[`"\]]$/g, ''))
    const kinds = names.map((n) => (PW_NAME.test(n) ? 'pw' : KEY_NAME.test(n) && !/(?:^|_)id$|public/i.test(n) ? 'key' : ''))
    if (!kinds.some(Boolean)) continue
    const limit = Math.min(text.length, m.index! + m[0].length + 20_000)
    let i = m.index! + m[0].length
    const skipSpace = (): void => {
      while (i < limit && /\s/.test(text[i]!)) i++
    }
    for (let row = 0; row < 100 && text[i] === '('; row++) {
      i++
      for (let col = 0; i < limit && text[i] !== ')'; col++) {
        skipSpace()
        if (text[i] === "'") {
          const from = ++i
          while (i < limit && !(text[i] === "'" && text[i + 1] !== "'")) i += text[i] === "'" ? 2 : 1
          const v = text.slice(from, i)
          i++
          const kind = kinds[col]
          // pi-redact: 'api_key=' was 'key=', which now reads as a bare key (BARE_KEY).
          if (kind && v.length >= 3 && !cfg.allow.has(v) && (kind === 'pw' ? !isStandIn(v) : looksSecret(v, 'api_key=', cfg))) ranges.push([from, from + v.length, kind === 'pw'])
        } else {
          while (i < limit && text[i] !== ',' && text[i] !== ')') i++
        }
        skipSpace()
        if (text[i] === ',') i++
        else break
      }
      if (text[i] !== ')') break
      i++
      skipSpace()
      if (text[i] !== ',') break
      i++
      skipSpace()
    }
  }
  if (ranges.length === 0) return text
  const parts: string[] = []
  let last = 0
  for (const [from, to, pw] of ranges) {
    if (from < last) continue
    parts.push(text.slice(last, from), pw ? mintByKey(text.slice(from, to)) : mint('SECRET', text.slice(from, to)))
    last = to
  }
  parts.push(text.slice(last))
  return parts.join('')
}

function cookieSecret(raw: string, cfg: Config): boolean {
  if (cfg.allow.has(raw) || raw.includes('[REDACTED-')) return false
  const m = raw.match(COOKIE_VALUE)
  if (!m) return false
  const body = m[1]!
  if (looksLikeName(body, true)) return false
  return /[0-9]/.test(body) && /[A-Za-z]/.test(body) && entropy(body) >= cfg.contextMinEntropy
}

function scrubCookies(text: string, cfg: Config): string {
  let out = text
  if (/cookie|-b\s/i.test(out)) {
    out = out.replace(COOKIE, (_m, head: string, header: string) =>
      head +
      header.replace(COOKIE_PAIR, (pair, sep: string, name: string, v: string) =>
        !COOKIE_ATTR.test(name) && cookieSecret(v, cfg) ? sep + name + mint('SECRET', v) : pair,
      ),
    )
  }
  if (out.includes('\t')) out = out.replace(COOKIES_TXT, (m, head: string, v: string) => (cookieSecret(v, cfg) ? head + mint('SECRET', v) : m))
  if (out.includes('"value"')) out = out.replace(HAR_COOKIE, (m, head: string, v: string) => (cookieSecret(v, cfg) ? `${head}${mint('SECRET', v)}"` : m))
  return out
}

function scrubAuthBlobs(text: string, cfg: Config): string {
  let out = text
  if (/asic|"auth"|'auth'/.test(out)) {
    out = out.replace(BASIC_AUTH, (m, head: string, v: string) => {
      if (v.length % 4 !== 0 || cfg.allow.has(v)) return m
      return /^[\x21-\x7e]+:[\x20-\x7e]+$/.test(decodeBase64Head(v)) ? head + mint('SECRET', v) : m
    })
  }
  if (out.includes('.')) {
    out = out.replace(BOOTSTRAP, (m, id: string, secret: string, offset: number, whole: string) => {
      if (!/[0-9]/.test(secret) || !/[a-z]/.test(secret) || countsUp(secret)) return m
      return NAMED.test(whole.slice(Math.max(0, offset - 64), offset)) ? `${id}.${mint('SECRET', secret)}` : m
    })
  }
  return out
}

// The decoded start of a base64 text is text, not media: almost no control
// bytes. An image or random bytes fail this at once, and a PDF or a zip
// (docx, xlsx) is known by its first bytes, so the full decode below only
// runs on encoded text.
function decodesToText(b64: string): boolean {
  const head = decodeBase64Head(b64, 512)
  if (head.length < 8 || head.startsWith('%PDF') || head.startsWith('PK\x03\x04')) return false
  let control = 0
  for (let i = 0; i < head.length; i++) {
    const c = head.charCodeAt(i)
    if ((c < 32 && c !== 9 && c !== 10 && c !== 13) || c === 127) control++
  }
  return control * 50 <= head.length
}

const firstHit = (re: RegExp, text: string): RegExpExecArray | null => {
  re.lastIndex = 0
  const m = re.exec(text)
  re.lastIndex = 0
  return m
}

// Decoded text that holds a secret by the hard rules: a vendor shape, a
// private key, a credentials file, a password-like key with a real value,
// or a URL password. These need no entropy, so they stay quiet on mail.
function decodedHoldsSecret(d: string): boolean {
  if (BLOB_INNER.test(d) || d.includes('PRIVATE KEY')) return true
  for (const { hint, re } of VENDOR) {
    if (typeof hint === 'string' ? !d.includes(hint) : !hint.test(d)) continue
    if (firstHit(re, d)) return true
  }
  if (/pass|secret|key|token/i.test(d)) {
    for (const m of d.matchAll(STRONG_LINE)) if (!isStandIn(m[3]!) && !WHOLE_TAG.test(m[3]!) && !shortKeyStatus(m[2]!, m[3]!)) return true
    for (const m of d.matchAll(STRONG_QUOTED)) if (!isStandIn(m[5]!) && !WHOLE_TAG.test(m[5]!) && !shortKeyStatus(m[3]!, m[5]!)) return true
  }
  if (d.includes('://')) for (const m of d.matchAll(URL_PASSWORD)) if (!URL_PASSWORD_WORD.test(m[2]!)) return true
  return false
}

// A base64 text that decodes to text holding a secret. Up to 1 MB of it is
// decoded; the model could decode it as easily.
function base64HoldsSecret(b64: string): boolean {
  if (!decodesToText(b64)) return false
  return decodedHoldsSecret(decodeBase64Head(b64, 1 << 20))
}

// Data URIs are parked whole. A blob is hidden as ONE placeholder when a key
// name stands in front of it, or it decodes to text that holds a key or a
// credentials file; otherwise it is parked, never shredded into thousands.
function parkMedia(text: string, cfg: Config): string {
  let out = text
  if (out.includes(';base64,')) out = out.replace(DATA_URI, (m) => park(m))
  if (/Content-Transfer-Encoding/i.test(out)) out = mintMimeSecrets(out, cfg)
  out = out.replace(BLOB, (m, offset: number, whole: string) => {
    if (cfg.allow.has(m)) return m
    if (m.includes('\n') && !evenlyWrapped(m)) return m
    // The text before it on the same line, at most 120 characters.
    const near = whole.slice(Math.max(0, offset - 120), offset)
    const before = near.slice(near.lastIndexOf('\n') + 1)
    if (BLOB_NAME.test(before) || BLOB_INNER.test(decodeBase64Head(m)) || base64HoldsSecret(m)) return mint('SECRET', m)
    return park(m)
  })
  return out
}

// A base64 MIME body of any type (a text part, an attachment) that decodes
// to a secret is hidden whole. The width test of a blob does not apply, so
// a narrow attachment is caught too.
function mintMimeSecrets(text: string, cfg: Config): string {
  const ranges: [number, number][] = []
  for (const body of mimeBodies(text)) {
    const b64 = text.slice(body.start, body.end).split(/\r?\n/).map(stripPfx).join('')
    if (base64HoldsSecret(b64)) ranges.push([body.start, body.end])
  }
  if (ranges.length === 0) return text
  const parts: string[] = []
  let last = 0
  for (const [from, to] of ranges) {
    const raw = text.slice(from, to)
    parts.push(text.slice(last, from), cfg.allow.has(raw) ? raw : mint('SECRET', raw))
    last = to
  }
  parts.push(text.slice(last))
  return parts.join('')
}

// Wrapped base64 (PEM, MIME, `base64` output) has one line width, 60 or
// more, on every line but the last. A list of keys one per line is not
// excused as a blob unless it looks exactly like that.
function evenlyWrapped(blob: string): boolean {
  const lines = blob.split(/\r?\n/).filter((l) => l.length > 0)
  if (lines.length < 3) return false
  const width = lines[0]!.length
  if (width < 60) return false
  for (let i = 0; i < lines.length - 1; i++) if (lines[i]!.length !== width) return false
  return lines[lines.length - 1]!.length <= width
}

function lineAt(text: string, start: number): [string, number] {
  const nl = text.indexOf('\n', start)
  const end = nl < 0 ? text.length : nl
  return [text.slice(start, end).replace(/\r$/, ''), end]
}

const stripPfx = (line: string): string => line.replace(PFX_RE, '')

type MimeBody = { start: number; end: number; lines: [number, number][]; text: boolean }

// The base64 body of every MIME part, found from its
// Content-Transfer-Encoding header, with or without a line prefix. Each line
// is a [start, end] range; a last short line counts only when a blank line
// or a boundary follows it.
function mimeBodies(text: string): MimeBody[] {
  const found: MimeBody[] = []
  if (!/Content-Transfer-Encoding/i.test(text)) return found
  for (const m of text.matchAll(CTE)) {
    const at = m.index!
    // The header block ends at the next blank line; a part's headers are
    // short, so a block that runs on for 20 lines is not a MIME part.
    let pos = text.indexOf('\n', at) + 1
    let bodyStart = -1
    for (let n = 0; pos > 0 && pos < text.length && n < 20; n++) {
      const [line, end] = lineAt(text, pos)
      if (stripPfx(line) === '') {
        bodyStart = end + 1
        break
      }
      pos = end + 1
    }
    if (bodyStart < 0) continue
    // It starts after a blank line or a `--boundary` line.
    let start = text.lastIndexOf('\n', at - 1) + 1
    for (let n = 0; start > 0 && n < 20; n++) {
      const prev = text.lastIndexOf('\n', start - 2) + 1
      const line = stripPfx(text.slice(prev, start - 1).replace(/\r$/, ''))
      if (line === '' || line.startsWith('--')) break
      start = prev
    }
    const type = text.slice(start, bodyStart).match(CONTENT_TYPE)
    const isText = !type || /^(?:text|message|multipart)\//i.test(type[1]!)
    const lines: [number, number][] = []
    let width = 0
    for (let p = bodyStart; p < text.length; ) {
      const [line, end] = lineAt(text, p)
      const body = stripPfx(line)
      if (!/^[A-Za-z0-9+/]+={0,2}$/.test(body)) break
      if (width === 0) {
        width = body.length
        if (width < 40) break
      }
      if (body.length === width && !body.endsWith('=')) {
        lines.push([p, end])
        p = end + 1
        continue
      }
      const next = end < text.length ? stripPfx(lineAt(text, end + 1)[0]) : ''
      if (next === '' || next.startsWith('--')) lines.push([p, end])
      break
    }
    if (lines.length > 0) found.push({ start: lines[0]![0], end: lines[lines.length - 1]![1], lines, text: isText })
  }
  return found
}

// The body lines of a non-text base64 MIME part (an attachment) are skipped
// by the token scan. A body that held a secret was already hidden whole.
function mimeBodySpans(text: string, spans: Spans): void {
  for (const body of mimeBodies(text)) if (!body.text) for (const [from, to] of body.lines) spans.add(from, to)
}

// Mail transport headers (DKIM, ARC, Message-ID, Received ...) inside a real
// header block, encoded-word subjects, and multipart boundaries. These are
// soft: a token after `token=` inside one is still judged.
function mailSpans(text: string, spans: Spans, boundaries: Set<string>): void {
  if (/(?:Signature|Seal|Message-I[Dd]|References|Received|Feedback-ID|X-SG-|X-MSFBL|X-Gm-|X-Google-)/.test(text)) {
    for (const m of text.matchAll(MAIL_HEADER)) {
      const at = m.index!
      const end = at + m[0].length
      const prevStart = text.lastIndexOf('\n', at - 2) + 1
      const prev = at > 0 ? text.slice(prevStart, at - 1).replace(/\r$/, '') : ''
      const next = end < text.length ? lineAt(text, end + 1)[0] : ''
      const inBlock = HEADER_LINE.test(prev) || /^[ \t]/.test(stripPfx(prev)) || HEADER_LINE.test(next)
      if (inBlock) spans.add(at, end, true)
    }
  }
  if (text.includes('=?')) for (const m of text.matchAll(ENCODED_WORD)) spans.add(m.index!, m.index! + m[0].length, true)
  if (/multipart\//i.test(text)) for (const m of text.matchAll(BOUNDARY)) boundaries.add(m[1]!.replace(/^-+|[-=]+$/g, ''))
}

function protectedSpans(text: string, boundaries: Set<string>): Spans {
  const spans = new Spans()
  mimeBodySpans(text, spans)
  mailSpans(text, spans, boundaries)
  if (text.includes('fonts.gstatic.com')) for (const m of text.matchAll(PUBLIC_URL)) spans.add(m.index!, m.index! + m[0].length)
  // The Cloudflare Web Analytics beacon token is public, on every page.
  if (text.includes('data-cf-beacon')) for (const m of text.matchAll(CF_BEACON)) spans.add(m.index!, m.index! + m[0].length)
  return spans.seal()
}

const CF_BEACON = /data-cf-beacon=(?:3D)?'[^'<>]{0,800}'/g
// A content-hashed asset name: words, then a hex hash, then a file type.
const ASSET_EXT = /^\.(?:png|jpe?g|gif|webp|avif|svg|ico|mp3|mp4|m4a|wav|webm|mov|js|mjs|cjs|css|map|woff2?|ttf|otf)(?![A-Za-z0-9])/i
const HASHED_ASSET = /^[a-z][a-z0-9]*(?:[-_][a-z0-9]+)*[-_][0-9a-f]{8,64}$/

// A hashed class name in a <style> block: `.rio-card-header-<hash> {`. It
// has to be kebab case with two lowercase words before the hash, so a key
// built from words and `_` (`acme_live_<random>`) is still judged there.
const CSS_HASHED = /^[a-z]{2,}(?:-[a-z]{2,})+-[A-Za-z0-9]{6,}$/

function cssClass(token: string, offset: number, whole: string, after: string): boolean {
  if (!CSS_HASHED.test(token) || !/^[ \t]*(?:\{|,|\.[A-Za-z])/.test(after)) return false
  if (!/[{},\n]\.$/.test(whole.slice(Math.max(0, offset - 64), offset))) return false
  return whole.lastIndexOf('<style', offset) > whole.lastIndexOf('</style', offset)
}

function scrubTokens(text: string, cfg: Config): string {
  const boundaries = new Set<string>()
  const spans = protectedSpans(text, boundaries)
  const beforeAt = (whole: string, offset: number): string => whole.slice(Math.max(0, offset - 64), offset)
  const isBoundary = (t: string): boolean => {
    const core = t.replace(/^-+|[-=]+$/g, '')
    for (const b of boundaries) if (core.length >= 8 && b.includes(core)) return true
    return false
  }
  const judge = (token: string, offset: number, whole: string): string => {
    const span = spans.at(offset)
    if (span === 'hard') return token
    const after = whole.slice(offset + token.length, offset + token.length + 8)
    if (ASSET_EXT.test(after) && HASHED_ASSET.test(token) && !NAMED.test(beforeAt(whole, offset))) return token
    if (cssClass(token, offset, whole, after)) return token
    if (span === 'soft' || (boundaries.size > 0 && isBoundary(token))) {
      if (!NAMED.test(beforeAt(whole, offset))) return token
    }
    return looksSecret(token, beforeAt(whole, offset), cfg) ? mint('SECRET', token) : token
  }
  return text.replace(SCAN, (m: string, slashed: string | undefined, offset: number, whole: string) => {
    if (slashed === undefined) return judge(m, offset, whole)
    if (m.includes('/')) {
      const span = spans.at(offset)
      const named = NAMED.test(beforeAt(whole, offset))
      if (span !== 'hard' && (span !== 'soft' || named) && slashedSecret(m, named, cfg)) return mint('SECRET', m)
    }
    return m.replace(CANDIDATE, (t: string, o: number) => judge(t, offset + o, whole))
  })
}

export function scrubSecrets(text: string, cfg: Config): string {
  if (text.length < 8) return text
  // A whole value that is base64 (or base64url) of text holding a secret.
  if (text.length >= 256 && BASE64_VALUE.test(text) && !cfg.allow.has(text) && base64HoldsSecret(text)) return mint('SECRET', text)
  const outer = parked
  const outerLocal = local
  parked = startParking(text)
  local = new Set()
  try {
    // pi-redact: JWTs first. A known value inside one (the standard HS256
    // header) would otherwise be hidden on its own and cut the JWT into
    // several placeholders, with short pieces left in the clear.
    // pi-redact: a JWE with an empty key part before that, whole, for the
    // same reason: its header is the same in every token of one issuer.
    // pi-redact: a JWE with an empty ciphertext before both, whole. Two
    // dots are common in other text (`a..b.c..d`, a git range), so the
    // header must be a JWE header: it names an `enc`.
    const dots = text.includes('eyJ') && text.includes('..')
    const bare = dots ? text.replace(JWE_NO_TEXT, (m) => (cfg.allow.has(m) || !isJweHeader(m.slice(0, m.indexOf('.'))) ? m : mint('SECRET', m))) : text
    // pi-redact: JWE_DIRECT reads the header too, as JWE_NO_TEXT does. A git
    // range from a name that starts with `eyJ` to a dotted name has the same
    // layout (`git log eyJsonParser..release-2026.1.candidate`) and was
    // hidden as a JWE. Its left side is a branch name, not a JWE header.
    const jwe = dots ? bare.replace(JWE_DIRECT, (m) => (cfg.allow.has(m) || !isJweHeader(m.slice(0, m.indexOf('.'))) ? m : mint('SECRET', m))) : bare // pi-redact: reads `bare`, was `text`
    let out = jwe.includes('eyJ') ? jwe.replace(DOTTED, (m) => scrubJwtChain(m, cfg)) : jwe // pi-redact: reads `jwe`, was `text`
    out = rehideKnown(out)
    out = parkOpaque(out)
    out = scrubKeyBlocks(out, cfg)
    out = scrubVendors(out, cfg)
    out = scrubUrls(out, cfg)
    out = scrubCommandLines(out, cfg)
    out = scrubAssignments(out, cfg)
    out = scrubCookies(out, cfg)
    out = scrubAuthBlobs(out, cfg)
    out = parkMedia(out, cfg)
    out = scrubTokens(out, cfg)
    // A value hidden at one spot in this text is hidden at its other spots
    // too: a HAR repeats each query parameter in `url` and `queryString`.
    if (local.size > 0) out = rehideLocal(out, local)
    return unpark(out)
  } finally {
    parked = outer
    local = outerLocal
  }
}

// --------------------------------------------------------------- PII tests

// The local part may not start in the middle of a run: without that the
// scan restarts at every character of a long run and goes quadratic.
const EMAIL = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}/g

// Addresses that only ever stand in for a real one: form placeholders, docs
// and test fixtures. Hiding them is noise.
// pi-redact: mail.com and email.com are real mail providers, so they are
// no longer on this list.
const EXAMPLE_DOMAIN =
  /@(?:example\.(?:com|org|net)|examples?\.[a-z]+|test|invalid|localhost|acme\.com|(?:your)?domain\.com|company\.com|foo\.com|bar\.com|sample\.com|placeholder\.[a-z]+)$/i
// pi-redact: the bare word only. With a free suffix after it, a real address
// that starts with one of these (john.whitfield@, bobby@) passed as an example.
const EXAMPLE_LOCAL =
  /^(?:you|your|user|username|name|email|someone|test|example|placeholder|first\.last|jane|john|alice|bob|teammate|colleague|member|admin)@/i

function allowedEmail(address: string, cfg: Config): boolean {
  const low = address.toLowerCase()
  if (low.endsWith('@users.noreply.github.com')) return true
  if (low.startsWith('noreply@') || low.startsWith('no-reply@')) return true
  if (EXAMPLE_DOMAIN.test(low) || EXAMPLE_LOCAL.test(low)) return true
  return cfg.allowEmails.some((a) => {
    const rule = a.toLowerCase().trim()
    return rule.startsWith('@') ? low.endsWith(rule) : low === rule
  })
}

const OCTET = '(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])'
const IPV4 = new RegExp('(?<![0-9.])(?:' + OCTET + '\\.){3}' + OCTET + '(?![0-9.])', 'g')
const IPV6 = /(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}:){4,7}[0-9A-Fa-f]{1,4}(?![0-9A-Za-z:])/g
// pi-redact: the compressed form, one `::` with up to seven groups around it
// (`2606:4700:4700::1111`, `fe80::1`). IPV6 above only takes the full form.
// It may not touch a letter, a digit or a colon, so `std::vector` and
// `a::b::c` never match, and it stops short of a dotted IPv4 tail, which
// IPV4 handles.
const IPV6_SHORT =
  /(?<![0-9A-Za-z:])(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?::(?:[0-9A-Fa-f]{1,4}(?::[0-9A-Fa-f]{1,4}){0,6})?(?![0-9A-Za-z:]|\.[0-9])/g

// pi-redact: a `::` run is also a slice (`a[1::2]`), a cast (`1::int`), a
// list (`1::[]`) or a scope (`ace::bad`). An address has a digit and at most
// seven groups; with fewer than three groups it must open with a four-digit
// group (`fe80::1`, `2600::`), as global, link-local, unique-local and
// multicast addresses do, or be `::1`.
function isShortV6(address: string): boolean {
  if (address === '::1') return true
  const groups = address.split(':').filter(Boolean)
  if (groups.length === 0 || groups.length > 7 || !/[0-9]/.test(address)) return false
  return groups.length >= 3 || /^[0-9A-Fa-f]{4}:/.test(address)
}

function isPrivateV4(ip: string): boolean {
  const parts = ip.split('.').map(Number)
  if (parts[0] === 10 || parts[0] === 127 || parts[0] === 0) return true
  if (parts[0] === 172 && parts[1]! >= 16 && parts[1]! <= 31) return true
  if (parts[0] === 192 && parts[1] === 168) return true
  if (parts[0] === 169 && parts[1] === 254) return true
  if (parts[0] === 100 && parts[1]! >= 64 && parts[1]! <= 127) return true
  if (parts[0]! >= 224) return true
  if (parts[0] === 198 && (parts[1] === 18 || parts[1] === 19)) return true
  if (parts[0] === 192 && parts[1] === 0 && parts[2] === 2) return true
  if (parts[0] === 198 && parts[1] === 51 && parts[2] === 100) return true
  if (parts[0] === 203 && parts[1] === 0 && parts[2] === 113) return true
  return false
}

export function scrubPii(text: string, cfg: Config): string {
  let out = text
  if (cfg.emails && out.includes('@')) {
    out = out.replace(EMAIL, address => (allowedEmail(address, cfg) || cfg.allow.has(address) ? address : mint('EMAIL', address)))
  }
  out = out.replace(IPV4, address => {
    if (cfg.allow.has(address) || (!cfg.privateIps && isPrivateV4(address))) return address
    return mint('IP', address)
  })
  out = out.replace(IPV6, address => { // pi-redact: was `return out.replace(...)`
    if (cfg.allow.has(address)) return address
    if (MAC.test(address)) return address // pi-redact: a full IPv6 address has eight groups
    const lower = address.toLowerCase()
    if (!cfg.privateIps && (lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd'))) return address
    return mint('IP', address)
  })
  // pi-redact: compressed IPv6, under the same private-address rule; the
  // loopback `::1` counts as private, as 127.0.0.1 does.
  if (!out.includes('::')) return out
  return out.replace(IPV6_SHORT, address => {
    if (!isShortV6(address) || cfg.allow.has(address)) return address
    const lower = address.toLowerCase()
    if (!cfg.privateIps && (lower === '::1' || lower.startsWith('fe80:') || lower.startsWith('fc') || lower.startsWith('fd'))) return address
    return mint('IP', address)
  })
}

// ------------------------------------------------------------- the walkers

// A string under one of these keys is media (an image, a file body) when it
// is one long base64 run; then it is passed through untouched. Anything else
// under the same key is text and is scanned, and so is a run that decodes to
// text holding a secret (a Gmail API `body.data`): scrubSecrets then hides it
// whole.
const MEDIA_KEYS = new Set(['data', 'base64', 'b64_json', 'imageData', 'thumbnail', 'blob'])
const BASE64_VALUE = /^[A-Za-z0-9+/_-]{256}[A-Za-z0-9+/_-]*={0,2}$/
const MAX_DEPTH = 64

// Set when the walk met a part it could not rewrite: deeper than MAX_DEPTH,
// or an object that is not plain data. A hook that finds a secret elsewhere
// in the same result then withholds it rather than hand the part on raw.
export type WalkState = { incomplete: boolean }

export function walk(value: unknown, fn: (s: string) => string, st: WalkState = { incomplete: false }, depth = 0, key = ''): unknown {
  if (typeof value === 'string') return MEDIA_KEYS.has(key) && BASE64_VALUE.test(value) && !base64HoldsSecret(value) ? value : fn(value)
  if (value === null || typeof value !== 'object') return value
  if (ArrayBuffer.isView(value) || value instanceof ArrayBuffer) return value
  if (depth >= MAX_DEPTH) {
    st.incomplete = true
    return value
  }
  // Array items inherit the key, so `data: [<base64>, ...]` stays media.
  if (Array.isArray(value)) return value.map((v) => walk(v, fn, st, depth + 1, key))
  const proto = Object.getPrototypeOf(value)
  if (proto !== Object.prototype && proto !== null) {
    st.incomplete = true
    return value
  }
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) out[k] = walk(v, fn, st, depth + 1, k)
  return out
}

// ------------------------------------------------------------------ config

function bool(v: unknown, fallback: boolean): boolean {
  if (typeof v === 'boolean') return v
  if (v === 'true') return true
  if (v === 'false') return false
  return fallback
}

function num(v: unknown, fallback: number): number {
  const n = Number(v)
  return v !== '' && v !== null && v !== undefined && Number.isFinite(n) ? n : fallback
}

function strings(v: unknown): string[] {
  if (Array.isArray(v)) return v.map(String)
  if (typeof v === 'string' && v.trim()) return v.split(',').map((s) => s.trim()).filter(Boolean)
  return []
}

export function makeConfig(options: Record<string, unknown>): Config {
  const tools = options.restoreTools === undefined ? DEFAULT_RESTORE_TOOLS : options.restoreTools
  return {
    secrets: bool(options.secrets, true),
    pii: bool(options.pii, false),
    emails: bool(options.hideEmails, true),
    privateIps: bool(options.redactPrivateIps, false),
    restore: bool(options.restoreInToolInputs, true),
    restoreTools: new Set(strings(tools)),
    notify: bool(options.notify, true),
    minEntropy: num(options.minEntropy, 3.6),
    minLength: Math.max(8, num(options.minLength, 24)),
    contextMinEntropy: num(options.contextMinEntropy, 3.0),
    allow: new Set(strings(options.allow)),
    allowEmails: strings(options.allowEmails),
    allowPrefix: strings(options.allowPrefixes),
    denyPrefix: strings(options.denyPrefixes),
  }
}
