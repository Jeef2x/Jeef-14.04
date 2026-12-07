/**
 * hx_kevent.js  —  PhantomHEN 14.04  bridge module
 *
 * Required by sp_hx_krw.js:
 *   import { hxBridge } from "./hx_kevent.js";
 *
 * Context handshake:
 *   Before importing sp_hx_krw.js, the caller MUST write to window.__phantomCtx:
 *   {
 *     p:          window.p  (int64-based WebKit read/write primitive),
 *     kbase:      {low, hi}  kernel text base (from afterglow-g.js STATE.base),
 *     callAddr:   function(target, args) → {lo, hi, i32},
 *     stubAddr:   Map<number, int64>  syscall number → libkernel stub addr,
 *     bufAddr:    function(ArrayBuffer) → int64  userland buffer address,
 *     keepAlive:  Array  (push objects here to prevent GC),
 *     say:        function(string)  log callback (optional),
 *   }
 *
 * hxBridge() is called at sp_hx_krw.js module evaluation time (top-level const).
 * kbase and p are read lazily (on first use) so the context can be populated after
 * the module is imported but before any sp_hx_krw.js exports are called.
 */

import { HX1400_TABLES } from "./sp_hx_tables.js";
import { int64 }         from "./int64.js";

/* ── BigInt ↔ int64 conversion ──────────────────────────────────────────── */

function toBig(q) {
  return (BigInt(q.low >>> 0) | (BigInt(q.hi >>> 0) << 32n));
}

function toI64(n) {
  return new int64(
    Number(n & 0xFFFFFFFFn) >>> 0,
    Number((n >> 32n) & 0xFFFFFFFFn) >>> 0,
  );
}

/* ── Lazy context accessor ───────────────────────────────────────────────── */

function ctx() {
  const c = window.__phantomCtx;
  if (!c) throw new Error("hxBridge: window.__phantomCtx not set");
  return c;
}

/* ── Lazy kernel-base cache ─────────────────────────────────────────────── */

let _kbaseBig = null;
function kbaseBig() {
  if (_kbaseBig !== null) return _kbaseBig;
  const c = ctx();
  if (!c.kbase) throw new Error("hxBridge: kbase not ready yet (stage-1 hasn't run)");
  _kbaseBig = toBig(c.kbase);
  return _kbaseBig;
}

/* ── Syscall number table (what sp_hx_krw.js actually uses) ─────────────── */

const SYS = {
  close:     6,
  open:      5,
  read:      3,
  mmap:    477,
  mprotect:  74,
  pipe:      42,
  dup:       41,
  kqueue:   362,
  kevent:   363,
  getuid:    24,
  getpid:    20,
};

/* ── BigInt-native memory primitive wrapper ─────────────────────────────── */

function makePWrap() {
  function a(x) { return (typeof x === 'bigint') ? toI64(x) : x; }

  return {
    read8:  (addr)       => toBig(ctx().p.read8(a(addr))),
    write8: (addr, val)  => ctx().p.write8(a(addr), a(val)),
    read4:  (addr)       => ctx().p.read4(a(addr)) >>> 0,
    write4: (addr, val)  => ctx().p.write4(a(addr), (typeof val === 'bigint') ? Number(val & 0xFFFFFFFFn) : (val >>> 0)),
    read2:  (addr)       => ctx().p.read2(a(addr)) & 0xFFFF,
    write2: (addr, val)  => ctx().p.write2(a(addr), (typeof val === 'bigint') ? Number(val & 0xFFFFn)     : (val & 0xFFFF)),
    read1:  (addr)       => ctx().p.read1(a(addr)) & 0xFF,
    write1: (addr, val)  => ctx().p.write1(a(addr), (typeof val === 'bigint') ? Number(val & 0xFFn)       : (val & 0xFF)),
  };
}

/* ── Syscall bridge ──────────────────────────────────────────────────────── */

function scn(name, ...args) {
  const c = ctx();
  const num = SYS[name];
  if (num === undefined) throw new Error("hxBridge scn: unknown syscall '" + name + "'");
  const stub = c.stubAddr.get(num);
  if (!stub) throw new Error("hxBridge scn: no libkernel stub for syscall " + num + " (" + name + ")");
  /* Convert BigInt args → int64 for callAddr */
  const a = args.map(x => (typeof x === 'bigint') ? toI64(x) : x);
  const r = c.callAddr(stub, a);
  /* Return raw result; callers check .i32 or convert to BigInt as needed */
  return r;
}

/* ── Buffer allocator ────────────────────────────────────────────────────── */

function allocBuf(size) {
  const c = ctx();
  const ab = new ArrayBuffer(size);
  const dv = new DataView(ab);
  const u8 = new Uint8Array(ab);
  if (c.keepAlive) c.keepAlive.push(ab, dv, u8);
  /* bufAddr returns int64 — convert to BigInt */
  const addrI64 = c.bufAddr(ab);
  return { addr: toBig(addrI64), dv, u8 };
}

/* ── Zero a userland buffer via p.write8 ────────────────────────────────── */

function zeroBuf(addr, size) {
  const pWrap = makePWrap();
  const len = BigInt(size);
  for (let i = 0n; i < len; i += 8n) pWrap.write8(addr + i, 0n);
}

/* ── Helpers ─────────────────────────────────────────────────────────────── */

function h16(n) {
  if (typeof n === 'bigint') return n.toString(16).padStart(16, '0');
  return (n >>> 0).toString(16).padStart(8, '0');
}

function say(msg) {
  try {
    const c = window.__phantomCtx;
    if (c && c.say) { c.say("[hx] " + msg); return; }
  } catch (e) {}
  try { console.log("[hx] " + msg); } catch (e) {}
}

/* ── hxBridge factory ────────────────────────────────────────────────────── */

export function hxBridge() {
  /* pWrap is recreated on each call to pick up the current window.p */
  const pWrap = makePWrap();

  return {
    /* Gadget RVA table (31 entries, from sp_hx_tables.js) */
    P: HX1400_TABLES.P,

    /* int64 constructor — sp_hx_krw.js may use this for interop */
    int64,

    /* BigInt-native memory primitive */
    p: pWrap,

    /**
     * ka(rva) → BigInt  — kernel text base + rva
     * rva is a plain Number (index into P table).
     */
    ka: (rva) => kbaseBig() + BigInt(rva),

    /**
     * scn(name, ...args) → {lo, hi, i32}
     * Calls the named PS4 syscall via libkernel stub + WebKit callAddr.
     * Arguments may be numbers or BigInts; BigInts are converted to int64.
     */
    scn,

    /**
     * allocBuf(size) → {addr: BigInt, dv: DataView, u8: Uint8Array}
     * Allocates an ArrayBuffer in the WebKit heap and returns its kernel-visible address.
     */
    allocBuf,

    /**
     * zeroBuf(addr: BigInt, size: number) — zero size bytes at addr.
     */
    zeroBuf,

    /**
     * h16(n) → hex string (16 chars for BigInt, 8 for number)
     */
    h16,

    /**
     * log(msg) — write to the page output (or console).
     */
    log: say,

    /**
     * fin() — optional cleanup hook; called by sp_hx_krw.js when the
     * kevent chain is fully torn down.  Nothing to do here.
     */
    fin: () => {},
  };
}
