import { describe, expect, it } from "vitest";

import { SignalingSecret } from "../src/e2e/keys.js";
import { RoomRef } from "../src/proto/room.js";
import { PresenceScheduler, firstSlot, isSlot, presencePhase, slotPeriod, slotsBetween } from "../src/session/schedule.js";

const T0 = 1_700_000_000;

describe("presence schedule (presence-schedule.md)", () => {
  it("slot periods double per level up to 32 minutes", () => {
    expect([0, 1, 2, 3, 4, 5, 6].map(slotPeriod)).toEqual([30, 60, 120, 240, 480, 960, 1920]);
    expect(() => slotPeriod(7)).toThrow(RangeError);
    expect(() => slotPeriod(-1)).toThrow(RangeError);
  });

  it("slots(L+1) ⊂ slots(L) for every phase (nesting property)", () => {
    for (let phase = 0; phase < 1920; phase += 7) {
      for (let level = 0; level < 6; level++) {
        for (const s of slotsBetween(phase, level + 1, T0, T0 + 4 * 1920)) {
          expect(isSlot(phase, level, s)).toBe(true);
          expect(isSlot(phase, 0, s)).toBe(true);
        }
      }
    }
  });

  it("firstSlot is the first slot at or after t", () => {
    for (let phase = 0; phase < 1920; phase += 61) {
      for (let level = 0; level <= 6; level++) {
        for (const t of [T0, T0 + 1, T0 + 29, T0 + 1234]) {
          const s = firstSlot(phase, level, t);
          expect(s).toBeGreaterThanOrEqual(t);
          expect(s - t).toBeLessThan(slotPeriod(level));
          expect(isSlot(phase, level, s)).toBe(true);
          expect(firstSlot(phase, level, s)).toBe(s);
        }
      }
    }
  });

  it("the phase comes from the room's master key", () => {
    const room = RoomRef.of("pk", new Uint8Array(32).fill(1));
    const a = presencePhase(room, SignalingSecret.fromBytes(new Uint8Array(32).fill(2)));
    expect(a).toBeGreaterThanOrEqual(0);
    expect(a).toBeLessThan(1920);
    expect(presencePhase(room, SignalingSecret.fromBytes(new Uint8Array(32).fill(2)))).toBe(a);
  });

  it("levels progress every two slots up to the maximum, and windows are −5/+25 s", () => {
    const s = new PresenceScheduler(993, T0, 5);
    const windows = [s.current];
    for (let i = 0; i < 16; i++) windows.push(s.advance());
    expect(windows.map((w) => w.level)).toEqual([0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 5, 5, 5, 5, 5]);
    for (const w of windows) {
      expect(w.end - w.start).toBe(30);
      expect(w.slot - w.start).toBe(5);
      expect(isSlot(993, w.level, w.slot)).toBe(true);
    }
    for (let i = 1; i < windows.length; i++) expect(windows[i]!.slot).toBeGreaterThan(windows[i - 1]!.slot);
    // At the cap, windows are 16 minutes apart.
    expect(windows[16]!.slot - windows[15]!.slot).toBe(960);
    // Roughly half an hour to reach the cap (presence-schedule.md §5), plus slot alignment.
    expect(windows[10]!.slot - windows[0]!.slot).toBeLessThan(50 * 60);
  });

  it("joins a window already in progress, and resets to level 0", () => {
    const phase = 3; // slots at …:03 and …:33 of each minute
    const slot = firstSlot(phase, 0, T0);
    const s = new PresenceScheduler(phase, slot + 10);
    expect(s.current.slot).toBe(slot);
    expect(s.isPresent(slot + 10)).toBe(true);
    const later = new PresenceScheduler(phase, slot + 25);
    expect(later.current.slot).toBe(slot + 30);
    for (let i = 0; i < 6; i++) s.advance();
    expect(s.level).toBe(3);
    s.reset(slot + 1000);
    expect(s.level).toBe(0);
    expect(s.current.end).toBeGreaterThan(slot + 1000);
    expect(() => new PresenceScheduler(0, T0, 7)).toThrow(RangeError);
  });

  it("a late wake-up joins an open window, never skipping it (presence-schedule.md §3, §6)", () => {
    const phase = 3;
    const slot = firstSlot(phase, 0, T0);
    const s = new PresenceScheduler(phase, slot - 5);
    // The timer for the window's start fires 20 s late: the window is still open.
    const w = s.wake(slot + 15);
    expect(w.slot).toBe(slot);
    expect(w.late).toBeUndefined();
    expect(s.isPresent(slot + 15)).toBe(true);
  });

  it("after windows ended, a wake-up joins the next one early or catches up for a full window", () => {
    const phase = 3;
    // Level 1 and up: windows 30 s apart or more.
    const s = new PresenceScheduler(phase, T0, 5);
    s.advance();
    s.advance(); // level 1
    const w1 = s.current;
    expect(w1.level).toBe(1);
    // Woken 10 s after w1 ended; the next level-1 window starts 20 s later: joined at once, early.
    const early = s.wake(w1.end + 10);
    expect(early.late).toBe("early");
    expect(early.start).toBe(w1.end + 10);
    expect(isSlot(phase, early.level, early.slot)).toBe(true);
    // Woken long after: every missed window counts, and a catch-up window of 30 s starts at once.
    const now = early.end + 3 * 3600;
    const catchUp = s.wake(now);
    expect(catchUp.late).toBe("catch-up");
    expect(catchUp.start).toBe(now);
    expect(catchUp.end - catchUp.start).toBe(30);
    expect(s.level).toBe(5);
    // The catch-up window is extra presence: the lattice resumes after it, uncounted.
    const next = s.advance();
    expect(next.late).toBeUndefined();
    expect(isSlot(phase, 5, next.slot)).toBe(true);
    expect(next.start).toBeGreaterThanOrEqual(catchUp.end);
    expect(next.slot - catchUp.start).toBeLessThanOrEqual(960 + 5);
  });

  it("two waiting peers overlap at every slot of the higher level (meeting guarantee)", () => {
    let x = 12345;
    const rnd = (n: number): number => {
      x = (x * 1103515245 + 12345) % 2 ** 31;
      return x % n;
    };
    for (let trial = 0; trial < 300; trial++) {
      const phase = rnd(1920);
      const startA = T0 + rnd(3 * 86400);
      const startB = startA + rnd(86400);
      const a = new PresenceScheduler(phase, startA, rnd(7));
      const b = new PresenceScheduler(phase, startB, rnd(7));
      // Advance A to the time B starts.
      while (a.current.end <= startB) a.advance();
      // B must meet A within A's current period (plus B's own first window).
      let met: number | undefined;
      for (let i = 0; i < 500 && met === undefined; i++) {
        const wa = a.current;
        const wb = b.current;
        const start = Math.max(wa.start, wb.start);
        const end = Math.min(wa.end, wb.end);
        if (end - start >= 20) met = start;
        else if (wa.end <= wb.end) a.advance();
        else b.advance();
      }
      expect(met, `trial ${trial}`).toBeDefined();
      expect(met! - startB).toBeLessThanOrEqual(1920 + 30);
    }
  });
});
