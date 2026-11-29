import { expect, it } from "vitest";
import { stepSecondsLeft } from "./estimate";

it("estimates the copy from the phone's percentage, as any step", () => {
  // From 2 % to 8 % in 120 s: 92 % more at 20 s per percent.
  expect(stepSecondsLeft(8, 100, 2, 120, 0)).toBe(1840);
  // The phone stalls for a minute: the figure keeps counting down.
  expect(stepSecondsLeft(8, 100, 2, 120, 60)).toBe(1780);
});

it("estimates an analysis step from its pace, counting down between moves", () => {
  // 10 of 40 MVT modules in 5 minutes: 30 more at the same pace.
  expect(stepSecondsLeft(10, 40, 0, 300, 0)).toBe(900);
  // A minute later with no new module, a minute less.
  expect(stepSecondsLeft(10, 40, 0, 300, 60)).toBe(840);
  // Seen at 20 of 1000 files; 200 more in 60 s.
  expect(stepSecondsLeft(220, 1000, 20, 60, 0)).toBeCloseTo(234);
  // Longer than expected: never below zero.
  expect(stepSecondsLeft(10, 40, 0, 300, 2000)).toBe(0);
  // Too early, not moved, finished or unknown: nothing to say.
  expect(stepSecondsLeft(10, 40, 0, 20, 0)).toBeUndefined();
  expect(stepSecondsLeft(5, 40, 5, 300, 0)).toBeUndefined();
  expect(stepSecondsLeft(2, 1000, 0, 300, 0)).toBeUndefined();
  expect(stepSecondsLeft(40, 40, 0, 300, 0)).toBeUndefined();
  expect(stepSecondsLeft(0, 0, 0, 300, 0)).toBeUndefined();
});
