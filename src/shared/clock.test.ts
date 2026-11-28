import { expect, it } from "vitest";
import { clock } from "./clock";

it("shows hours once a countdown passes an hour, never 60 minutes or more", () => {
  expect(clock(0)).toBe("0:00");
  expect(clock(245)).toBe("4:05");
  expect(clock(3599)).toBe("59:59");
  expect(clock(3600)).toBe("1:00:00");
  expect(clock(3725)).toBe("1:02:05");
  expect(clock(-3)).toBe("0:00");
});
