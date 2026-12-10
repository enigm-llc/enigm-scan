import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { ATTACK_TECHNIQUES, cardTechniques, techniqueLabel } from "./attack";

it("names every technique the engine can give", () => {
  const engine = readFileSync("agent/core/src/attack.rs", "utf8");
  const used = new Set(
    engine.match(/"T\d{4}(?:\.\d{3})?"/g)?.map((q) => q.slice(1, -1)),
  );
  expect(used.size).toBeGreaterThan(0);
  for (const id of used) expect(ATTACK_TECHNIQUES[id], id).toBeTruthy();
  for (const id of Object.keys(ATTACK_TECHNIQUES))
    expect(used.has(id), id).toBe(true);
});

it("labels a technique with its ID and name", () => {
  expect(techniqueLabel("T1628.001")).toBe(
    "T1628.001 Suppress Application Icon",
  );
  expect(techniqueLabel("T9999")).toBe("T9999");
});

it("gathers the techniques of the findings grouped in one card", () => {
  expect(
    cardTechniques([
      { techniques: ["T1628.001", "T1453"] },
      {},
      { techniques: ["T1628", "T1453"] },
    ]),
  ).toEqual(["T1628.001", "T1453", "T1628"]);
});
