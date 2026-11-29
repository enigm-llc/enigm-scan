import { expect, it } from "vitest";
import { faq, indicators } from "./faq";
import { rules } from "../../../intelligence/release.json";

it("rounds the signed indicators down to the thousand, as each language writes it", () => {
  expect(indicators("es", 12_461)).toBe("12.000");
  expect(indicators("en", 12_999)).toBe("12,000");
  expect(indicators("fr", 13_000)).toBe("13 000");
  expect(indicators("pt", 9_500)).toBe("9 000");
});

it("the FAQ gives the figure of the shipped release in every language", () => {
  for (const [language, items] of Object.entries(faq)) {
    const text = items.map(([, answer]) => answer).join(" ");
    expect(text).toContain(indicators(language as keyof typeof faq, rules));
  }
});
