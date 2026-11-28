/**
 * The spyware families with the most signed indicators, shown on the website.
 * A rule names its family after its date ("2021-07-18, Pegasus"). Commercial
 * monitoring apps are counted together as stalkerware; parental-control apps
 * (watchware) and the generic label of MVT's mercenary spyware collection are
 * not families of their own.
 */
export function topFamilies(rules, count = 6) {
  const byFamily = new Map();
  for (const { published = "" } of rules) {
    const comma = published.indexOf(", ");
    if (comma < 0) continue;
    let family = published.slice(comma + 2);
    if (family.endsWith(" (stalkerware)")) family = "Stalkerware";
    else if (
      family.endsWith(" (watchware)") ||
      family === "MercenarySpywareCampaign"
    )
      continue;
    family = family.replace(/ spyware$/, "");
    byFamily.set(family, (byFamily.get(family) ?? 0) + 1);
  }
  return [...byFamily]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, count);
}
