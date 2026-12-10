import type { ScanReport } from "./report";

type Finding = ScanReport["findings"][number];

/**
 * Review points are heuristics: settings, links or apps worth checking that
 * match no signed spyware or stalkerware indicator, domains and addresses of
 * spyware published years ago (`historical_*`), and known monitoring apps
 * (watchware: parental control, location sharing) that are often installed
 * knowingly. The rest are detections: signed indicator matches and
 * behavioural detections (`enigm.behavior.*`, an app combining concealment
 * with spyware capabilities). Reports from 0.6.4 and earlier used
 * `mvt.<24 hex>` for MVT heuristics.
 */
export function isReviewPoint(finding: Finding) {
  return (
    // An indicator published years ago (its domain may have changed hands).
    finding.category.startsWith("historical_") ||
    // A system app that only shares its name with published spyware.
    finding.category.startsWith("preinstalled_") ||
    // The website of a stalkerware product, visited in the browser.
    finding.category.startsWith("visited_") ||
    // A spyware address only written about in an app (a chat, a note).
    finding.category.startsWith("mentioned_") ||
    finding.rule.startsWith("mvt.heuristic.") ||
    finding.rule.startsWith("enigm.heuristic.") ||
    finding.rule.startsWith("watchware.") ||
    /^mvt\.[0-9a-f]{24}$/.test(finding.rule)
  );
}

/** A match of a signed indicator: `mvt.` and the indicator's UUID. */
const SIGNED_INDICATOR =
  /^mvt\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * Which verdict the detections support: traces of known spyware only when a
 * signed indicator matched; any other detection, such as Scan's own analysis
 * (`enigm.behavior.*`), is a sign of spyware.
 */
export function detectionKind(detections: Finding[]) {
  return detections.some((f) => SIGNED_INDICATOR.test(f.rule))
    ? "known"
    : "behaviour";
}

/** The verdict's headline, in the app and the PDF. */
export function verdictText(
  findings: Finding[],
  enough: boolean,
  copy: {
    knownTraces: string;
    spywareSigns: string;
    insufficient: string;
    noSignals: string;
  },
) {
  const { detections } = splitFindings(findings);
  if (detections.length)
    return detectionKind(detections) === "known"
      ? copy.knownTraces
      : copy.spywareSigns;
  return enough ? copy.noSignals : copy.insufficient;
}

export function splitFindings(findings: Finding[]) {
  return {
    detections: findings.filter((f) => !isReviewPoint(f)),
    reviews: findings.filter(isReviewPoint),
  };
}

const ORDER = ["critical", "high", "medium", "low", "informational"];
export type FindingGroup = { lead: Finding; related: Finding[] };
/**
 * Findings about the same app or process (`subject`) shown as one: the most
 * severe leads and the rest are listed with it. A review point about an app
 * that also has a detection is shown with that detection.
 */
export function groupFindings(findings: Finding[]) {
  const { detections, reviews } = splitFindings(findings);
  const group = (list: Finding[]) => {
    const groups: Finding[][] = [];
    const bySubject = new Map<string, Finding[]>();
    for (const f of list) {
      const same = f.subject ? bySubject.get(f.subject) : undefined;
      if (same) same.push(f);
      else {
        const items = [f];
        groups.push(items);
        if (f.subject) bySubject.set(f.subject, items);
      }
    }
    return { groups, bySubject };
  };
  const found = group(detections);
  const rest = reviews.filter((f) => {
    const same = f.subject ? found.bySubject.get(f.subject) : undefined;
    if (same) same.push(f);
    return !same;
  });
  const lead = (items: Finding[]): FindingGroup => {
    const sorted = [...items].sort(
      (a, b) =>
        Number(isReviewPoint(a)) - Number(isReviewPoint(b)) ||
        ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity),
    );
    return { lead: sorted[0], related: sorted.slice(1) };
  };
  return {
    detections: found.groups.map(lead),
    reviews: group(rest).groups.map(lead),
  };
}
