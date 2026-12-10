// Names of the MITRE ATT&CK for Mobile techniques Scan's own findings can
// show (`agent/core/src/attack.rs`), as ATT&CK v20.1 names them. ATT&CK® is
// a registered trademark of The MITRE Corporation; the names are kept in
// English, as MITRE publishes them.
export const ATTACK_TECHNIQUES: Record<string, string> = {
  T1404: "Exploitation for Privilege Escalation",
  "T1417.001": "Keylogging",
  T1429: "Audio Capture",
  T1430: "Location Tracking",
  T1437: "Application Layer Protocol",
  T1453: "Abuse Accessibility Features",
  T1481: "Web Service",
  T1512: "Video Capture",
  T1513: "Screen Capture",
  T1517: "Access Notifications",
  T1616: "Call Control",
  "T1626.001": "Device Administrator Permissions",
  T1628: "Hide Artifacts",
  "T1628.001": "Suppress Application Icon",
  "T1629.003": "Disable or Modify Tools",
  "T1630.002": "File Deletion",
  T1631: "Process Injection",
  T1632: "Subvert Trust Controls",
  "T1632.001": "Code Signing Policy Modification",
  "T1636.004": "SMS Messages",
  T1638: "Adversary-in-the-Middle",
  T1655: "Masquerading",
  "T1655.001": "Match Legitimate Name or Location",
  T1660: "Phishing",
  T1664: "Exploitation for Initial Access",
};

/** "T1628.001 Suppress Application Icon"; an unknown ID stays as it is. */
export function techniqueLabel(id: string): string {
  const name = ATTACK_TECHNIQUES[id];
  return name ? `${id} ${name}` : id;
}

/** The techniques of a card: its lead finding's and those of the findings
 * grouped with it, each once, in order. */
export function cardTechniques(
  findings: ReadonlyArray<{ techniques?: string[] }>,
): string[] {
  return [...new Set(findings.flatMap((f) => f.techniques ?? []))];
}
