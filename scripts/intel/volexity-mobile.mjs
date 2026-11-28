// Converts Volexity's published indicators for phone spyware into a STIX 2.1
// bundle that build-intelligence.mjs compiles.
//
//   git clone https://github.com/volexity/threat-intel && git -C threat-intel checkout <COMMIT>
//   node scripts/intel/volexity-mobile.mjs --source=threat-intel
//
// Only the phone part of each campaign is used: EvilBamboo's Android spyware
// (BADBAZAAR, BADSOLAR, BADSIGNAL) with its servers and the sites that
// delivered it, and the LightSpy servers of BrazenBamboo. Its Windows and
// macOS plug-ins, and domains Volexity only linked by network pivots or
// marks as suspected, are left out.
import {
  checkout,
  reader,
  host,
  domainShape,
  sharedInfrastructure,
  writeBundle,
} from "./stix-bundle.mjs";
import { isIP } from "node:net";

const COMMIT = "683296427d8c7f08938ce6c587f618c938cf4c54";
const REPO = "https://github.com/volexity/threat-intel";

// Dates are the commits that published each file.
const CAMPAIGNS = [
  {
    path: "2023/2023-09-22 EvilBamboo/indicators/iocs.csv",
    date: "2023-09-21",
    // Which family a row belongs to, from Volexity's own description.
    family(description) {
      if (/network pivots|^suspected/i.test(description)) return null;
      if (/BADBAZAAR/i.test(description)) return "BadBazaar";
      if (/BADSOLAR/i.test(description)) return "BADSOLAR";
      if (/BADSIGNAL/i.test(description)) return "BADSIGNAL";
      if (/fake .* site|browser-based exploitation/i.test(description))
        return "EvilBamboo";
      return null;
    },
  },
  {
    path: "2024/2024-11-15 BrazenBamboo/iocs.csv",
    date: "2024-11-15",
    family: (description) =>
      /LightSpy C2 IP/i.test(description) ? "LightSpy" : null,
  },
];
const ABOUT = {
  BadBazaar:
    "Android spyware in trojanised messaging and utility apps, attributed by Volexity to EvilBamboo",
  BADSOLAR:
    "Android spyware delivered as a second stage from trojanised apps, attributed by Volexity to EvilBamboo",
  BADSIGNAL:
    "Android spyware in trojanised Signal and Telegram apps, attributed by Volexity to EvilBamboo",
  EvilBamboo:
    "Fake news sites used by EvilBamboo to deliver browser exploits and Android spyware",
  LightSpy:
    "iPhone and Android spyware; servers attributed by Volexity to BrazenBamboo",
};

/** Rows of a CSV whose quoted fields may contain commas. */
function csv(text) {
  const rows = [];
  for (const line of text.replace(/^﻿/, "").split(/\r?\n/)) {
    if (!line.trim()) continue;
    const fields = [];
    let field = "";
    let quoted = false;
    for (const c of line) {
      if (c === '"') quoted = !quoted;
      else if (c === "," && !quoted) {
        fields.push(field);
        field = "";
      } else field += c;
    }
    fields.push(field);
    rows.push(fields.map((f) => f.trim()));
  }
  return rows.slice(1);
}

const source = checkout("volexity/threat-intel", COMMIT);
const { read, inputs } = reader(source);
const shared = sharedInfrastructure();
const families = new Map();
const omitted = {
  notPhoneSpyware: 0,
  sharedInfrastructure: [],
  unparsable: 0,
};
for (const campaign of CAMPAIGNS) {
  for (const [raw, type, description = ""] of csv(read(campaign.path))) {
    const name = campaign.family(description);
    if (!name) {
      omitted.notPhoneSpyware++;
      continue;
    }
    let indicator = null;
    if (type === "file" && /^[0-9a-fA-F]{64}$/.test(raw))
      indicator = { kind: "sha256", value: raw.toLowerCase() };
    else if (type === "ipaddress" && isIP(raw))
      indicator = { kind: "ip", value: raw };
    else if (type === "hostname" && domainShape(host(raw)))
      indicator = { kind: "domain", value: host(raw) };
    if (!indicator) {
      omitted.unparsable++;
      continue;
    }
    if (shared(indicator.kind, indicator.value)) {
      omitted.sharedInfrastructure.push(`${name}: ${indicator.value}`);
      continue;
    }
    const key = `volexity:${campaign.path}:${name}`;
    if (!families.has(key))
      families.set(key, {
        key,
        name,
        description: `${ABOUT[name]}.`,
        date: campaign.date,
        url: `${REPO}/tree/${COMMIT}/${encodeURI(campaign.path.split("/").slice(0, 2).join("/"))}`,
        indicators: [],
      });
    families.get(key).indicators.push(indicator);
  }
}
writeBundle({
  output: "intelligence/sources/volexity_mobile_spyware.stix2",
  provenance: "intelligence/sources/VOLEXITY_PROVENANCE.json",
  sourceName: "Volexity",
  repository: REPO,
  commit: COMMIT,
  families: [...families.values()],
  inputs,
  omitted,
});
