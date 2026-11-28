// Converts Cisco Talos's published indicators for phone spyware into a STIX
// 2.1 bundle that build-intelligence.mjs compiles.
//
//   git clone https://github.com/Cisco-Talos/IOCs && git -C IOCs checkout <COMMIT>
//   node scripts/intel/talos-mobile.mjs --source=IOCs
//
// Used: Arid Viper's Android spyware (2023), Intellexa's Predator (2023) and
// the Android part of Operation Celestial Force (2024): GravityRAT for
// Android and the campaign's servers. Talos's Windows tools of that
// campaign (HeavyLift, GravityAdmin) are left out. URLs are left out: their
// hosts are listed as domains.
import {
  checkout,
  reader,
  host,
  domainShape,
  sharedInfrastructure,
  writeBundle,
} from "./stix-bundle.mjs";

const COMMIT = "7af43c40d309542a8b3e9f14cb8d55e6aa5f9985";
const REPO = "https://github.com/Cisco-Talos/IOCs";

// Dates are the commits that published each file.
const STIX = [
  {
    path: "2023/10/arid-viper-mobile-spyware.json",
    date: "2023-10-31",
    name: "Arid Viper Android spyware",
    about:
      "Android spyware disguised as updates of legitimate apps, attributed by Talos to Arid Viper",
  },
  {
    path: "2023/05/mercenary-intellexa-predator.json",
    date: "2023-05-25",
    name: "Predator",
    about: "Mercenary spyware sold by Intellexa, analysed by Talos",
  },
];
const CELESTIAL = {
  path: "2024/06/cosmic-leopard.txt",
  date: "2024-06-13",
};

const source = checkout("Cisco-Talos/IOCs", COMMIT);
const { read, inputs } = reader(source);
const shared = sharedInfrastructure();
const omitted = { notPhoneSpyware: 0, sharedInfrastructure: [], unparsable: 0 };
const keep = (name, indicator, list) => {
  if (shared(indicator.kind, indicator.value))
    omitted.sharedInfrastructure.push(`${name}: ${indicator.value}`);
  else list.push(indicator);
};
const url = (path) => `${REPO}/blob/${COMMIT}/${path}`;
const families = [];

for (const file of STIX) {
  const indicators = [];
  for (const obj of JSON.parse(read(file.path)).objects ?? []) {
    if (obj.type !== "indicator") continue;
    const m = obj.pattern?.match(
      /^\[([a-z-]+:[A-Za-z0-9_.'-]+)\s*=\s*'([^']+)'\]$/,
    );
    const key = m?.[1].replaceAll("'", "").replaceAll("-", "").toLowerCase();
    if (key === "file:hashes.sha256" && /^[0-9a-fA-F]{64}$/.test(m[2]))
      keep(
        file.name,
        { kind: "sha256", value: m[2].toLowerCase() },
        indicators,
      );
    else if (key === "domainname:value" && domainShape(host(m[2])))
      keep(file.name, { kind: "domain", value: host(m[2]) }, indicators);
    else if (key === "url:value") omitted.notPhoneSpyware++;
    else omitted.unparsable++;
  }
  families.push({
    key: `talos:${file.path}`,
    name: file.name,
    description: `${file.about}.`,
    date: file.date,
    url: url(file.path),
    indicators,
  });
}

// Operation Celestial Force: a plain list in sections ("GravityRAT Android",
// "Network IOCs", ...). Only the Android hashes and the domains are used.
const hashes = [];
const servers = [];
let section = "";
for (const raw of read(CELESTIAL.path).split(/\r?\n/)) {
  const line = raw.trim();
  if (!line) continue;
  if (/^[0-9a-fA-F]{64}$/.test(line)) {
    if (/^GravityRAT Android$/i.test(section))
      keep("GravityRAT", { kind: "sha256", value: line.toLowerCase() }, hashes);
    else omitted.notPhoneSpyware++;
  } else if (/^network iocs$/i.test(section)) {
    if (/^h(?:xx|tt)ps?\[?:/i.test(line)) omitted.notPhoneSpyware++;
    else if (domainShape(host(line)))
      keep("Cosmic Leopard", { kind: "domain", value: host(line) }, servers);
    else omitted.unparsable++;
  } else section = line;
}
families.push(
  {
    key: `talos:${CELESTIAL.path}:gravityrat`,
    name: "GravityRAT",
    description:
      "Android spyware posing as messaging and file-sharing apps, used by Cosmic Leopard in Operation Celestial Force.",
    date: CELESTIAL.date,
    url: url(CELESTIAL.path),
    indicators: hashes,
  },
  {
    key: `talos:${CELESTIAL.path}:servers`,
    name: "Cosmic Leopard",
    description:
      "Servers of Operation Celestial Force, which used GravityRAT on Android and HeavyLift on Windows.",
    date: CELESTIAL.date,
    url: url(CELESTIAL.path),
    indicators: servers,
  },
);

writeBundle({
  output: "intelligence/sources/talos_mobile_spyware.stix2",
  provenance: "intelligence/sources/TALOS_PROVENANCE.json",
  sourceName: "Cisco Talos",
  repository: REPO,
  commit: COMMIT,
  families,
  inputs,
  omitted,
});
