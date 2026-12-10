// Converts the indicators taken by hand from public research articles
// (intelligence/reviewed-research.json) into a STIX 2.1 bundle that
// build-intelligence.mjs compiles.
//
//   node scripts/intel/research-articles.mjs
//
// Each article becomes one family dated the day it was published, with the
// article as its reference. Only kinds the app can match exactly are taken.
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { isIP } from "node:net";
import {
  domainShape,
  sharedInfrastructure,
  writeBundle,
} from "./stix-bundle.mjs";

const INPUT = "intelligence/reviewed-research.json";
const bytes = readFileSync(INPUT);
const digest = createHash("sha256").update(bytes).digest("hex");
const { articles } = JSON.parse(bytes.toString("utf8"));

const APP_ID = /^[A-Za-z]\w*(?:\.\w+)+$/;
const valid = {
  app_id: (v) => APP_ID.test(v),
  domain: domainShape,
  ip: (v) => isIP(v) !== 0,
};

const shared = sharedInfrastructure();
const omitted = { notPhoneSpyware: 0, sharedInfrastructure: [], unparsable: 0 };
const families = articles.map((article) => {
  const url = new URL(article.url);
  if (url.protocol !== "https:") throw new Error(`Not https: ${article.url}`);
  if (!/^\d{4}-\d{2}-\d{2}$/.test(article.published))
    throw new Error(`No publication date: ${article.url}`);
  const indicators = [];
  for (const { kind, value } of article.indicators) {
    if (!valid[kind]?.(value)) {
      omitted.unparsable++;
      continue;
    }
    if (shared(kind, value)) {
      omitted.sharedInfrastructure.push(`${article.family}: ${value}`);
      continue;
    }
    indicators.push({ kind, value });
  }
  return {
    key: `research:${article.url}`,
    name: article.family,
    description: `${article.description}.`,
    date: article.published,
    url: article.url,
    indicators,
  };
});

writeBundle({
  output: "intelligence/sources/research_articles.stix2",
  provenance: "intelligence/sources/RESEARCH_PROVENANCE.json",
  sourceName: "Public research",
  repository: INPUT,
  commit: `sha256:${digest}`,
  families,
  inputs: [{ path: INPUT, sha256: digest }],
  omitted,
});
