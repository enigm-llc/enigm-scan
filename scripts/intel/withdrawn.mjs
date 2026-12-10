// Indicators withdrawn by hand (intelligence/withdrawn.json): values that
// turned out to be false positives or to belong to someone else now. The
// compiler leaves them out whatever source publishes them, so a corrected
// false positive cannot come back when a source adds it again.

const DATE = /^\d{4}-\d{2}-\d{2}$/;

/**
 * Reads the withdrawn list. `normalize(kind, value)` is the compiler's own
 * normalization, so a value matches however a source writes it.
 */
export function loadWithdrawn(text, normalize) {
  const { withdrawn } = JSON.parse(text);
  if (!Array.isArray(withdrawn)) throw new Error("withdrawn.json: no list");
  const entries = new Map();
  for (const entry of withdrawn) {
    const value = normalize(entry.kind, String(entry.value ?? ""));
    if (value === null)
      throw new Error(`withdrawn.json: invalid ${entry.kind} ${entry.value}`);
    if (typeof entry.reason !== "string" || entry.reason.trim().length < 10)
      throw new Error(`withdrawn.json: ${value} needs a reason`);
    if (!DATE.test(entry.date ?? ""))
      throw new Error(`withdrawn.json: ${value} needs a date`);
    if (!String(entry.reference ?? "").startsWith("https://"))
      throw new Error(`withdrawn.json: ${value} needs an https reference`);
    const key = `${entry.kind}\u0000${value}`;
    if (entries.has(key)) throw new Error(`withdrawn.json: ${value} twice`);
    entries.set(key, { ...entry, value });
  }
  return entries;
}

export const isWithdrawn = (entries, { kind, value }) =>
  entries.has(`${kind}\u0000${value}`);
