/** One cache key for every request for the same public report. */
export function reportCacheKey(input) {
  const url = new URL(input);
  url.search = "";
  url.hash = "";
  return url.toString();
}
