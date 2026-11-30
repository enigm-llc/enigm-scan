/**
 * Choices the app remembers on this computer, such as its appearance and
 * language. The website's demo of the app keeps them in memory instead, so
 * showing the app on a web page stores nothing in the visitor's browser.
 */
let memory: Map<string, string> | null = null;

/** From now on, settings live only in memory, starting from these values. */
export function keepSettingsInMemory(initial: Record<string, string>) {
  memory = new Map(Object.entries(initial));
}

export function readSetting(key: string): string | null {
  if (memory) return memory.get(key) ?? null;
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}

export function saveSetting(key: string, value: string) {
  if (memory) {
    memory.set(key, value);
    return;
  }
  try {
    localStorage.setItem(key, value);
  } catch {
    // Without storage the choice lasts until the window closes.
  }
}
