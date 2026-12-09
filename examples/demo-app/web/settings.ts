export type Settings = Record<string, unknown>;

export function defaultSettings(): Settings {
  return { theme: "light", digest: { enabled: false, hour: 9 } };
}

// mergeSettings copies the fields a user saved over their current settings,
// so a partial update keeps everything it does not mention.
export function mergeSettings(target: Settings, source: Settings): Settings {
  for (const key of Object.keys(source)) {
    const value = source[key];
    if (value !== null && typeof value === "object" && !Array.isArray(value)) {
      if (typeof target[key] !== "object" || target[key] === null) {
        target[key] = {};
      }
      mergeSettings(target[key] as Settings, value as Settings);
    } else {
      target[key] = value;
    }
  }
  return target;
}
