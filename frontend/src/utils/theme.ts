import { actions } from '../state/store';

export type ThemeMode = 'obsidian' | 'oled' | 'light' | 'auto';
export type ResolvedTheme = 'obsidian' | 'oled' | 'light';
export type DensityMode = 'compact' | 'standard' | 'relaxed';

export const THEME_STORAGE_KEY = 'stayy_theme_v1';
export const DENSITY_STORAGE_KEY = 'stayy_density_v1';

const VALID_THEMES: readonly ThemeMode[] = ['obsidian', 'oled', 'light', 'auto'];
const VALID_DENSITIES: readonly DensityMode[] = ['compact', 'standard', 'relaxed'];

const THEME_META_COLOR: Record<ResolvedTheme, string> = {
  obsidian: '#090a0d',
  oled: '#000000',
  light: '#f5f6f8',
};

let systemMediaQuery: MediaQueryList | null = null;
let systemChangeListenerBound = false;

export function normalizeThemeMode(raw: unknown): ThemeMode {
  const s = String(raw || '').trim().toLowerCase();
  return (VALID_THEMES as readonly string[]).includes(s) ? (s as ThemeMode) : 'obsidian';
}

export function normalizeDensityMode(raw: unknown): DensityMode {
  const s = String(raw || '').trim().toLowerCase();
  return (VALID_DENSITIES as readonly string[]).includes(s) ? (s as DensityMode) : 'standard';
}

export function resolveTheme(mode: ThemeMode): ResolvedTheme {
  if (mode === 'auto') {
    if (typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
      try {
        return window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'obsidian';
      } catch {
        return 'obsidian';
      }
    }
    return 'obsidian';
  }
  return mode;
}

export function getThemePreference(): ThemeMode {
  try {
    return normalizeThemeMode(localStorage.getItem(THEME_STORAGE_KEY));
  } catch {
    return 'obsidian';
  }
}

export function getDensityPreference(): DensityMode {
  try {
    return normalizeDensityMode(localStorage.getItem(DENSITY_STORAGE_KEY));
  } catch {
    return 'standard';
  }
}

export function applyThemeToDocument(mode: ThemeMode): ResolvedTheme {
  const resolved = resolveTheme(mode);
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dataset.theme = mode;
    document.documentElement.dataset.resolvedTheme = resolved;
    const themeBg = THEME_META_COLOR[resolved];
    document.documentElement.style.backgroundColor = themeBg;
    if (document.body) {
      document.body.style.backgroundColor = themeBg;
    }
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) {
      metaTheme.setAttribute('content', themeBg);
    }
  }
  actions.syncThemeControls();
  return resolved;
}

export function applyDensityToDocument(density: DensityMode): DensityMode {
  const norm = normalizeDensityMode(density);
  if (typeof document !== 'undefined' && document.documentElement) {
    document.documentElement.dataset.density = norm;
  }
  actions.syncThemeControls();
  return norm;
}

export function setThemePreference(mode: ThemeMode): ResolvedTheme {
  const norm = normalizeThemeMode(mode);
  try {
    localStorage.setItem(THEME_STORAGE_KEY, norm);
  } catch {
    // Ignore storage quota errors
  }
  return applyThemeToDocument(norm);
}

export function setDensityPreference(density: DensityMode): DensityMode {
  const norm = normalizeDensityMode(density);
  try {
    localStorage.setItem(DENSITY_STORAGE_KEY, norm);
  } catch {
    // Ignore storage quota errors
  }
  return applyDensityToDocument(norm);
}

export function cycleThemePreference(): { mode: ThemeMode; resolved: ResolvedTheme; label: string } {
  const order: ThemeMode[] = ['obsidian', 'oled', 'light', 'auto'];
  const current = getThemePreference();
  const nextMode = order[(order.indexOf(current) + 1) % order.length];
  const resolved = setThemePreference(nextMode);
  const labelMap: Record<ThemeMode, string> = {
    obsidian: '曜石暗夜',
    oled: '极夜纯黑',
    light: '瓷白浅色',
    auto: '跟随系统',
  };
  return { mode: nextMode, resolved, label: labelMap[nextMode] };
}

export function initThemePreference(): void {
  const savedTheme = getThemePreference();
  const savedDensity = getDensityPreference();
  applyThemeToDocument(savedTheme);
  applyDensityToDocument(savedDensity);

  if (!systemChangeListenerBound && typeof window !== 'undefined' && typeof window.matchMedia === 'function') {
    try {
      systemMediaQuery = window.matchMedia('(prefers-color-scheme: light)');
      const onChange = () => {
        if (getThemePreference() === 'auto') {
          applyThemeToDocument('auto');
        }
      };
      if (typeof systemMediaQuery.addEventListener === 'function') {
        systemMediaQuery.addEventListener('change', onChange);
      } else if (typeof systemMediaQuery.addListener === 'function') {
        systemMediaQuery.addListener(onChange);
      }
      systemChangeListenerBound = true;
    } catch {
      // Ignore matchMedia listener errors
    }
  }
}
