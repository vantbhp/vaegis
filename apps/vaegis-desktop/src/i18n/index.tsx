import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useState,
  type ReactNode,
} from "react";
import { EN_DICT, type DictKey } from "./en";
import { VI_DICT } from "./vi";

export type Locale = "en" | "vi";
export const SUPPORTED_LOCALES: readonly Locale[] = ["en", "vi"] as const;
export type { DictKey };

const STORAGE_KEY = "vaegis.desktop.locale";

const DICTIONARIES: Record<Locale, Record<DictKey, string>> = {
  en: EN_DICT,
  vi: VI_DICT,
};

function interpolate(
  template: string,
  params?: Record<string, string | number>
): string {
  if (!params) return template;
  return template.replace(/\{(\w+)\}/g, (_match, key: string) => {
    const val = params[key];
    return val === undefined || val === null ? `{${key}}` : String(val);
  });
}

function detectInitialLocale(): Locale {
  if (typeof window !== "undefined") {
    try {
      const saved = window.localStorage.getItem(STORAGE_KEY);
      if (saved === "en" || saved === "vi") return saved;
    } catch {
      // Ignore storage failures in sandboxed webviews
    }
    const nav = (window.navigator.language ?? "en").toLowerCase();
    if (nav.startsWith("vi")) return "vi";
  }
  return "en";
}

export interface I18nContextValue {
  locale: Locale;
  setLocale: (next: Locale) => void;
  t: (key: DictKey, params?: Record<string, string | number>) => string;
  formatNumber: (value: number, options?: Intl.NumberFormatOptions) => string;
  formatBytes: (bytes: number) => string;
}

const I18nContext = createContext<I18nContextValue | null>(null);

export function LocaleProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(detectInitialLocale);

  const setLocale = useCallback((next: Locale) => {
    setLocaleState(next);
    if (typeof window !== "undefined") {
      try {
        window.localStorage.setItem(STORAGE_KEY, next);
      } catch {
        // Ignore storage failures
      }
    }
  }, []);

  useEffect(() => {
    if (typeof document !== "undefined") {
      document.documentElement.lang = locale;
    }
  }, [locale]);

  const t = useCallback(
    (key: DictKey, params?: Record<string, string | number>): string => {
      const dict = DICTIONARIES[locale] ?? EN_DICT;
      const raw = dict[key] ?? EN_DICT[key] ?? key;
      return interpolate(raw, params);
    },
    [locale]
  );

  const formatNumber = useCallback(
    (value: number, options?: Intl.NumberFormatOptions): string => {
      const tag = locale === "vi" ? "vi-VN" : "en-US";
      try {
        return new Intl.NumberFormat(tag, options).format(value);
      } catch {
        return String(value);
      }
    },
    [locale]
  );

  const formatBytes = useCallback(
    (bytes: number): string => {
      if (!Number.isFinite(bytes) || bytes <= 0) return "0 B";
      const units = ["B", "KB", "MB", "GB", "TB"];
      let val = bytes;
      let idx = 0;
      while (val >= 1024 && idx < units.length - 1) {
        val /= 1024;
        idx += 1;
      }
      return `${formatNumber(val, { maximumFractionDigits: idx === 0 ? 0 : 2 })} ${units[idx]}`;
    },
    [formatNumber]
  );

  const value = useMemo<I18nContextValue>(
    () => ({ locale, setLocale, t, formatNumber, formatBytes }),
    [locale, setLocale, t, formatNumber, formatBytes]
  );

  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n(): I18nContextValue {
  const ctx = useContext(I18nContext);
  if (!ctx) {
    throw new Error("useI18n must be used within a LocaleProvider");
  }
  return ctx;
}
