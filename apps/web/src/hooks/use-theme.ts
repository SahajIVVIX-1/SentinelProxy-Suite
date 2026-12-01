import { useCallback, useEffect, useSyncExternalStore } from "react";

export type ThemePreference = "dark" | "light" | "system";
export const THEME_KEY = "sentinel-theme";

const listeners = new Set<() => void>();

function readPreference(): ThemePreference {
    try {
        const value = localStorage.getItem(THEME_KEY);
        return value === "light" || value === "system" || value === "dark" ? value : "dark";
    } catch {
        return "dark";
    }
}

function systemDark(): boolean {
    return typeof matchMedia === "function" ? matchMedia("(prefers-color-scheme: dark)").matches : true;
}

export function resolveTheme(preference: ThemePreference, prefersDark = systemDark()): "dark" | "light" {
    if (preference === "system") return prefersDark ? "dark" : "light";
    return preference;
}

export function applyTheme(preference: ThemePreference): void {
    document.documentElement.classList.toggle("dark", resolveTheme(preference) === "dark");
}

export function setThemePreference(preference: ThemePreference): void {
    try {
        localStorage.setItem(THEME_KEY, preference);
    } catch {
        /* private mode: theme still applies for this page */
    }
    applyTheme(preference);
    for (const fn of listeners) fn();
}

function subscribe(fn: () => void): () => void {
    listeners.add(fn);
    return () => listeners.delete(fn);
}

/** Dark-first theme with a persisted preference; "system" follows the OS live. */
export function useTheme(): {
    preference: ThemePreference;
    theme: "dark" | "light";
    setPreference: (p: ThemePreference) => void;
    toggle: () => void;
} {
    const preference = useSyncExternalStore(subscribe, readPreference, () => "dark" as ThemePreference);
    const theme = resolveTheme(preference);

    useEffect(() => {
        if (preference !== "system" || typeof matchMedia !== "function") return;
        const query = matchMedia("(prefers-color-scheme: dark)");
        const onChange = () => {
            applyTheme("system");
            for (const fn of listeners) fn();
        };
        query.addEventListener("change", onChange);
        return () => query.removeEventListener("change", onChange);
    }, [preference]);

    const toggle = useCallback(() => setThemePreference(theme === "dark" ? "light" : "dark"), [theme]);
    return { preference, theme, setPreference: setThemePreference, toggle };
}
