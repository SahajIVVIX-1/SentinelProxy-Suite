import { act, renderHook } from "@testing-library/react";
import type { ReactNode } from "react";
import { createMemoryRouter, RouterProvider, useLocation } from "react-router";
import { afterEach, describe, expect, it } from "vitest";
import { applyTheme, resolveTheme, setThemePreference, THEME_KEY, useTheme } from "./use-theme";
import { useUrlFilters } from "./use-url-state";

afterEach(() => {
    localStorage.clear();
    document.documentElement.classList.remove("dark");
});

describe("useTheme", () => {
    it("defaults to dark and toggles + persists", () => {
        const { result } = renderHook(() => useTheme());
        expect(result.current.theme).toBe("dark");
        act(() => result.current.toggle());
        expect(result.current.theme).toBe("light");
        expect(localStorage.getItem(THEME_KEY)).toBe("light");
        expect(document.documentElement.classList.contains("dark")).toBe(false);
        act(() => result.current.setPreference("system"));
        expect(result.current.preference).toBe("system");
    });

    it("resolves system preference", () => {
        expect(resolveTheme("system", true)).toBe("dark");
        expect(resolveTheme("system", false)).toBe("light");
        expect(resolveTheme("light", true)).toBe("light");
        applyTheme("dark");
        expect(document.documentElement.classList.contains("dark")).toBe(true);
        setThemePreference("light");
        expect(document.documentElement.classList.contains("dark")).toBe(false);
    });

    it("ignores invalid stored values", () => {
        localStorage.setItem(THEME_KEY, "purple");
        const { result } = renderHook(() => useTheme());
        expect(result.current.preference).toBe("dark");
    });
});

function renderWithRouter<T>(hook: () => T, initial: string) {
    let current!: T;
    let search = "";
    function Probe() {
        current = hook();
        search = useLocation().search;
        return null;
    }
    const router = createMemoryRouter([{ path: "/", element: <Probe /> }], { initialEntries: [initial] });
    const wrapper = ({ children }: { children?: ReactNode }) => <>{children}</>;
    renderHook(() => null, { wrapper: () => wrapper({ children: <RouterProvider router={router} /> }) });
    return { get: () => current, search: () => search };
}

describe("useUrlFilters", () => {
    it("reads and writes filters in the query string, resetting the cursor", () => {
        const probe = renderWithRouter(
            () => useUrlFilters(["domain", "action", "cursor"]),
            "/?domain=a.com&cursor=abc&other=1",
        );
        expect(probe.get().values).toEqual({ domain: "a.com", cursor: "abc" });
        act(() => probe.get().set({ action: "blocked" }));
        expect(probe.search()).toBe("?domain=a.com&other=1&action=blocked");
        act(() => probe.get().set({ cursor: "next" }));
        expect(probe.get().values.cursor).toBe("next");
        act(() => probe.get().set({ domain: "" }));
        expect(probe.get().values).toEqual({ action: "blocked" });
        act(() => probe.get().reset());
        expect(probe.search()).toBe("?other=1");
    });
});
