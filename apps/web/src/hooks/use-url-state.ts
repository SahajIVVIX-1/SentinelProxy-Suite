import { useCallback, useMemo } from "react";
import { useSearchParams } from "react-router";

/**
 * Filters that live in the URL query string, so every view is a shareable link.
 * Empty values are removed from the URL; changing a filter resets the cursor.
 */
export function useUrlFilters<K extends string>(
    keys: readonly K[],
): {
    values: Partial<Record<K, string>>;
    set: (patch: Partial<Record<K, string | null | undefined>>) => void;
    reset: () => void;
    params: URLSearchParams;
} {
    const [params, setParams] = useSearchParams();
    const keyList = keys.join(",");

    const values = useMemo(() => {
        const out: Partial<Record<K, string>> = {};
        for (const key of keyList.split(",") as K[]) {
            const value = params.get(key);
            if (value) out[key] = value;
        }
        return out;
    }, [params, keyList]);

    const set = useCallback(
        (patch: Partial<Record<K, string | null | undefined>>) => {
            setParams(
                (prev) => {
                    const next = new URLSearchParams(prev);
                    for (const [key, value] of Object.entries(patch) as [K, string | null | undefined][]) {
                        if (value === null || value === undefined || value === "") next.delete(key);
                        else next.set(key, value);
                    }
                    if (!("cursor" in patch)) next.delete("cursor");
                    return next;
                },
                { replace: false },
            );
        },
        [setParams],
    );

    const reset = useCallback(() => {
        setParams(
            (prev) => {
                const next = new URLSearchParams(prev);
                for (const key of keyList.split(",")) next.delete(key);
                next.delete("cursor");
                return next;
            },
            { replace: false },
        );
    }, [setParams, keyList]);

    return { values, set, reset, params };
}
