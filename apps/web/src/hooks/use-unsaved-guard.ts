import { useEffect } from "react";
import { type Blocker, useBlocker } from "react-router";

/**
 * Guards a dirty form: in-app navigation is held by the router blocker (render <UnsavedChangesDialog>
 * with the returned blocker), and closing/reloading the tab triggers the browser's native prompt.
 */
export function useUnsavedGuard(dirty: boolean): Blocker {
    const blocker = useBlocker(
        ({ currentLocation, nextLocation }) =>
            dirty &&
            (currentLocation.pathname !== nextLocation.pathname ||
                currentLocation.search !== nextLocation.search),
    );

    useEffect(() => {
        if (!dirty) return;
        const onBeforeUnload = (event: BeforeUnloadEvent) => {
            event.preventDefault();
            event.returnValue = "";
        };
        window.addEventListener("beforeunload", onBeforeUnload);
        return () => window.removeEventListener("beforeunload", onBeforeUnload);
    }, [dirty]);

    useEffect(() => {
        // If the form became clean while a navigation was held (e.g. after saving), let it through.
        if (blocker.state === "blocked" && !dirty) blocker.proceed();
    }, [blocker, dirty]);

    return blocker;
}
