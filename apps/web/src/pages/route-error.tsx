import { isRouteErrorResponse, useRouteError } from "react-router";
import { ErrorState } from "@/components/data/states";

/** Catches render/lazy-load errors (e.g. a stale chunk after a deploy) so the app never goes blank. */
export function RouteError() {
    const error = useRouteError();
    const chunk =
        error instanceof Error && /dynamically imported module|Failed to fetch/i.test(error.message);
    return (
        <div className="mx-auto max-w-xl p-6">
            <ErrorState
                title={chunk ? "A newer version is available" : "This page crashed"}
                error={
                    chunk
                        ? new Error("Reload to get the latest version of the console.")
                        : isRouteErrorResponse(error)
                          ? new Error(`${error.status} ${error.statusText}`)
                          : error
                }
                onRetry={() => window.location.reload()}
            />
        </div>
    );
}
