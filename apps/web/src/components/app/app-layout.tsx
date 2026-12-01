import { lazy, Suspense, useEffect, useState } from "react";
import { Navigate, Outlet, useLocation } from "react-router";
import { Sheet, SheetContent, SheetDescription, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { ApiError } from "@/lib/api/errors";
import { useConfigEvents } from "@/hooks/use-config-events";
import { useMe } from "@/queries/auth";
import { Brand, Sidebar, SidebarNav } from "./sidebar";
import { Topbar } from "./topbar";

const COLLAPSE_KEY = "sentinel-sidebar-collapsed";
// cmdk + its dialog load on first use (Ctrl+K or the search button), not with the shell.
const CommandPalette = lazy(() => import("./command-palette").then((m) => ({ default: m.CommandPalette })));

function readCollapsed(): boolean {
    try {
        return localStorage.getItem(COLLAPSE_KEY) === "1";
    } catch {
        return false;
    }
}

/** Authenticated shell: sidebar + topbar + routed page. Unauthenticated users go to /login. */
export function AppLayout() {
    const me = useMe();
    const location = useLocation();
    const [collapsed, setCollapsed] = useState(readCollapsed);
    const [navOpen, setNavOpen] = useState(false);
    const [commandOpen, setCommandOpen] = useState(false);
    const [commandLoaded, setCommandLoaded] = useState(false);
    useConfigEvents(me.data?.user.username);

    useEffect(() => {
        if (commandLoaded) return;
        const onKey = (event: KeyboardEvent) => {
            if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
                event.preventDefault();
                setCommandLoaded(true);
                setCommandOpen(true);
            }
        };
        window.addEventListener("keydown", onKey);
        return () => window.removeEventListener("keydown", onKey);
    }, [commandLoaded]);

    if (me.isPending) return <ShellSkeleton />;
    if (me.isError || !me.data) {
        const next = `${location.pathname}${location.search}`;
        if (me.error instanceof ApiError && me.error.status !== 401) {
            return <Navigate to={`/login?next=${encodeURIComponent(next)}&error=${me.error.code}`} replace />;
        }
        return <Navigate to={next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`} replace />;
    }
    const user = me.data.user;
    const isAdmin = user.role === "admin";

    return (
        <div className="flex min-h-svh">
            <a
                href="#main"
                className="sr-only z-50 rounded bg-primary px-3 py-2 text-primary-foreground focus:not-sr-only focus:fixed focus:top-2 focus:left-2"
            >
                Skip to content
            </a>
            <Sidebar
                isAdmin={isAdmin}
                collapsed={collapsed}
                onToggle={() => {
                    setCollapsed((value) => {
                        try {
                            localStorage.setItem(COLLAPSE_KEY, value ? "0" : "1");
                        } catch {
                            /* ignore */
                        }
                        return !value;
                    });
                }}
            />
            <Sheet open={navOpen} onOpenChange={setNavOpen}>
                <SheetContent side="left" className="w-72 gap-0 bg-sidebar p-0">
                    <SheetTitle className="sr-only">Navigation</SheetTitle>
                    <SheetDescription className="sr-only">Main navigation</SheetDescription>
                    <Brand />
                    <SidebarNav isAdmin={isAdmin} onNavigate={() => setNavOpen(false)} />
                </SheetContent>
            </Sheet>
            <div className="flex min-w-0 flex-1 flex-col">
                <Topbar
                    user={user}
                    onOpenNav={() => setNavOpen(true)}
                    onOpenCommand={() => {
                        setCommandLoaded(true);
                        setCommandOpen(true);
                    }}
                />
                <main
                    id="main"
                    tabIndex={-1}
                    className="mx-auto w-full max-w-[1600px] flex-1 px-4 py-5 outline-none sm:px-6 lg:py-6"
                >
                    <Outlet />
                </main>
            </div>
            {commandLoaded ? (
                <Suspense fallback={null}>
                    <CommandPalette open={commandOpen} onOpenChange={setCommandOpen} isAdmin={isAdmin} />
                </Suspense>
            ) : null}
        </div>
    );
}

function ShellSkeleton() {
    return (
        <div className="flex min-h-svh" aria-busy="true" aria-label="Loading SentinelProxy">
            <div className="hidden w-60 border-r bg-sidebar md:block" />
            <div className="flex-1 space-y-4 p-6">
                <Skeleton className="h-8 w-48" />
                <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
                    {Array.from({ length: 4 }, (_, i) => (
                        <Skeleton key={i} className="h-28" />
                    ))}
                </div>
                <Skeleton className="h-72" />
            </div>
        </div>
    );
}
