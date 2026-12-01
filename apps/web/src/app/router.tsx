import { createBrowserRouter, type RouteObject } from "react-router";
import { AppLayout } from "@/components/app/app-layout";
import { RouteError } from "@/pages/route-error";

/** Each page is its own chunk (route-level code splitting). */
const page = (load: () => Promise<{ default: React.ComponentType }>) => async () => ({
    Component: (await load()).default,
});

/** Admin-only pages: viewers get an explanation instead (the API enforces it regardless). */
const admin = (load: () => Promise<{ default: React.ComponentType }>) => async () => {
    const [{ default: Page }, { AdminOnly }] = await Promise.all([load(), import("@/pages/admin-only")]);
    return { Component: () => <AdminOnly>{<Page />}</AdminOnly> };
};

export const routes: RouteObject[] = [
    { path: "/login", lazy: page(() => import("@/pages/login")), errorElement: <RouteError /> },
    {
        path: "/",
        element: <AppLayout />,
        errorElement: <RouteError />,
        children: [
            { index: true, lazy: page(() => import("@/pages/overview")) },
            { path: "live", lazy: page(() => import("@/pages/live")) },
            { path: "logs", lazy: page(() => import("@/pages/logs")) },
            { path: "logs/:kind", lazy: page(() => import("@/pages/logs")) },
            { path: "clients", lazy: page(() => import("@/pages/clients")) },
            { path: "clients/:ip", lazy: page(() => import("@/pages/client-detail")) },
            { path: "account", lazy: page(() => import("@/pages/account")) },
            { path: "blocklists", lazy: page(() => import("@/pages/blocklists")) },
            { path: "adaptive", lazy: page(() => import("@/pages/adaptive")) },
            { path: "policies", lazy: page(() => import("@/pages/policies")) },
            { path: "dns", lazy: page(() => import("@/pages/dns")) },
            { path: "proxy", lazy: page(() => import("@/pages/proxy")) },
            { path: "users", lazy: admin(() => import("@/pages/users")) },
            { path: "audit", lazy: admin(() => import("@/pages/audit")) },
            { path: "system", lazy: admin(() => import("@/pages/system")) },
            { path: "*", lazy: page(() => import("@/pages/not-found")) },
        ],
    },
];

export function createRouter() {
    return createBrowserRouter(routes);
}
