import { createBrowserRouter, type RouteObject } from "react-router";
import { AppLayout } from "@/components/app/app-layout";
import { RouteError } from "@/pages/route-error";

/** Each page is its own chunk (route-level code splitting). */
const page = (load: () => Promise<{ default: React.ComponentType }>) => async () => ({
    Component: (await load()).default,
});

const placeholder = (title: string, adminOnly = false) => ({
    lazy: async () => {
        const { Placeholder } = await import("@/pages/placeholder");
        return { Component: () => <Placeholder title={title} adminOnly={adminOnly} /> };
    },
});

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
            { path: "blocklists", ...placeholder("Blocklists") },
            { path: "adaptive", ...placeholder("Adaptive") },
            { path: "policies", ...placeholder("Policies") },
            { path: "dns", ...placeholder("DNS") },
            { path: "proxy", ...placeholder("Proxy") },
            { path: "users", ...placeholder("Users", true) },
            { path: "audit", ...placeholder("Audit", true) },
            { path: "system", ...placeholder("System", true) },
            { path: "*", lazy: page(() => import("@/pages/not-found")) },
        ],
    },
];

export function createRouter() {
    return createBrowserRouter(routes);
}
