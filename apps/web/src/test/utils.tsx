import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render } from "@testing-library/react";
import type { ReactElement, ReactNode } from "react";
import { createMemoryRouter, RouterProvider } from "react-router";
import { TooltipProvider } from "@/components/ui/tooltip";

export function testQueryClient(): QueryClient {
    return new QueryClient({
        defaultOptions: { queries: { retry: false, gcTime: 0 }, mutations: { retry: false } },
    });
}

export function Providers({ children, client }: { children: ReactNode; client?: QueryClient }) {
    return (
        <QueryClientProvider client={client ?? testQueryClient()}>
            <TooltipProvider>{children}</TooltipProvider>
        </QueryClientProvider>
    );
}

/** Render `element` at `path` inside a memory router, with query + tooltip providers. */
export function renderRoute(
    element: ReactElement,
    { path = "/", route = "/" }: { path?: string; route?: string } = {},
) {
    const client = testQueryClient();
    const router = createMemoryRouter(
        [
            { path, element },
            { path: "*", element: <div data-testid="elsewhere" /> },
        ],
        { initialEntries: [route] },
    );
    const utils = render(
        <Providers client={client}>
            <RouterProvider router={router} />
        </Providers>,
    );
    return { ...utils, router, client };
}
