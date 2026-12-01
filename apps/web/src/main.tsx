import { QueryClientProvider } from "@tanstack/react-query";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { RouterProvider } from "react-router/dom";
import { toast } from "sonner";
import { createRouter } from "@/app/router";
import { Toaster } from "@/components/ui/sonner";
import { TooltipProvider } from "@/components/ui/tooltip";
import { configureApi } from "@/lib/api/client";
import { errorMessage } from "@/lib/api/errors";
import { createQueryClient } from "@/lib/query-client";
import "./index.css";

const queryClient = createQueryClient();
const router = createRouter();

configureApi({
    onUnauthorized: () => {
        queryClient.clear();
        const { pathname, search } = window.location;
        if (pathname === "/login") return;
        const next = `${pathname}${search}`;
        void router.navigate(next === "/" ? "/login" : `/login?next=${encodeURIComponent(next)}`, {
            replace: true,
        });
    },
    onError: (error) => {
        // One toast per distinct message within a short window (refetches can repeat an error).
        toast.error(errorMessage(error), { id: `${error.status}:${error.code}:${error.message}` });
    },
});

const root = document.getElementById("root");
if (!root) throw new Error("#root missing");

createRoot(root).render(
    <StrictMode>
        <QueryClientProvider client={queryClient}>
            <TooltipProvider delayDuration={300}>
                <RouterProvider router={router} />
                <Toaster closeButton expand visibleToasts={3} position="bottom-right" />
            </TooltipProvider>
        </QueryClientProvider>
    </StrictMode>,
);
