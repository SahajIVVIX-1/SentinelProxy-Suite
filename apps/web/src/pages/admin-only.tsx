import { ShieldAlert } from "lucide-react";
import type { ReactNode } from "react";
import { EmptyState } from "@/components/data/states";
import { useIsAdmin, useMe } from "@/queries/auth";

/** Wraps admin pages: viewers see why they cannot open them (the API also returns 403). */
export function AdminOnly({ children }: { children: ReactNode }) {
    const me = useMe();
    const isAdmin = useIsAdmin();
    if (me.isPending) return null;
    if (!isAdmin) {
        return (
            <EmptyState
                className="mt-6"
                icon={<ShieldAlert aria-hidden />}
                title="Admins only"
                description="Your account has the viewer role. Ask an admin if you need access."
            />
        );
    }
    return <>{children}</>;
}
