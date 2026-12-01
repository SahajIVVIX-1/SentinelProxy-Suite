import { Construction, ShieldAlert } from "lucide-react";
import { useEffect } from "react";
import { PageHeader } from "@/components/data/page-header";
import { EmptyState } from "@/components/data/states";
import { useIsAdmin } from "@/queries/auth";

/** Routes that exist now and get their real UI in Step 5b. */
export function Placeholder({ title, adminOnly = false }: { title: string; adminOnly?: boolean }) {
    const isAdmin = useIsAdmin();
    useEffect(() => {
        document.title = `${title} · SentinelProxy`;
    }, [title]);
    const blocked = adminOnly && !isAdmin;
    return (
        <div className="space-y-6">
            <PageHeader title={title} />
            {blocked ? (
                <EmptyState
                    icon={<ShieldAlert aria-hidden />}
                    title="Admins only"
                    description="Your account has the viewer role. Ask an admin if you need access."
                />
            ) : (
                <EmptyState
                    icon={<Construction aria-hidden />}
                    title="Built in Step 5b"
                    description={`The ${title} page is part of the next step. The API endpoints already exist.`}
                />
            )}
        </div>
    );
}
