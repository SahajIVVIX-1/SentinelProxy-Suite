import { Link } from "react-router";
import { EmptyState } from "@/components/data/states";
import { Button } from "@/components/ui/button";

export default function NotFoundPage() {
    return (
        <EmptyState
            className="mt-10"
            title="Page not found"
            description="This address does not match any page."
            action={
                <Button asChild variant="outline" size="sm">
                    <Link to="/">Back to Overview</Link>
                </Button>
            }
        />
    );
}
