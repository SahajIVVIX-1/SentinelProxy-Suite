import { PanelLeftClose, PanelLeftOpen, ShieldCheck } from "lucide-react";
import { NavLink } from "react-router";
import { ACCOUNT_ITEM, ANALYST_ITEM, type NavItem, visibleNav } from "@/app/nav";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { cn } from "@/lib/utils";

export function Brand({ collapsed }: { collapsed?: boolean }) {
    return (
        <div className={cn("flex h-14 items-center gap-2.5 px-4", collapsed && "justify-center px-0")}>
            <span className="flex size-8 shrink-0 items-center justify-center rounded-md bg-primary/15 text-primary">
                <ShieldCheck className="size-[18px]" aria-hidden />
            </span>
            {collapsed ? null : (
                <span className="leading-tight">
                    <span className="block text-sm font-semibold tracking-tight">SentinelProxy</span>
                    <span className="block text-[0.6875rem] text-muted-foreground">Security console</span>
                </span>
            )}
        </div>
    );
}

function Item({
    item,
    collapsed,
    onNavigate,
}: {
    item: NavItem;
    collapsed: boolean;
    onNavigate?: () => void;
}) {
    const Icon = item.icon;
    const base =
        "flex h-9 items-center gap-3 rounded-md px-2.5 text-sm font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50";
    if (item.disabled) {
        const content = (
            <span
                aria-disabled="true"
                className={cn(
                    base,
                    "cursor-not-allowed text-sidebar-foreground/70",
                    collapsed && "justify-center px-0",
                )}
            >
                <Icon className="size-4 shrink-0" aria-hidden />
                {collapsed ? <span className="sr-only">{item.title} (coming soon)</span> : null}
                {collapsed ? null : (
                    <>
                        <span className="truncate">{item.title}</span>
                        <span className="ml-auto rounded border border-sidebar-border px-1.5 py-px text-[0.625rem] font-semibold tracking-wide text-sidebar-foreground uppercase">
                            {item.badge ?? "Soon"}
                        </span>
                    </>
                )}
            </span>
        );
        return collapsed ? (
            <WithTooltip label={`${item.title} · coming soon`}>{content}</WithTooltip>
        ) : (
            content
        );
    }
    const link = (
        <NavLink
            to={item.to}
            end={item.to === "/"}
            onClick={onNavigate}
            className={({ isActive }) =>
                cn(
                    base,
                    collapsed && "justify-center px-0",
                    isActive
                        ? "bg-sidebar-accent text-sidebar-accent-foreground"
                        : "text-sidebar-foreground hover:bg-sidebar-accent/60 hover:text-sidebar-accent-foreground",
                )
            }
        >
            {({ isActive }) => (
                <>
                    <Icon className={cn("size-4 shrink-0", isActive && "text-primary")} aria-hidden />
                    {collapsed ? (
                        <span className="sr-only">{item.title}</span>
                    ) : (
                        <span className="truncate">{item.title}</span>
                    )}
                </>
            )}
        </NavLink>
    );
    return collapsed ? <WithTooltip label={item.title}>{link}</WithTooltip> : link;
}

function WithTooltip({ label, children }: { label: string; children: React.ReactElement }) {
    return (
        <Tooltip>
            <TooltipTrigger asChild>{children}</TooltipTrigger>
            <TooltipContent side="right">{label}</TooltipContent>
        </Tooltip>
    );
}

export function SidebarNav({
    isAdmin,
    collapsed = false,
    onNavigate,
}: {
    isAdmin: boolean;
    collapsed?: boolean;
    onNavigate?: () => void;
}) {
    return (
        <nav aria-label="Main" className="flex flex-1 flex-col gap-5 overflow-y-auto px-3 py-3">
            {visibleNav(isAdmin).map((group) => (
                <div key={group.title}>
                    {collapsed ? (
                        <div className="mx-2 mb-2 h-px bg-sidebar-border" aria-hidden />
                    ) : (
                        <p className="mb-1.5 px-2.5 text-[0.6875rem] font-semibold tracking-wider text-sidebar-foreground/80 uppercase">
                            {group.title}
                        </p>
                    )}
                    <ul className="space-y-0.5">
                        {group.items.map((item) => (
                            <li key={item.to}>
                                <Item item={item} collapsed={collapsed} onNavigate={onNavigate} />
                            </li>
                        ))}
                    </ul>
                </div>
            ))}
            <div className="mt-auto space-y-0.5 pt-2">
                <Item item={ANALYST_ITEM} collapsed={collapsed} />
                <Item item={ACCOUNT_ITEM} collapsed={collapsed} onNavigate={onNavigate} />
            </div>
        </nav>
    );
}

export function Sidebar({
    isAdmin,
    collapsed,
    onToggle,
}: {
    isAdmin: boolean;
    collapsed: boolean;
    onToggle: () => void;
}) {
    return (
        // The column spans the whole page (background + border); its contents stay pinned to the viewport.
        <aside
            className={cn(
                "hidden shrink-0 border-r border-sidebar-border bg-sidebar transition-[width] duration-200 md:block",
                collapsed ? "w-16" : "w-60",
            )}
        >
            <div className="sticky top-0 flex h-svh flex-col">
                <Brand collapsed={collapsed} />
                <SidebarNav isAdmin={isAdmin} collapsed={collapsed} />
                <div className={cn("border-t border-sidebar-border p-3", collapsed && "flex justify-center")}>
                    <button
                        type="button"
                        onClick={onToggle}
                        aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
                        aria-expanded={!collapsed}
                        className="flex h-8 items-center gap-2 rounded-md px-2 text-xs text-sidebar-foreground outline-none hover:bg-sidebar-accent focus-visible:ring-2 focus-visible:ring-ring/50"
                    >
                        {collapsed ? (
                            <PanelLeftOpen className="size-4" aria-hidden />
                        ) : (
                            <PanelLeftClose className="size-4" aria-hidden />
                        )}
                        {collapsed ? null : "Collapse"}
                    </button>
                </div>
            </div>
        </aside>
    );
}
