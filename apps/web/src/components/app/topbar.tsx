import { LogOut, Menu, Moon, Search, Sun, UserCircle } from "lucide-react";
import { Link, useNavigate } from "react-router";
import { Button } from "@/components/ui/button";
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { useTheme } from "@/hooks/use-theme";
import type { User } from "@/lib/api/types";
import { useLogout } from "@/queries/auth";
import { EnginePill } from "./engine-pill";
import { JobsIndicator } from "./jobs-indicator";

export function Topbar({
    user,
    onOpenNav,
    onOpenCommand,
}: {
    user: User;
    onOpenNav: () => void;
    onOpenCommand: () => void;
}) {
    const { theme, toggle } = useTheme();
    const logout = useLogout();
    const navigate = useNavigate();

    return (
        <header className="sticky top-0 z-30 flex h-14 items-center gap-2 border-b bg-background/85 px-3 backdrop-blur supports-[backdrop-filter]:bg-background/70 sm:px-4">
            <Button
                variant="ghost"
                size="icon"
                className="md:hidden"
                onClick={onOpenNav}
                aria-label="Open navigation"
            >
                <Menu aria-hidden />
            </Button>
            <button
                type="button"
                onClick={onOpenCommand}
                className="flex h-9 min-w-0 flex-1 items-center gap-2 rounded-md border bg-muted/50 px-3 text-sm text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50 sm:max-w-sm"
                aria-keyshortcuts="Control+K"
            >
                <Search className="size-4 shrink-0" aria-hidden />
                <span className="truncate">Search pages, domains, IPs…</span>
                <kbd className="ml-auto hidden rounded border bg-background px-1.5 font-mono text-[0.6875rem] sm:inline">
                    Ctrl K
                </kbd>
            </button>
            <div className="ml-auto flex items-center gap-1.5 sm:gap-2">
                <EnginePill />
                <JobsIndicator />
                <Button
                    variant="ghost"
                    size="icon"
                    onClick={toggle}
                    aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
                >
                    {theme === "dark" ? <Sun aria-hidden /> : <Moon aria-hidden />}
                </Button>
                <DropdownMenu>
                    <DropdownMenuTrigger asChild>
                        <Button variant="ghost" className="gap-2 px-2">
                            <span
                                aria-hidden
                                className="flex size-7 items-center justify-center rounded-full bg-primary/15 text-xs font-semibold text-primary uppercase"
                            >
                                {user.username.slice(0, 2)}
                            </span>
                            <span className="sr-only">Account menu for </span>
                            <span className="sr-only max-w-32 truncate text-sm lg:not-sr-only">
                                {user.username}
                            </span>
                        </Button>
                    </DropdownMenuTrigger>
                    <DropdownMenuContent align="end" className="w-56">
                        <DropdownMenuLabel className="font-normal">
                            <p className="truncate text-sm font-medium">{user.username}</p>
                            <p className="text-xs text-muted-foreground capitalize" data-testid="user-role">
                                {user.role}
                            </p>
                        </DropdownMenuLabel>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem asChild>
                            <Link to="/account">
                                <UserCircle aria-hidden /> Account
                            </Link>
                        </DropdownMenuItem>
                        <DropdownMenuItem
                            onSelect={() =>
                                logout.mutate(undefined, {
                                    onSettled: () => void navigate("/login", { replace: true }),
                                })
                            }
                        >
                            <LogOut aria-hidden /> Log out
                        </DropdownMenuItem>
                    </DropdownMenuContent>
                </DropdownMenu>
            </div>
        </header>
    );
}
