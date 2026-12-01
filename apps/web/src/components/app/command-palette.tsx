import { Globe, MonitorSmartphone, Search } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { ACCOUNT_ITEM, visibleNav } from "@/app/nav";
import {
    CommandDialog,
    CommandEmpty,
    CommandGroup,
    CommandInput,
    CommandItem,
    CommandList,
    CommandSeparator,
} from "@/components/ui/command";

const IP_RE = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+:[0-9a-f:]*$/i;

/** Ctrl/⌘+K: jump to a page, or search a domain / client IP in the logs. */
export function CommandPalette({
    open,
    onOpenChange,
    isAdmin,
}: {
    open: boolean;
    onOpenChange: (open: boolean) => void;
    isAdmin: boolean;
}) {
    const navigate = useNavigate();
    const [query, setQuery] = useState("");

    useEffect(() => {
        const onKey = (event: KeyboardEvent) => {
            if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === "k") {
                event.preventDefault();
                onOpenChange(!open);
            }
        };
        window.addEventListener("keydown", onKey);
        return () => window.removeEventListener("keydown", onKey);
    }, [open, onOpenChange]);

    const go = (to: string) => {
        onOpenChange(false);
        setQuery("");
        void navigate(to);
    };
    const term = query.trim();
    const isIp = IP_RE.test(term);

    return (
        <CommandDialog
            open={open}
            onOpenChange={onOpenChange}
            title="Command palette"
            description="Jump to a page or search the logs"
        >
            <CommandInput
                placeholder="Go to a page, or search a domain or IP…"
                value={query}
                onValueChange={setQuery}
            />
            <CommandList>
                <CommandEmpty>No pages match.</CommandEmpty>
                {term ? (
                    <CommandGroup heading="Search logs">
                        {isIp ? (
                            <CommandItem
                                value={`client ${term}`}
                                onSelect={() => go(`/clients/${encodeURIComponent(term)}`)}
                            >
                                <MonitorSmartphone aria-hidden /> Open client{" "}
                                <span className="font-mono">{term}</span>
                            </CommandItem>
                        ) : null}
                        <CommandItem
                            value={`dns logs ${term}`}
                            onSelect={() =>
                                go(
                                    `/logs/dns?${new URLSearchParams(isIp ? { client_ip: term } : { domain: term }).toString()}`,
                                )
                            }
                        >
                            <Search aria-hidden /> DNS logs {isIp ? "from" : "for"}{" "}
                            <span className="font-mono">{term}</span>
                        </CommandItem>
                        {isIp ? null : (
                            <CommandItem
                                value={`proxy logs ${term}`}
                                onSelect={() =>
                                    go(`/logs/proxy?${new URLSearchParams({ domain: term }).toString()}`)
                                }
                            >
                                <Globe aria-hidden /> Proxy logs for <span className="font-mono">{term}</span>
                            </CommandItem>
                        )}
                    </CommandGroup>
                ) : null}
                {term ? <CommandSeparator /> : null}
                {visibleNav(isAdmin).map((group) => (
                    <CommandGroup key={group.title} heading={group.title}>
                        {group.items.map((item) => (
                            <CommandItem
                                key={item.to}
                                value={`${item.title} ${(item.keywords ?? []).join(" ")}`}
                                onSelect={() => go(item.to)}
                            >
                                <item.icon aria-hidden /> {item.title}
                            </CommandItem>
                        ))}
                    </CommandGroup>
                ))}
                <CommandGroup heading="You">
                    <CommandItem
                        value={`${ACCOUNT_ITEM.title} password sessions`}
                        onSelect={() => go(ACCOUNT_ITEM.to)}
                    >
                        <ACCOUNT_ITEM.icon aria-hidden /> {ACCOUNT_ITEM.title}
                    </CommandItem>
                </CommandGroup>
            </CommandList>
        </CommandDialog>
    );
}
