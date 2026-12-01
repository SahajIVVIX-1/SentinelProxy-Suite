import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip";
import { actionTone, TONE_CLASSES, TONE_DOT, type Tone } from "@/lib/status";
import { cn } from "@/lib/utils";

export function CopyButton({
    value,
    label = "Copy",
    className,
}: {
    value: string;
    label?: string;
    className?: string;
}) {
    const [copied, setCopied] = useState(false);
    return (
        <button
            type="button"
            aria-label={`${label}: ${value}`}
            className={cn(
                "inline-flex size-6 shrink-0 items-center justify-center rounded text-muted-foreground opacity-0 transition-opacity outline-none group-hover/cell:opacity-100 hover:text-foreground focus-visible:opacity-100 focus-visible:ring-2 focus-visible:ring-ring/50",
                copied && "opacity-100",
                className,
            )}
            onClick={(event) => {
                event.stopPropagation();
                void navigator.clipboard?.writeText(value).then(() => {
                    setCopied(true);
                    setTimeout(() => setCopied(false), 1200);
                });
            }}
        >
            {copied ? (
                <Check className="size-3.5 text-allowed" aria-hidden />
            ) : (
                <Copy className="size-3.5" aria-hidden />
            )}
        </button>
    );
}

/** Monospace domain with truncation (full value in a tooltip) and a copy button. */
export function DomainCell({
    domain,
    className,
    maxWidth = "28rem",
}: {
    domain: string;
    className?: string;
    maxWidth?: string;
}) {
    return (
        <span className={cn("group/cell inline-flex max-w-full min-w-0 items-center gap-1", className)}>
            <Tooltip>
                <TooltipTrigger asChild>
                    <span className="truncate font-mono text-[0.8125rem]" style={{ maxWidth }} tabIndex={-1}>
                        {domain}
                    </span>
                </TooltipTrigger>
                <TooltipContent className="font-mono break-all">{domain}</TooltipContent>
            </Tooltip>
            <CopyButton value={domain} label="Copy domain" />
        </span>
    );
}

export function ActionBadge({ action, className }: { action: string; className?: string }) {
    return <ToneBadge tone={actionTone(action)} label={action} className={className} />;
}

/** "built-in" → "Built-in" (CSS `capitalize` would make it "Built-In"). */
export function sentenceCase(text: string): string {
    return text ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

export function ToneBadge({ tone, label, className }: { tone: Tone; label: string; className?: string }) {
    return (
        <span
            className={cn(
                "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium whitespace-nowrap",
                TONE_CLASSES[tone],
                className,
            )}
        >
            <span className={cn("size-1.5 rounded-full", TONE_DOT[tone])} aria-hidden />
            {sentenceCase(label)}
        </span>
    );
}

/** IP (linked to the client page), optional MAC and label. */
export function ClientCell({
    ip,
    mac,
    label,
    link = true,
    className,
}: {
    ip: string;
    mac?: string | null;
    label?: string | null;
    link?: boolean;
    className?: string;
}) {
    const ipNode = link ? (
        <Link
            to={`/clients/${encodeURIComponent(ip)}`}
            className="font-mono text-[0.8125rem] underline-offset-2 hover:text-primary hover:underline"
            onClick={(event) => event.stopPropagation()}
        >
            {ip}
        </Link>
    ) : (
        <span className="font-mono text-[0.8125rem]">{ip}</span>
    );
    return (
        <span className={cn("group/cell flex min-w-0 flex-col leading-tight", className)}>
            <span className="inline-flex items-center gap-1">
                {ipNode}
                {label ? <span className="truncate text-xs text-muted-foreground">· {label}</span> : null}
            </span>
            {mac ? <span className="font-mono text-[0.6875rem] text-muted-foreground">{mac}</span> : null}
        </span>
    );
}

export function Mono({ children, className }: { children: React.ReactNode; className?: string }) {
    return <span className={cn("font-mono text-[0.8125rem]", className)}>{children}</span>;
}
