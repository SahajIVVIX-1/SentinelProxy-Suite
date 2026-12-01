import { cn } from "@/lib/utils";
import { CopyButton } from "./cells";

/** Read-only, syntax-tinted JSON (no innerHTML: every token is a React text node). */
export function JsonViewer({ value, className }: { value: unknown; className?: string }) {
    const text = JSON.stringify(value, null, 2) ?? "null";
    return (
        <div className={cn("group/cell relative rounded-md border bg-muted/50", className)}>
            <CopyButton value={text} label="Copy JSON" className="absolute top-1.5 right-1.5" />
            <pre className="max-h-[60vh] overflow-auto p-3 font-mono text-xs leading-relaxed">
                <Node value={value} indent={0} />
            </pre>
        </div>
    );
}

function Node({ value, indent }: { value: unknown; indent: number }) {
    const pad = "  ".repeat(indent + 1);
    const closePad = "  ".repeat(indent);
    if (value === null || value === undefined) return <span className="text-muted-foreground">null</span>;
    if (typeof value === "string") return <span className="text-allowed">{JSON.stringify(value)}</span>;
    if (typeof value === "number") return <span className="text-info">{String(value)}</span>;
    if (typeof value === "boolean") return <span className="text-rewritten">{String(value)}</span>;
    if (Array.isArray(value)) {
        if (value.length === 0) return <span>[]</span>;
        return (
            <>
                {"[\n"}
                {value.map((item, i) => (
                    <span key={i}>
                        {pad}
                        <Node value={item} indent={indent + 1} />
                        {i < value.length - 1 ? ",\n" : "\n"}
                    </span>
                ))}
                {closePad}]
            </>
        );
    }
    const entries = Object.entries(value as Record<string, unknown>);
    if (entries.length === 0) return <span>{"{}"}</span>;
    return (
        <>
            {"{\n"}
            {entries.map(([key, item], i) => (
                <span key={key}>
                    {pad}
                    <span className="font-medium text-foreground">{JSON.stringify(key)}</span>:{" "}
                    <Node value={item} indent={indent + 1} />
                    {i < entries.length - 1 ? ",\n" : "\n"}
                </span>
            ))}
            {closePad}
            {"}"}
        </>
    );
}
