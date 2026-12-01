import { useVirtualizer } from "@tanstack/react-virtual";
import { type ReactNode, useRef } from "react";
import { cn } from "@/lib/utils";

export interface VirtualColumn<T> {
    id: string;
    header: string;
    /** CSS width of the column, e.g. "8rem"; omit to share the remaining space. */
    width?: string;
    cell: (row: T) => ReactNode;
    className?: string;
    /** Hide below this breakpoint. */
    hideBelow?: "sm" | "md" | "lg";
}

const HIDE: Record<NonNullable<VirtualColumn<unknown>["hideBelow"]>, string> = {
    sm: "hidden sm:table-cell",
    md: "hidden md:table-cell",
    lg: "hidden lg:table-cell",
};

/**
 * A real <table> for thousands of live rows: only the visible rows are rendered, with spacer
 * rows above and below keeping the scroll height right (so screen readers get native table
 * semantics and keyboard users can scroll the focusable region).
 */
export function VirtualTable<T>({
    rows,
    columns,
    getKey,
    onRowClick,
    rowHeight = 40,
    height = "calc(100svh - 19rem)",
    label,
    empty,
    className,
}: {
    rows: T[];
    columns: VirtualColumn<T>[];
    getKey: (row: T, index: number) => string;
    onRowClick?: (row: T) => void;
    rowHeight?: number;
    height?: string;
    label: string;
    empty?: ReactNode;
    className?: string;
}) {
    const parentRef = useRef<HTMLElement>(null);
    const virtualizer = useVirtualizer({
        count: rows.length,
        getScrollElement: () => parentRef.current,
        estimateSize: () => rowHeight,
        overscan: 12,
    });
    const items = virtualizer.getVirtualItems();
    const top = items[0]?.start ?? 0;
    const bottom = virtualizer.getTotalSize() - (items.at(-1)?.end ?? 0);

    const header = (
        <thead className="sticky top-0 z-10 bg-muted">
            <tr className="border-b">
                {columns.map((c) => (
                    <th
                        key={c.id}
                        scope="col"
                        style={c.width ? { width: c.width } : undefined}
                        className={cn(
                            "h-9 px-3 text-left text-xs font-medium tracking-wide text-muted-foreground uppercase",
                            c.hideBelow && HIDE[c.hideBelow],
                        )}
                    >
                        {c.header}
                    </th>
                ))}
            </tr>
        </thead>
    );

    if (rows.length === 0) {
        return (
            <div className={cn("text-sm", className)}>
                <table className="w-full table-fixed border-collapse" aria-label={label}>
                    {header}
                </table>
                {empty}
            </div>
        );
    }

    return (
        <section
            ref={parentRef}
            aria-label={`${label} (scrollable)`}
            tabIndex={0}
            className={cn(
                "overflow-auto text-sm outline-none focus-visible:ring-2 focus-visible:ring-ring/50",
                className,
            )}
            style={{ height }}
        >
            <table
                className="w-full table-fixed border-collapse"
                aria-label={label}
                aria-rowcount={rows.length + 1}
            >
                {header}
                <tbody>
                    {top > 0 ? (
                        <tr aria-hidden="true">
                            <td
                                colSpan={columns.length}
                                style={{ height: top, padding: 0 }}
                                aria-hidden="true"
                            />
                        </tr>
                    ) : null}
                    {items.map((item) => {
                        const row = rows[item.index] as T;
                        return (
                            <tr
                                key={getKey(row, item.index)}
                                aria-rowindex={item.index + 2}
                                data-testid="live-row"
                                tabIndex={onRowClick ? 0 : undefined}
                                onClick={onRowClick ? () => onRowClick(row) : undefined}
                                onKeyDown={
                                    onRowClick
                                        ? (event) => {
                                              if (event.key === "Enter") onRowClick(row);
                                          }
                                        : undefined
                                }
                                className={cn(
                                    "border-b outline-none hover:bg-muted/50 focus-visible:bg-muted/60",
                                    onRowClick && "cursor-pointer",
                                )}
                                style={{ height: rowHeight }}
                            >
                                {columns.map((c) => (
                                    <td
                                        key={c.id}
                                        className={cn(
                                            "overflow-hidden px-3 py-0 align-middle",
                                            c.hideBelow && HIDE[c.hideBelow],
                                            c.className,
                                        )}
                                    >
                                        {c.cell(row)}
                                    </td>
                                ))}
                            </tr>
                        );
                    })}
                    {bottom > 0 ? (
                        <tr aria-hidden="true">
                            <td
                                colSpan={columns.length}
                                style={{ height: bottom, padding: 0 }}
                                aria-hidden="true"
                            />
                        </tr>
                    ) : null}
                </tbody>
            </table>
        </section>
    );
}
