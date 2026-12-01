import { ArrowDown, ArrowUp, GripVertical } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/** Move `from` to `to` (both indices into the original array). */
export function moveItem<T>(items: readonly T[], from: number, to: number): T[] {
    const next = [...items];
    const [item] = next.splice(from, 1);
    if (item !== undefined) next.splice(Math.max(0, Math.min(to, next.length)), 0, item);
    return next;
}

/**
 * Reorderable list: drag the grip (native HTML5 drag and drop) or use the up/down buttons
 * (keyboard and screen-reader users). `onReorder` receives the new order once per change.
 */
export function SortableList<T>({
    items,
    getId,
    getLabel,
    render,
    onReorder,
    disabled,
    label,
}: {
    items: T[];
    getId: (item: T) => string | number;
    getLabel: (item: T) => string;
    render: (item: T, index: number) => ReactNode;
    onReorder: (next: T[]) => void;
    disabled?: boolean;
    label: string;
}) {
    const [dragging, setDragging] = useState<number | null>(null);
    const [over, setOver] = useState<number | null>(null);

    return (
        <ol aria-label={label} className="divide-y rounded-lg border bg-card">
            {items.map((item, index) => (
                // Drop target only; keyboard users reorder with the up/down buttons in the same row.
                // oxlint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
                <li
                    key={getId(item)}
                    data-testid="sortable-item"
                    onDragOver={(event) => {
                        if (dragging === null) return;
                        event.preventDefault();
                        setOver(index);
                    }}
                    onDrop={(event) => {
                        event.preventDefault();
                        if (dragging !== null && dragging !== index)
                            onReorder(moveItem(items, dragging, index));
                        setDragging(null);
                        setOver(null);
                    }}
                    className={cn(
                        "flex items-center gap-2 px-2 py-2 transition-colors sm:gap-3 sm:px-3",
                        dragging === index && "opacity-50",
                        over === index && dragging !== null && dragging !== index && "bg-primary/8",
                    )}
                >
                    {disabled ? (
                        <span className="tabular w-5 text-center text-xs text-muted-foreground">
                            {index + 1}
                        </span>
                    ) : (
                        <span
                            draggable
                            onDragStart={(event) => {
                                setDragging(index);
                                event.dataTransfer.effectAllowed = "move";
                                event.dataTransfer.setData("text/plain", String(getId(item)));
                            }}
                            onDragEnd={() => {
                                setDragging(null);
                                setOver(null);
                            }}
                            className="cursor-grab text-muted-foreground active:cursor-grabbing"
                            aria-hidden
                            title="Drag to reorder"
                        >
                            <GripVertical className="size-4" />
                        </span>
                    )}
                    <div className="min-w-0 flex-1">{render(item, index)}</div>
                    {disabled ? null : (
                        <span className="flex shrink-0 flex-col sm:flex-row">
                            <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="size-7"
                                disabled={index === 0}
                                aria-label={`Move ${getLabel(item)} up`}
                                onClick={() => onReorder(moveItem(items, index, index - 1))}
                            >
                                <ArrowUp aria-hidden />
                            </Button>
                            <Button
                                type="button"
                                variant="ghost"
                                size="icon"
                                className="size-7"
                                disabled={index === items.length - 1}
                                aria-label={`Move ${getLabel(item)} down`}
                                onClick={() => onReorder(moveItem(items, index, index + 1))}
                            >
                                <ArrowDown aria-hidden />
                            </Button>
                        </span>
                    )}
                </li>
            ))}
        </ol>
    );
}
