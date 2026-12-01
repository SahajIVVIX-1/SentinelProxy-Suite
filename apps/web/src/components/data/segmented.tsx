import { Link } from "react-router";
import { cn } from "@/lib/utils";

/**
 * Tab-styled switcher without the ARIA tabs pattern: views that are separate URLs use links
 * (aria-current), in-page views use toggle buttons (aria-pressed). Neither claims tab panels
 * that do not exist.
 */
const BAR = "inline-flex h-9 items-center rounded-lg bg-muted p-[3px] text-sm";
const ITEM =
    "inline-flex h-full items-center gap-1 rounded-md px-3 font-medium outline-none transition-colors focus-visible:ring-2 focus-visible:ring-ring/50";
const ACTIVE = "bg-background text-foreground shadow-sm";
const IDLE = "text-muted-foreground hover:text-foreground";

export function SegmentedLinks({
    label,
    items,
    active,
}: {
    label: string;
    items: { value: string; label: string; to: string }[];
    active: string;
}) {
    return (
        <nav aria-label={label}>
            <ul className={BAR}>
                {items.map((item) => (
                    <li key={item.value} className="h-full">
                        <Link
                            to={item.to}
                            aria-current={item.value === active ? "page" : undefined}
                            className={cn(ITEM, item.value === active ? ACTIVE : IDLE)}
                        >
                            {item.label}
                        </Link>
                    </li>
                ))}
            </ul>
        </nav>
    );
}

export function SegmentedButtons({
    label,
    items,
    value,
    onChange,
}: {
    label: string;
    items: { value: string; label: React.ReactNode }[];
    value: string;
    onChange: (value: string) => void;
}) {
    return (
        <fieldset className={BAR}>
            <legend className="sr-only">{label}</legend>
            {items.map((item) => (
                <button
                    key={item.value}
                    type="button"
                    aria-pressed={item.value === value}
                    onClick={() => onChange(item.value)}
                    className={cn(ITEM, item.value === value ? ACTIVE : IDLE)}
                >
                    {item.label}
                </button>
            ))}
        </fieldset>
    );
}
