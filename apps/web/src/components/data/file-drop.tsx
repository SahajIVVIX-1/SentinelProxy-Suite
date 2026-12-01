import { FileUp } from "lucide-react";
import { useId, useRef, useState } from "react";
import { formatBytes } from "@/lib/format";
import { cn } from "@/lib/utils";

/** Drag-and-drop file picker (also a normal file input for keyboard users). */
export function FileDrop({
    onFile,
    accept = ".txt,.hosts,.list,.csv,text/plain",
    maxBytes = 50 * 1024 * 1024,
    disabled,
    file,
}: {
    onFile: (file: File | null) => void;
    accept?: string;
    maxBytes?: number;
    disabled?: boolean;
    file: File | null;
}) {
    const id = useId();
    const input = useRef<HTMLInputElement>(null);
    const [over, setOver] = useState(false);
    const [error, setError] = useState<string | null>(null);

    const take = (picked: File | undefined) => {
        if (!picked) return;
        if (picked.size > maxBytes) {
            setError(`${picked.name} is ${formatBytes(picked.size)}; the limit is ${formatBytes(maxBytes)}.`);
            onFile(null);
            return;
        }
        setError(null);
        onFile(picked);
    };

    return (
        <div>
            {/* Drop zone on the file input's label; the input itself stays keyboard-accessible. */}
            {/* oxlint-disable-next-line jsx-a11y/no-noninteractive-element-interactions */}
            <label
                htmlFor={id}
                onDragOver={(event) => {
                    event.preventDefault();
                    if (!disabled) setOver(true);
                }}
                onDragLeave={() => setOver(false)}
                onDrop={(event) => {
                    event.preventDefault();
                    setOver(false);
                    if (!disabled) take(event.dataTransfer.files[0]);
                }}
                className={cn(
                    "flex cursor-pointer flex-col items-center justify-center gap-2 rounded-lg border-2 border-dashed px-6 py-8 text-center transition-colors",
                    over ? "border-primary bg-primary/8" : "border-border hover:bg-muted/50",
                    disabled && "cursor-not-allowed opacity-60",
                )}
            >
                <FileUp className="size-6 text-muted-foreground" aria-hidden />
                {file ? (
                    <span className="text-sm">
                        <span className="font-medium">{file.name}</span>{" "}
                        <span className="text-muted-foreground">({formatBytes(file.size)})</span>
                    </span>
                ) : (
                    <span className="text-sm">
                        <span className="font-medium text-primary">Choose a file</span> or drop it here
                    </span>
                )}
                <span className="text-xs text-muted-foreground">
                    Hosts files, plain domain lists or adblock lists · up to {formatBytes(maxBytes)}
                </span>
            </label>
            <input
                ref={input}
                id={id}
                type="file"
                accept={accept}
                className="sr-only"
                disabled={disabled}
                onChange={(event) => take(event.target.files?.[0])}
            />
            {error ? (
                <p className="mt-1 text-xs text-blocked" role="alert">
                    {error}
                </p>
            ) : null}
        </div>
    );
}
