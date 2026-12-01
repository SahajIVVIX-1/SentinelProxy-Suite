import { useState, type ReactNode } from "react";
import { Button } from "@/components/ui/button";
import {
    Dialog,
    DialogContent,
    DialogDescription,
    DialogFooter,
    DialogHeader,
    DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/**
 * Confirmation for destructive actions. With `confirmText`, the user must type it exactly
 * (e.g. a username or "DELETE") before the button enables.
 */
export function ConfirmDialog({
    open,
    onOpenChange,
    title,
    description,
    confirmLabel = "Confirm",
    confirmText,
    destructive = true,
    pending = false,
    onConfirm,
}: {
    open: boolean;
    onOpenChange: (open: boolean) => void;
    title: string;
    description?: ReactNode;
    confirmLabel?: string;
    confirmText?: string;
    destructive?: boolean;
    pending?: boolean;
    onConfirm: () => void;
}) {
    const [typed, setTyped] = useState("");
    const ready = !confirmText || typed === confirmText;
    return (
        <Dialog
            open={open}
            onOpenChange={(next) => {
                if (!next) setTyped("");
                onOpenChange(next);
            }}
        >
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>{title}</DialogTitle>
                    {description ? <DialogDescription>{description}</DialogDescription> : null}
                </DialogHeader>
                {confirmText ? (
                    <div className="grid gap-2">
                        <Label htmlFor="confirm-text">
                            Type <span className="font-mono font-semibold">{confirmText}</span> to confirm
                        </Label>
                        <Input
                            id="confirm-text"
                            autoComplete="off"
                            spellCheck={false}
                            value={typed}
                            onChange={(event) => setTyped(event.target.value)}
                        />
                    </div>
                ) : null}
                <DialogFooter>
                    <Button variant="outline" onClick={() => onOpenChange(false)}>
                        Cancel
                    </Button>
                    <Button
                        variant={destructive ? "destructive" : "default"}
                        disabled={!ready || pending}
                        onClick={() => onConfirm()}
                    >
                        {pending ? "Working…" : confirmLabel}
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}
