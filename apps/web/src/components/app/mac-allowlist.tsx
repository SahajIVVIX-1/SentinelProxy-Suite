import { zodResolver } from "@hookform/resolvers/zod";
import { Loader2, Plus, Trash2 } from "lucide-react";
import { useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { Mono } from "@/components/data/cells";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import { FormField, SectionCard } from "@/components/data/form";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/data/states";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { applyApiErrors } from "@/lib/form-errors";
import { formatRelative } from "@/lib/format";
import { type AdminUser, type MacEntry, useMacAllowlist, useMacMutations } from "@/queries/manage";

/**
 * Login device binding (v1 "MAC allowlist"): users with entries can only sign in from those devices.
 * The engine reports client MACs; users without entries are not restricted.
 */
export function MacAllowlistSection({ users }: { users: AdminUser[] }) {
    const list = useMacAllowlist();
    const m = useMacMutations();
    const [adding, setAdding] = useState(false);
    const [removing, setRemoving] = useState<MacEntry | null>(null);
    const items = list.data?.items ?? [];
    return (
        <SectionCard
            title="Login device binding"
            description="Users with entries here can only sign in from these devices (matched by MAC address). Users without entries are not restricted."
            actions={
                <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
                    <Plus aria-hidden /> Bind a device
                </Button>
            }
        >
            {list.isPending ? (
                <TableSkeleton rows={2} columns={3} />
            ) : list.isError ? (
                <ErrorState error={list.error} onRetry={() => void list.refetch()} />
            ) : items.length === 0 ? (
                <EmptyState
                    title="No device bindings"
                    description="Everyone can sign in from any device."
                    className="border-0"
                />
            ) : (
                <Table aria-label="Login device bindings">
                    <TableHeader>
                        <TableRow className="hover:bg-transparent">
                            {["User", "MAC address", "Description", "Added", ""].map((h) => (
                                <TableHead
                                    key={h || "actions"}
                                    className="text-xs font-medium tracking-wide text-muted-foreground uppercase"
                                >
                                    {h || <span className="sr-only">Actions</span>}
                                </TableHead>
                            ))}
                        </TableRow>
                    </TableHeader>
                    <TableBody>
                        {items.map((e) => (
                            <TableRow key={e.id}>
                                <TableCell className="font-medium">{e.username}</TableCell>
                                <TableCell>
                                    <Mono>{e.mac}</Mono>
                                </TableCell>
                                <TableCell className="text-muted-foreground">
                                    {e.description || "—"}
                                </TableCell>
                                <TableCell className="text-muted-foreground">
                                    {formatRelative(e.created_at)}
                                </TableCell>
                                <TableCell className="text-right">
                                    <Button
                                        variant="ghost"
                                        size="icon"
                                        aria-label={`Remove ${e.mac} for ${e.username}`}
                                        onClick={() => setRemoving(e)}
                                    >
                                        <Trash2 aria-hidden />
                                    </Button>
                                </TableCell>
                            </TableRow>
                        ))}
                    </TableBody>
                </Table>
            )}
            {adding ? <BindDialog users={users} onClose={() => setAdding(false)} /> : null}
            <ConfirmDialog
                open={!!removing}
                onOpenChange={(open) => !open && setRemoving(null)}
                title={`Remove ${removing?.mac}?`}
                description={`${removing?.username} can no longer sign in from this device (or from any device, if it was their last binding).`}
                confirmLabel="Remove binding"
                pending={m.remove.isPending}
                onConfirm={() =>
                    removing &&
                    m.remove.mutate(removing.id, {
                        onSuccess: () => {
                            toast.success("Binding removed");
                            setRemoving(null);
                        },
                    })
                }
            />
        </SectionCard>
    );
}

const MAC = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const bindSchema = z.object({
    user_id: z.string().min(1, "Choose a user"),
    mac: z.string().trim().regex(MAC, "Format aa:bb:cc:dd:ee:ff"),
    description: z.string().max(200),
});
type BindForm = z.infer<typeof bindSchema>;

function BindDialog({ users, onClose }: { users: AdminUser[]; onClose: () => void }) {
    const m = useMacMutations();
    const form = useForm<BindForm>({
        resolver: zodResolver(bindSchema),
        defaultValues: { user_id: "", mac: "", description: "" },
    });
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.add.mutate(
            { user_id: Number(v.user_id), mac: v.mac, description: v.description },
            {
                onSuccess: () => {
                    toast.success("Device bound");
                    onClose();
                },
                onError: (err) => applyApiErrors(err, form.setError, ["user_id", "mac", "description"]),
            },
        ),
    );
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Bind a device to a user</DialogTitle>
                    <DialogDescription>Find a device's MAC on the Clients page.</DialogDescription>
                </DialogHeader>
                <form id="bind-form" onSubmit={submit} noValidate className="grid gap-4">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <FormField label="User" error={e.user_id?.message}>
                        {(p) => (
                            <Controller
                                control={form.control}
                                name="user_id"
                                render={({ field }) => (
                                    <Select value={field.value} onValueChange={field.onChange}>
                                        <SelectTrigger id={p.id} className="w-full" aria-invalid={p.invalid}>
                                            <SelectValue placeholder="Choose…" />
                                        </SelectTrigger>
                                        <SelectContent>
                                            {users.map((u) => (
                                                <SelectItem key={u.id} value={String(u.id)}>
                                                    {u.username}
                                                </SelectItem>
                                            ))}
                                        </SelectContent>
                                    </Select>
                                )}
                            />
                        )}
                    </FormField>
                    <FormField label="MAC address" error={e.mac?.message}>
                        {(p) => (
                            <Input
                                id={p.id}
                                className="font-mono"
                                placeholder="aa:bb:cc:dd:ee:ff"
                                aria-invalid={p.invalid}
                                {...form.register("mac")}
                            />
                        )}
                    </FormField>
                    <FormField label="Description" optional error={e.description?.message}>
                        {(p) => (
                            <Input id={p.id} placeholder="Work laptop" {...form.register("description")} />
                        )}
                    </FormField>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="bind-form" disabled={m.add.isPending}>
                        {m.add.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null} Bind
                        device
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}
