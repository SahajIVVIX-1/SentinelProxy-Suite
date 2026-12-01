import { zodResolver } from "@hookform/resolvers/zod";
import {
    KeyRound,
    Loader2,
    LogOut,
    MonitorSmartphone,
    MoreHorizontal,
    ShieldAlert,
    Trash2,
    UserPlus,
} from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { MacAllowlistSection } from "@/components/app/mac-allowlist";
import { ToneBadge } from "@/components/data/cells";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import { FormField, InfoTip } from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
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
import {
    DropdownMenu,
    DropdownMenuContent,
    DropdownMenuItem,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { errorMessage } from "@/lib/api/errors";
import { applyApiErrors } from "@/lib/form-errors";
import { formatDateTime, formatRelative } from "@/lib/format";
import { passwordChecks } from "@/pages/account";
import { useMe } from "@/queries/auth";
import { type AdminUser, useUserMutations, useUserSessions, useUsers } from "@/queries/manage";

/** Why an action is not allowed on this user (mirrors the API's self/last-admin protection). */
export function protection(
    user: Pick<AdminUser, "id" | "role" | "disabled">,
    meId: number | undefined,
    activeAdmins: number,
) {
    const self = user.id === meId;
    const lastAdmin = user.role === "admin" && !user.disabled && activeAdmins <= 1;
    return {
        demote: self
            ? "You cannot change your own role."
            : lastAdmin
              ? "The last active admin cannot be demoted."
              : null,
        disable: self
            ? "You cannot disable your own account."
            : lastAdmin
              ? "The last active admin cannot be disabled."
              : null,
        remove: self
            ? "You cannot delete your own account."
            : lastAdmin
              ? "The last active admin cannot be deleted."
              : null,
    };
}

export default function UsersPage() {
    const me = useMe();
    const users = useUsers();
    const m = useUserMutations();
    const [creating, setCreating] = useState(false);
    const [resetting, setResetting] = useState<AdminUser | null>(null);
    const [deleting, setDeleting] = useState<AdminUser | null>(null);
    const [sessionsFor, setSessionsFor] = useState<AdminUser | null>(null);
    useEffect(() => {
        document.title = "Users · SentinelProxy";
    }, []);
    const meId = me.data?.user.id;
    const list = users.data?.items ?? [];
    const activeAdmins = list.filter((u) => u.role === "admin" && !u.disabled).length;

    const update = (
        user: AdminUser,
        body: { role?: "admin" | "viewer"; disabled?: boolean },
        success: string,
    ) =>
        m.update.mutate(
            { id: user.id, body },
            { onSuccess: () => toast.success(success), onError: (e) => toast.error(errorMessage(e)) },
        );

    return (
        <div className="space-y-6">
            <PageHeader
                title="Users"
                description="Admins change configuration; viewers can see everything except admin pages. Role and status changes sign the user out."
                actions={
                    <Button onClick={() => setCreating(true)}>
                        <UserPlus aria-hidden /> Add user
                    </Button>
                }
            />
            {users.isPending ? (
                <TableSkeleton rows={4} />
            ) : users.isError ? (
                <ErrorState error={users.error} onRetry={() => void users.refetch()} />
            ) : list.length === 0 ? (
                <EmptyState title="No users" />
            ) : (
                <div className="overflow-hidden rounded-lg border bg-card">
                    <Table aria-label="Users">
                        <TableHeader className="bg-muted/40">
                            <TableRow className="hover:bg-transparent">
                                {["User", "Role", "Status", "Last sign-in", "Sessions", ""].map((h) => (
                                    <TableHead
                                        key={h || "actions"}
                                        className="h-9 text-xs font-medium tracking-wide text-muted-foreground uppercase"
                                    >
                                        {h || <span className="sr-only">Actions</span>}
                                    </TableHead>
                                ))}
                            </TableRow>
                        </TableHeader>
                        <TableBody>
                            {list.map((u) => {
                                const p = protection(u, meId, activeAdmins);
                                return (
                                    <TableRow key={u.id} data-testid={`user-row-${u.username}`}>
                                        <TableCell className="py-2.5">
                                            <p className="flex flex-wrap items-center gap-2 font-medium">
                                                {u.username}
                                                {u.id === meId ? (
                                                    <ToneBadge tone="online" label="you" />
                                                ) : null}
                                                {u.legacy_bcrypt ? (
                                                    <span className="inline-flex items-center">
                                                        <ToneBadge tone="warn" label="legacy hash" />
                                                        <InfoTip text="The password is still a v1 bcrypt hash. It is upgraded to Argon2id on the user's next sign-in, or reset it now." />
                                                    </span>
                                                ) : null}
                                                {!u.has_password ? (
                                                    <ToneBadge tone="error" label="no password" />
                                                ) : null}
                                            </p>
                                            <p className="text-xs text-muted-foreground">
                                                created {formatDateTime(u.created_at).slice(0, 10)}
                                            </p>
                                        </TableCell>
                                        <TableCell>
                                            <Guarded reason={p.demote}>
                                                <Select
                                                    value={u.role}
                                                    disabled={!!p.demote || m.update.isPending}
                                                    onValueChange={(role) =>
                                                        update(
                                                            u,
                                                            { role: role as "admin" | "viewer" },
                                                            `${u.username} is now ${role}`,
                                                        )
                                                    }
                                                >
                                                    <SelectTrigger
                                                        size="sm"
                                                        className="w-28"
                                                        aria-label={`Role for ${u.username}`}
                                                    >
                                                        <SelectValue />
                                                    </SelectTrigger>
                                                    <SelectContent>
                                                        <SelectItem value="admin">Admin</SelectItem>
                                                        <SelectItem value="viewer">Viewer</SelectItem>
                                                    </SelectContent>
                                                </Select>
                                            </Guarded>
                                        </TableCell>
                                        <TableCell>
                                            <ToneBadge
                                                tone={u.disabled ? "offline" : "online"}
                                                label={u.disabled ? "disabled" : "active"}
                                            />
                                        </TableCell>
                                        <TableCell
                                            className="text-sm text-muted-foreground"
                                            title={
                                                u.last_login_at ? formatDateTime(u.last_login_at) : undefined
                                            }
                                        >
                                            {u.last_login_at ? formatRelative(u.last_login_at) : "Never"}
                                        </TableCell>
                                        <TableCell>
                                            <Button
                                                variant="ghost"
                                                size="sm"
                                                onClick={() => setSessionsFor(u)}
                                                aria-label={`${u.active_sessions} active sessions for ${u.username}`}
                                            >
                                                <MonitorSmartphone aria-hidden />{" "}
                                                <span className="tabular">{u.active_sessions}</span>
                                            </Button>
                                        </TableCell>
                                        <TableCell className="text-right">
                                            <DropdownMenu>
                                                <DropdownMenuTrigger asChild>
                                                    <Button
                                                        variant="ghost"
                                                        size="icon"
                                                        aria-label={`Actions for ${u.username}`}
                                                    >
                                                        <MoreHorizontal aria-hidden />
                                                    </Button>
                                                </DropdownMenuTrigger>
                                                <DropdownMenuContent align="end" className="w-56">
                                                    <DropdownMenuItem onSelect={() => setResetting(u)}>
                                                        <KeyRound aria-hidden /> Reset password
                                                    </DropdownMenuItem>
                                                    <DropdownMenuItem onSelect={() => setSessionsFor(u)}>
                                                        <LogOut aria-hidden /> Sessions…
                                                    </DropdownMenuItem>
                                                    <DropdownMenuItem
                                                        disabled={!!p.disable}
                                                        onSelect={() =>
                                                            update(
                                                                u,
                                                                { disabled: !u.disabled },
                                                                `${u.username} ${u.disabled ? "enabled" : "disabled"}`,
                                                            )
                                                        }
                                                    >
                                                        <ShieldAlert aria-hidden />{" "}
                                                        {u.disabled ? "Enable account" : "Disable account"}
                                                    </DropdownMenuItem>
                                                    <DropdownMenuSeparator />
                                                    <DropdownMenuItem
                                                        variant="destructive"
                                                        disabled={!!p.remove}
                                                        onSelect={() => setDeleting(u)}
                                                    >
                                                        <Trash2 aria-hidden /> Delete user
                                                    </DropdownMenuItem>
                                                    {p.remove ? (
                                                        <p className="px-2 py-1.5 text-xs text-muted-foreground">
                                                            {p.remove}
                                                        </p>
                                                    ) : null}
                                                </DropdownMenuContent>
                                            </DropdownMenu>
                                        </TableCell>
                                    </TableRow>
                                );
                            })}
                        </TableBody>
                    </Table>
                </div>
            )}
            {list.length ? <MacAllowlistSection users={list} /> : null}
            {creating ? <CreateUserDialog onClose={() => setCreating(false)} /> : null}
            {resetting ? <ResetPasswordDialog user={resetting} onClose={() => setResetting(null)} /> : null}
            <SessionsSheet user={sessionsFor} onClose={() => setSessionsFor(null)} meId={meId} />
            <ConfirmDialog
                open={!!deleting}
                onOpenChange={(open) => !open && setDeleting(null)}
                title={`Delete ${deleting?.username}?`}
                description="The account, its sessions and MAC allowlist entries are removed. Audit events keep the username."
                confirmText={deleting?.username}
                confirmLabel="Delete user"
                pending={m.remove.isPending}
                onConfirm={() =>
                    deleting &&
                    m.remove.mutate(deleting.id, {
                        onSuccess: () => {
                            toast.success(`${deleting.username} deleted`);
                            setDeleting(null);
                        },
                        onError: (e) => toast.error(errorMessage(e)),
                    })
                }
            />
        </div>
    );
}

/** Wraps a disabled control so its reason is still discoverable (tooltip on a focusable wrapper). */
function Guarded({ reason, children }: { reason: string | null; children: ReactNode }) {
    if (!reason) return <>{children}</>;
    return (
        <span className="inline-flex items-center gap-1">
            {children}
            <InfoTip text={reason} />
        </span>
    );
}

const USERNAME = /^[A-Za-z0-9_.-]{3,32}$/;
const createSchema = z
    .object({
        username: z.string().trim().regex(USERNAME, "3–32 characters: letters, digits, _ . -"),
        role: z.enum(["admin", "viewer"]),
        password: z.string().min(12, "At least 12 characters").max(128, "At most 128 characters"),
    })
    .refine((v) => v.password.toLowerCase() !== v.username.toLowerCase(), {
        path: ["password"],
        message: "Must differ from the username",
    });
type CreateForm = z.infer<typeof createSchema>;

function CreateUserDialog({ onClose }: { onClose: () => void }) {
    const m = useUserMutations();
    const form = useForm<CreateForm>({
        resolver: zodResolver(createSchema),
        defaultValues: { username: "", role: "viewer", password: "" },
    });
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.create.mutate(v, {
            onSuccess: (u) => {
                toast.success(`${u.username} created`);
                onClose();
            },
            onError: (err) => applyApiErrors(err, form.setError, ["username", "role", "password"]),
        }),
    );
    const pw = form.watch("password");
    const name = form.watch("username");
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Add a user</DialogTitle>
                    <DialogDescription>
                        Share the password over a safe channel; the user can change it under Account.
                    </DialogDescription>
                </DialogHeader>
                <form id="create-user" onSubmit={submit} noValidate className="grid gap-4">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <div className="grid gap-4 sm:grid-cols-[1fr_9rem]">
                        <FormField label="Username" error={e.username?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    autoComplete="off"
                                    aria-invalid={p.invalid}
                                    {...form.register("username")}
                                />
                            )}
                        </FormField>
                        <FormField label="Role">
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="role"
                                    render={({ field }) => (
                                        <Select value={field.value} onValueChange={field.onChange}>
                                            <SelectTrigger id={p.id} className="w-full">
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                <SelectItem value="viewer">Viewer</SelectItem>
                                                <SelectItem value="admin">Admin</SelectItem>
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                    </div>
                    <FormField
                        label="Password"
                        error={e.password?.message}
                        description={<PolicyHints password={pw} username={name} />}
                    >
                        {(p) => (
                            <Input
                                id={p.id}
                                type="password"
                                autoComplete="new-password"
                                aria-invalid={p.invalid}
                                aria-describedby={p.describedBy}
                                {...form.register("password")}
                            />
                        )}
                    </FormField>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="create-user" disabled={m.create.isPending}>
                        {m.create.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null} Create
                        user
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

function PolicyHints({ password, username }: { password: string; username: string }) {
    const checks = passwordChecks(password, username).filter((c) => c.id !== "max" || !c.ok);
    return <span>{checks.map((c) => `${c.ok ? "✓" : "•"} ${c.label}`).join("  ")}</span>;
}

const resetSchema = z.object({ password: z.string().min(12, "At least 12 characters").max(128) });

function ResetPasswordDialog({ user, onClose }: { user: AdminUser; onClose: () => void }) {
    const m = useUserMutations();
    const form = useForm<{ password: string }>({
        resolver: zodResolver(resetSchema),
        defaultValues: { password: "" },
    });
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.resetPassword.mutate(
            { id: user.id, password: v.password },
            {
                onSuccess: () => {
                    toast.success(`Password reset for ${user.username}; their sessions were signed out`);
                    onClose();
                },
                onError: (err) =>
                    applyApiErrors(err, form.setError, ["password"], { new_password: "password" }),
            },
        ),
    );
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent>
                <DialogHeader>
                    <DialogTitle>Reset password for {user.username}</DialogTitle>
                    <DialogDescription>All of the user's sessions are signed out.</DialogDescription>
                </DialogHeader>
                <form id="reset-password" onSubmit={submit} noValidate className="grid gap-4">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <FormField
                        label="New password"
                        error={e.password?.message}
                        description={
                            <PolicyHints password={form.watch("password")} username={user.username} />
                        }
                    >
                        {(p) => (
                            <Input
                                id={p.id}
                                type="password"
                                autoComplete="new-password"
                                aria-invalid={p.invalid}
                                aria-describedby={p.describedBy}
                                {...form.register("password")}
                            />
                        )}
                    </FormField>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="reset-password" disabled={m.resetPassword.isPending}>
                        {m.resetPassword.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null}{" "}
                        Reset password
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}

function SessionsSheet({
    user,
    onClose,
    meId,
}: {
    user: AdminUser | null;
    onClose: () => void;
    meId: number | undefined;
}) {
    const sessions = useUserSessions(user?.id ?? null);
    const m = useUserMutations();
    const items = sessions.data?.items ?? [];
    return (
        <Sheet open={!!user} onOpenChange={(open) => !open && onClose()}>
            <SheetContent className="w-full gap-0 sm:max-w-md">
                <SheetHeader className="border-b">
                    <SheetTitle>Sessions · {user?.username}</SheetTitle>
                    <SheetDescription>
                        Active browser sessions (idle ones expire after 30 minutes).
                    </SheetDescription>
                </SheetHeader>
                <div className="space-y-3 overflow-y-auto p-4">
                    {sessions.isPending ? (
                        <TableSkeleton rows={3} columns={2} />
                    ) : items.length === 0 ? (
                        <EmptyState title="No active sessions" className="border-0" />
                    ) : (
                        <>
                            <ul className="divide-y rounded-lg border" aria-label="Active sessions">
                                {items.map((s) => (
                                    <li key={s.id} className="flex items-center gap-3 px-3 py-2.5">
                                        <div className="min-w-0 flex-1 text-sm">
                                            <p className="font-mono text-xs">{s.ip ?? "unknown IP"}</p>
                                            <p
                                                className="truncate text-xs text-muted-foreground"
                                                title={s.user_agent ?? undefined}
                                            >
                                                active {formatRelative(s.last_seen_at)} · since{" "}
                                                {formatDateTime(s.created_at)}
                                            </p>
                                        </div>
                                        {s.current ? (
                                            <ToneBadge tone="online" label="this session" />
                                        ) : (
                                            <Button
                                                variant="outline"
                                                size="sm"
                                                disabled={m.revokeOne.isPending}
                                                onClick={() =>
                                                    m.revokeOne.mutate(s.id, {
                                                        onSuccess: () => {
                                                            toast.success("Session revoked");
                                                            void sessions.refetch();
                                                        },
                                                        onError: (e) => toast.error(errorMessage(e)),
                                                    })
                                                }
                                            >
                                                Revoke
                                            </Button>
                                        )}
                                    </li>
                                ))}
                            </ul>
                            <Button
                                variant="destructive"
                                className="w-full"
                                disabled={m.revokeAll.isPending || !user}
                                onClick={() =>
                                    user &&
                                    m.revokeAll.mutate(user.id, {
                                        onSuccess: (r) => {
                                            toast.success(
                                                user.id === meId
                                                    ? "All your sessions were revoked"
                                                    : `${(r as { revoked?: number }).revoked ?? 0} session(s) revoked for ${user.username}`,
                                            );
                                            void sessions.refetch();
                                        },
                                        onError: (e) => toast.error(errorMessage(e)),
                                    })
                                }
                            >
                                <LogOut aria-hidden /> Revoke all sessions
                            </Button>
                        </>
                    )}
                </div>
            </SheetContent>
        </Sheet>
    );
}
