import { zodResolver } from "@hookform/resolvers/zod";
import { Check, Loader2, LogOut, MonitorSmartphone, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useForm, useWatch } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import { PageHeader } from "@/components/data/page-header";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/data/states";
import { ToneBadge } from "@/components/data/cells";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, errorMessage } from "@/lib/api/errors";
import type { Session } from "@/lib/api/types";
import { formatDateTime, formatRelative } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useChangePassword, useMe, useRevokeSession, useSessions } from "@/queries/auth";

/** Mirrors the API policy (core/security.validate_password): 12–128 chars, not the username. */
export function passwordChecks(password: string, username: string) {
    return [
        { id: "length", label: "At least 12 characters", ok: password.length >= 12 },
        { id: "max", label: "At most 128 characters", ok: password.length <= 128 },
        {
            id: "username",
            label: "Not the same as your username",
            ok: password.length > 0 && password.toLowerCase() !== username.toLowerCase(),
        },
    ];
}

function describeAgent(ua: string | null): string {
    if (!ua) return "Unknown device";
    const browser = /Edg\//.test(ua)
        ? "Edge"
        : /Firefox\//.test(ua)
          ? "Firefox"
          : /Chrome\//.test(ua)
            ? "Chrome"
            : /Safari\//.test(ua)
              ? "Safari"
              : "Browser";
    const os = /Windows/.test(ua)
        ? "Windows"
        : /Android/.test(ua)
          ? "Android"
          : /iPhone|iPad/.test(ua)
            ? "iOS"
            : /Mac OS X/.test(ua)
              ? "macOS"
              : /Linux/.test(ua)
                ? "Linux"
                : "";
    return os ? `${browser} on ${os}` : browser;
}

export default function AccountPage() {
    const me = useMe();
    useEffect(() => {
        document.title = "Account · SentinelProxy";
    }, []);
    const user = me.data?.user;
    return (
        <div className="space-y-6">
            <PageHeader title="Account" description="Your profile, password and active sessions." />
            <div className="grid grid-cols-1 gap-6 xl:grid-cols-[minmax(0,1fr)_minmax(0,1.2fr)]">
                <div className="space-y-6">
                    <Card>
                        <CardHeader>
                            <CardTitle>Profile</CardTitle>
                        </CardHeader>
                        <CardContent>
                            {user ? (
                                <dl className="grid grid-cols-[9rem_1fr] gap-y-2.5 text-sm">
                                    <dt className="text-muted-foreground">Username</dt>
                                    <dd className="font-medium">{user.username}</dd>
                                    <dt className="text-muted-foreground">Role</dt>
                                    <dd>
                                        <ToneBadge
                                            tone={user.role === "admin" ? "info" : "neutral"}
                                            label={user.role}
                                        />
                                    </dd>
                                    <dt className="text-muted-foreground">Last sign-in</dt>
                                    <dd>{formatDateTime(user.last_login_at)}</dd>
                                    <dt className="text-muted-foreground">Password changed</dt>
                                    <dd>
                                        {user.password_changed_at
                                            ? formatRelative(user.password_changed_at)
                                            : "Never"}
                                    </dd>
                                    <dt className="text-muted-foreground">Account created</dt>
                                    <dd>{formatDateTime(user.created_at)}</dd>
                                </dl>
                            ) : (
                                <TableSkeleton rows={4} columns={2} />
                            )}
                        </CardContent>
                    </Card>
                    {user ? <ChangePasswordCard username={user.username} /> : null}
                </div>
                <SessionsCard />
            </div>
        </div>
    );
}

const passwordSchema = z
    .object({
        current_password: z.string().min(1, "Enter your current password"),
        new_password: z.string().min(12, "Use at least 12 characters").max(128, "Use at most 128 characters"),
        confirm: z.string(),
    })
    .refine((v) => v.new_password === v.confirm, { path: ["confirm"], message: "Passwords do not match" })
    .refine((v) => v.new_password !== v.current_password, {
        path: ["new_password"],
        message: "Choose a different password",
    });
type PasswordForm = z.infer<typeof passwordSchema>;

function ChangePasswordCard({ username }: { username: string }) {
    const change = useChangePassword();
    const form = useForm<PasswordForm>({
        resolver: zodResolver(passwordSchema),
        defaultValues: { current_password: "", new_password: "", confirm: "" },
    });
    const newPassword = useWatch({ control: form.control, name: "new_password" });
    const checks = passwordChecks(newPassword, username);
    const errors = form.formState.errors;

    const onSubmit = form.handleSubmit((values) =>
        change.mutate(
            { current_password: values.current_password, new_password: values.new_password },
            {
                onSuccess: () => {
                    form.reset();
                    toast.success("Password changed. Your other sessions were signed out.");
                },
                onError: (error) => {
                    if (error instanceof ApiError && error.status === 403) {
                        form.setError("current_password", { message: "Current password is incorrect" });
                    } else if (error instanceof ApiError && error.code === "password_policy") {
                        form.setError("new_password", { message: error.message });
                    } else {
                        form.setError("root", { message: errorMessage(error) });
                    }
                },
            },
        ),
    );

    const field = (name: keyof PasswordForm, label: string, autoComplete: string) => (
        <div className="grid gap-2">
            <Label htmlFor={name}>{label}</Label>
            <Input
                id={name}
                type="password"
                autoComplete={autoComplete}
                aria-invalid={!!errors[name]}
                aria-describedby={
                    errors[name] ? `${name}-error` : name === "new_password" ? "password-policy" : undefined
                }
                {...form.register(name)}
            />
            {errors[name] ? (
                <p id={`${name}-error`} className="text-xs text-blocked">
                    {errors[name]?.message}
                </p>
            ) : null}
        </div>
    );

    return (
        <Card>
            <CardHeader>
                <CardTitle>Change password</CardTitle>
                <CardDescription>Changing it signs out your other sessions.</CardDescription>
            </CardHeader>
            <CardContent>
                <form onSubmit={onSubmit} noValidate className="space-y-4">
                    {errors.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {errors.root.message}
                        </p>
                    ) : null}
                    {field("current_password", "Current password", "current-password")}
                    {field("new_password", "New password", "new-password")}
                    <ul id="password-policy" className="space-y-1 text-xs" aria-label="Password requirements">
                        {checks
                            .filter((c) => c.id !== "max" || !c.ok)
                            .map((c) => (
                                <li
                                    key={c.id}
                                    className={cn(
                                        "flex items-center gap-1.5",
                                        c.ok ? "text-allowed" : "text-muted-foreground",
                                    )}
                                >
                                    {c.ok ? (
                                        <Check className="size-3.5" aria-hidden />
                                    ) : (
                                        <X className="size-3.5" aria-hidden />
                                    )}
                                    {c.label}
                                    <span className="sr-only">{c.ok ? "(met)" : "(not met)"}</span>
                                </li>
                            ))}
                    </ul>
                    {field("confirm", "Confirm new password", "new-password")}
                    <Button type="submit" disabled={change.isPending}>
                        {change.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null}
                        Change password
                    </Button>
                </form>
            </CardContent>
        </Card>
    );
}

function SessionsCard() {
    const sessions = useSessions();
    const revoke = useRevokeSession();
    const [target, setTarget] = useState<Session | null>(null);
    const items = sessions.data?.items ?? [];
    return (
        <Card className="self-start">
            <CardHeader>
                <CardTitle>Active sessions</CardTitle>
                <CardDescription>
                    Browsers signed in to your account. Revoke any you do not recognise.
                </CardDescription>
            </CardHeader>
            <CardContent>
                {sessions.isPending ? (
                    <TableSkeleton rows={3} columns={3} />
                ) : sessions.isError ? (
                    <ErrorState error={sessions.error} onRetry={() => void sessions.refetch()} />
                ) : items.length === 0 ? (
                    <EmptyState title="No active sessions" />
                ) : (
                    <ul className="divide-y" aria-label="Sessions">
                        {items.map((s) => (
                            <li
                                key={s.id}
                                className="flex flex-wrap items-center gap-3 py-3 first:pt-0 last:pb-0"
                            >
                                <MonitorSmartphone
                                    className="size-5 shrink-0 text-muted-foreground"
                                    aria-hidden
                                />
                                <div className="min-w-0 flex-1">
                                    <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                                        {describeAgent(s.user_agent)}
                                        {s.current ? <ToneBadge tone="online" label="This session" /> : null}
                                    </p>
                                    <p className="text-xs text-muted-foreground">
                                        <span className="font-mono">{s.ip ?? "unknown IP"}</span> · active{" "}
                                        {formatRelative(s.last_seen_at)} · signed in{" "}
                                        {formatDateTime(s.created_at)}
                                    </p>
                                </div>
                                {s.current ? null : (
                                    <Button variant="outline" size="sm" onClick={() => setTarget(s)}>
                                        <LogOut aria-hidden /> Revoke
                                    </Button>
                                )}
                            </li>
                        ))}
                    </ul>
                )}
            </CardContent>
            <ConfirmDialog
                open={!!target}
                onOpenChange={(open) => {
                    if (!open) setTarget(null);
                }}
                title="Revoke this session?"
                description={
                    target
                        ? `${describeAgent(target.user_agent)} from ${target.ip ?? "an unknown IP"} will be signed out.`
                        : undefined
                }
                confirmLabel="Revoke session"
                pending={revoke.isPending}
                onConfirm={() => {
                    if (!target) return;
                    revoke.mutate(target.id, {
                        onSuccess: () => {
                            toast.success("Session revoked");
                            setTarget(null);
                        },
                    });
                }}
            />
        </Card>
    );
}
