import { zodResolver } from "@hookform/resolvers/zod";
import { AlertTriangle, Eye, EyeOff, Loader2, ShieldCheck } from "lucide-react";
import { useEffect, useState } from "react";
import { useForm } from "react-hook-form";
import { Navigate, useNavigate, useSearchParams } from "react-router";
import { z } from "zod";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { ApiError, errorMessage, formatWait } from "@/lib/api/errors";
import { useLogin, useMe } from "@/queries/auth";

const schema = z.object({
    username: z.string().trim().min(1, "Enter your username"),
    password: z.string().min(1, "Enter your password"),
});
type FormValues = z.infer<typeof schema>;

/** Only same-app paths are valid redirect targets (no open redirects). */
export function safeNext(next: string | null): string {
    if (
        !next ||
        !next.startsWith("/") ||
        next.startsWith("//") ||
        next.startsWith("/\\") ||
        next.startsWith("/login")
    ) {
        return "/";
    }
    return next;
}

export default function LoginPage() {
    const [params] = useSearchParams();
    const navigate = useNavigate();
    const me = useMe();
    const login = useLogin();
    const [showPassword, setShowPassword] = useState(false);
    const [lockedFor, setLockedFor] = useState(0);
    const next = safeNext(params.get("next"));
    const form = useForm<FormValues>({
        resolver: zodResolver(schema),
        defaultValues: { username: "", password: "" },
    });

    useEffect(() => {
        if (lockedFor <= 0) return;
        const timer = setInterval(() => setLockedFor((s) => Math.max(0, s - 1)), 1000);
        return () => clearInterval(timer);
    }, [lockedFor]);

    useEffect(() => {
        document.title = "Sign in · SentinelProxy";
        form.setFocus("username");
    }, [form]);

    if (me.data) return <Navigate to={next} replace />;

    const onSubmit = form.handleSubmit((values) => {
        login.mutate(values, {
            onSuccess: () => void navigate(next, { replace: true }),
            onError: (error) => {
                if (error instanceof ApiError && error.status === 429) setLockedFor(error.retryAfter ?? 60);
                form.setValue("password", "");
                form.setFocus("password");
            },
        });
    });

    const error = login.error;
    const rateLimited = error instanceof ApiError && error.status === 429;
    const message = rateLimited
        ? lockedFor > 0
            ? `Too many sign-in attempts. Try again in ${formatWait(lockedFor)}.`
            : "You can try signing in again now."
        : error instanceof ApiError && error.code === "invalid_credentials"
          ? "Wrong username or password."
          : error
            ? errorMessage(error)
            : null;

    return (
        <div className="relative grid min-h-svh place-items-center overflow-hidden px-4 py-10">
            <div
                aria-hidden
                className="pointer-events-none absolute inset-0 [background:radial-gradient(60rem_30rem_at_50%_-10%,color-mix(in_oklch,var(--primary)_18%,transparent),transparent_70%)]"
            />
            <main className="relative w-full max-w-sm">
                <div className="mb-8 flex flex-col items-center text-center">
                    <span className="mb-4 flex size-12 items-center justify-center rounded-xl bg-primary/15 text-primary">
                        <ShieldCheck className="size-6" aria-hidden />
                    </span>
                    <h1 className="text-xl font-semibold tracking-tight">Sign in to SentinelProxy</h1>
                    <p className="mt-1 text-sm text-muted-foreground">Security console for your network</p>
                </div>
                <form
                    onSubmit={onSubmit}
                    noValidate
                    className="space-y-4 rounded-xl border bg-card p-6 shadow-sm"
                >
                    {message ? (
                        <div
                            role="alert"
                            className={
                                rateLimited
                                    ? "flex gap-2 rounded-md border border-warn/35 bg-warn/10 p-3 text-sm text-warn"
                                    : "flex gap-2 rounded-md border border-blocked/35 bg-blocked/10 p-3 text-sm text-blocked"
                            }
                        >
                            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
                            <span>{message}</span>
                        </div>
                    ) : null}
                    <div className="grid gap-2">
                        <Label htmlFor="username">Username</Label>
                        <Input
                            id="username"
                            autoComplete="username"
                            autoCapitalize="none"
                            spellCheck={false}
                            aria-invalid={!!form.formState.errors.username}
                            aria-describedby={form.formState.errors.username ? "username-error" : undefined}
                            {...form.register("username")}
                        />
                        {form.formState.errors.username ? (
                            <p id="username-error" className="text-xs text-blocked">
                                {form.formState.errors.username.message}
                            </p>
                        ) : null}
                    </div>
                    <div className="grid gap-2">
                        <Label htmlFor="password">Password</Label>
                        <div className="relative">
                            <Input
                                id="password"
                                type={showPassword ? "text" : "password"}
                                autoComplete="current-password"
                                className="pr-10"
                                aria-invalid={!!form.formState.errors.password}
                                aria-describedby={
                                    form.formState.errors.password ? "password-error" : undefined
                                }
                                {...form.register("password")}
                            />
                            <button
                                type="button"
                                onClick={() => setShowPassword((v) => !v)}
                                aria-label={showPassword ? "Hide password" : "Show password"}
                                aria-pressed={showPassword}
                                className="absolute inset-y-0 right-0 flex w-10 items-center justify-center rounded-r-md text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring/50"
                            >
                                {showPassword ? (
                                    <EyeOff className="size-4" aria-hidden />
                                ) : (
                                    <Eye className="size-4" aria-hidden />
                                )}
                            </button>
                        </div>
                        {form.formState.errors.password ? (
                            <p id="password-error" className="text-xs text-blocked">
                                {form.formState.errors.password.message}
                            </p>
                        ) : null}
                    </div>
                    <Button type="submit" className="w-full" disabled={login.isPending || lockedFor > 0}>
                        {login.isPending ? <Loader2 className="animate-spin" aria-hidden /> : null}
                        {login.isPending ? "Signing in…" : "Sign in"}
                    </Button>
                </form>
                <p className="mt-6 text-center text-xs text-muted-foreground">
                    Sessions expire after 30 minutes of inactivity.
                </p>
            </main>
        </div>
    );
}
