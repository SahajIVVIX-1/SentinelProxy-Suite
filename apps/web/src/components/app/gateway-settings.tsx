import { zodResolver } from "@hookform/resolvers/zod";
import { Info } from "lucide-react";
import { useMemo } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { Mono } from "@/components/data/cells";
import { FormField, SaveBar, SectionCard, SwitchRow, UnsavedChangesDialog } from "@/components/data/form";
import { ErrorState, TableSkeleton } from "@/components/data/states";
import { Input } from "@/components/ui/input";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { applyApiErrors } from "@/lib/form-errors";
import { type GatewaySettings, useGatewaySettings, useSystemMutations } from "@/queries/manage";

const port = z.coerce.number().int().min(1, "1–65535").max(65535, "1–65535");
const gatewaySchema = z
    .object({ https_port: port, http_port: port, use_standard_ports: z.boolean() })
    .refine((v) => v.https_port !== v.http_port, {
        path: ["http_port"],
        message: "Must differ from the HTTPS port",
    });
type GatewayForm = z.infer<typeof gatewaySchema>;
const FIELDS = ["https_port", "http_port", "use_standard_ports"] as const;

const pick = (g: GatewaySettings): GatewayForm => ({
    https_port: g.https_port,
    http_port: g.http_port,
    use_standard_ports: g.use_standard_ports,
});

/** System page: where the engine's HTTPS dashboard gateway listens (System → Dashboard gateway). */
export function GatewaySection() {
    const settings = useGatewaySettings();
    if (settings.isPending) return <TableSkeleton rows={3} columns={2} />;
    if (settings.isError)
        return <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />;
    return <GatewayCard initial={settings.data} />;
}

function GatewayCard({ initial }: { initial: GatewaySettings }) {
    const m = useSystemMutations();
    const values = useMemo(() => pick(initial), [initial]);
    const form = useForm<GatewayForm, unknown, GatewayForm>({
        resolver: zodResolver(gatewaySchema) as never,
        values,
        resetOptions: { keepDirtyValues: true },
    });
    const dirty = form.formState.isDirty;
    const blocker = useUnsavedGuard(dirty);
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.gateway.mutate(v, {
            onSuccess: (saved) => {
                form.reset(pick(saved));
                toast.success("Gateway settings saved");
            },
            onError: (err) => applyApiErrors(err, form.setError, FIELDS),
        }),
    );
    return (
        <SectionCard
            title="Dashboard gateway"
            description="Where the engine serves this console over HTTPS (with a certificate from the local CA)."
        >
            <form onSubmit={submit} noValidate className="grid gap-5">
                <p className="text-sm">
                    Dashboard address: <Mono>{initial.dashboard_url}</Mono>
                </p>
                <div className="grid gap-4 sm:grid-cols-2">
                    <FormField label="HTTPS port" error={e.https_port?.message}>
                        {(p) => (
                            <Input
                                id={p.id}
                                inputMode="numeric"
                                aria-invalid={p.invalid}
                                {...form.register("https_port")}
                            />
                        )}
                    </FormField>
                    <FormField
                        label="HTTP port"
                        error={e.http_port?.message}
                        description="Redirects to HTTPS; other names get the block page."
                    >
                        {(p) => (
                            <Input
                                id={p.id}
                                inputMode="numeric"
                                aria-invalid={p.invalid}
                                aria-describedby={p.describedBy}
                                {...form.register("http_port")}
                            />
                        )}
                    </FormField>
                </div>
                <div className="rounded-lg border px-4 py-1">
                    <Controller
                        control={form.control}
                        name="use_standard_ports"
                        render={({ field }) => (
                            <SwitchRow
                                label="Also use the standard ports 443 and 80"
                                description="Needed for the DNS “block page” answer (browsers only connect to 80/443) and for a dashboard address without a port. Off by default so SentinelProxy does not take ports other programs may use."
                                checked={field.value}
                                onCheckedChange={field.onChange}
                            />
                        )}
                    />
                </div>
                {e.use_standard_ports?.message ? (
                    <p className="flex items-start gap-2 text-xs text-blocked" role="alert">
                        <Info className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                        {e.use_standard_ports.message}
                    </p>
                ) : null}
                <SaveBar
                    dirty={dirty}
                    pending={m.gateway.isPending}
                    onReset={() => form.reset()}
                    error={e.root?.message}
                />
            </form>
            <UnsavedChangesDialog blocker={blocker} />
        </SectionCard>
    );
}
