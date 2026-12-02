import { useMemo } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { FormField, SaveBar, SectionCard, UnsavedChangesDialog } from "@/components/data/form";
import { ErrorState, TableSkeleton } from "@/components/data/states";
import { TagInput } from "@/components/data/tag-input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { applyApiErrors } from "@/lib/form-errors";
import { type SystemSettings, useSystemMutations, useSystemSettings } from "@/queries/manage";

export const DEFAULT_CLIENT_CIDRS = [
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "::1/128",
    "fc00::/7",
];

const V4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

/** Light client-side check; the API normalises (drops host bits) and is the authority. */
export function cidrProblem(value: string): string | null {
    const [addr, bits, extra] = value.split("/");
    if (!addr || bits === undefined || extra !== undefined || !/^\d{1,3}$/.test(bits))
        return "Use address/prefix, e.g. 192.168.1.0/24";
    const n = Number(bits);
    if (V4.test(addr)) return n <= 32 ? null : "IPv4 prefix is 0–32";
    if (addr.includes(":") && /^[0-9a-f:.]+$/i.test(addr)) return n <= 128 ? null : "IPv6 prefix is 0–128";
    return "Not an IP address";
}

type AccessForm = { access_mode: "lan_open" | "allowlist"; allowed_client_cidrs: string[] };

function pickAccess(s: SystemSettings): AccessForm {
    return {
        access_mode: s.access_mode ?? "lan_open",
        allowed_client_cidrs: s.allowed_client_cidrs ?? DEFAULT_CLIENT_CIDRS,
    };
}

/** Who may use the DNS server and proxy (system settings, shown on the DNS page; read-only for viewers). */
export function ClientAccessSection({ canEdit }: { canEdit: boolean }) {
    const settings = useSystemSettings();
    if (settings.isPending) return <TableSkeleton rows={3} columns={2} />;
    if (settings.isError)
        return <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />;
    return <ClientAccessCard initial={settings.data} canEdit={canEdit} />;
}

function ClientAccessCard({ initial, canEdit }: { initial: SystemSettings; canEdit: boolean }) {
    const m = useSystemMutations();
    const values = useMemo(() => pickAccess(initial), [initial]);
    const form = useForm<AccessForm>({ values, resetOptions: { keepDirtyValues: true } });
    const dirty = form.formState.isDirty;
    const blocker = useUnsavedGuard(dirty);
    const e = form.formState.errors;
    const mode = form.watch("access_mode");
    const submit = form.handleSubmit((v) =>
        m.settings.mutate(v, {
            onSuccess: (saved) => {
                form.reset(pickAccess(saved));
                toast.success("Client access saved");
            },
            onError: (err) => applyApiErrors(err, form.setError, ["access_mode", "allowed_client_cidrs"]),
        }),
    );
    return (
        <SectionCard
            title="Client access"
            description="Which devices may use this DNS server and the proxy. Others get REFUSED (DNS) or 403 (proxy)."
        >
            <form onSubmit={submit} noValidate>
                <fieldset disabled={!canEdit} className="grid min-w-0 grid-cols-1 gap-5 lg:grid-cols-2">
                    <Controller
                        control={form.control}
                        name="access_mode"
                        render={({ field }) => (
                            <RadioGroup
                                value={field.value}
                                onValueChange={field.onChange}
                                disabled={!canEdit}
                                className="grid content-start gap-2"
                                aria-label="Access mode"
                            >
                                <label
                                    htmlFor="access-lan"
                                    className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-primary/50 has-[[data-state=checked]]:bg-primary/5"
                                >
                                    <RadioGroupItem id="access-lan" value="lan_open" className="mt-0.5" />
                                    <span className="text-sm">
                                        <span className="font-medium">Local network</span> (default)
                                        <span className="block text-xs text-muted-foreground">
                                            Any device whose address is in the ranges below.
                                        </span>
                                    </span>
                                </label>
                                <label
                                    htmlFor="access-allowlist"
                                    className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-primary/50 has-[[data-state=checked]]:bg-primary/5"
                                >
                                    <RadioGroupItem
                                        id="access-allowlist"
                                        value="allowlist"
                                        className="mt-0.5"
                                    />
                                    <span className="text-sm">
                                        <span className="font-medium">Known devices only</span>
                                        <span className="block text-xs text-muted-foreground">
                                            Devices in the ranges below that also have a policy assignment
                                            (Policies) or a login device binding (Users). This computer is
                                            always allowed.
                                        </span>
                                    </span>
                                </label>
                            </RadioGroup>
                        )}
                    />
                    <FormField
                        label="Allowed address ranges"
                        error={e.allowed_client_cidrs?.message}
                        description={
                            mode === "allowlist"
                                ? "Known devices must also be inside these ranges."
                                : "Default: private IPv4 ranges, loopback and IPv6 unique-local."
                        }
                    >
                        {(p) => (
                            <Controller
                                control={form.control}
                                name="allowed_client_cidrs"
                                render={({ field }) => (
                                    <TagInput
                                        id={p.id}
                                        describedBy={p.describedBy}
                                        label="Allowed address ranges"
                                        value={field.value}
                                        onChange={field.onChange}
                                        validate={cidrProblem}
                                        placeholder="192.168.1.0/24"
                                        disabled={!canEdit}
                                        max={100}
                                    />
                                )}
                            />
                        )}
                    </FormField>
                </fieldset>
                {canEdit ? (
                    <SaveBar
                        dirty={dirty}
                        pending={m.settings.isPending}
                        onReset={() => form.reset()}
                        error={e.root?.message}
                    />
                ) : null}
            </form>
            <UnsavedChangesDialog blocker={blocker} />
        </SectionCard>
    );
}
