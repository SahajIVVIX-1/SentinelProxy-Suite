import { zodResolver } from "@hookform/resolvers/zod";
import { AlertTriangle, Download, ShieldCheck, ShieldOff } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { CopyButton, Mono } from "@/components/data/cells";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import {
    FormField,
    ReadOnlyBanner,
    SaveBar,
    SectionCard,
    SwitchRow,
    UnsavedChangesDialog,
} from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
import { ErrorState, TableSkeleton } from "@/components/data/states";
import { TagInput } from "@/components/data/tag-input";
import { Accordion, AccordionContent, AccordionItem, AccordionTrigger } from "@/components/ui/accordion";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Label } from "@/components/ui/label";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { normalizeDomain } from "@/lib/domain-parse";
import { applyApiErrors } from "@/lib/form-errors";
import { formatDateTime } from "@/lib/format";
import { cn } from "@/lib/utils";
import { useIsAdmin } from "@/queries/auth";
import {
    type ProxySettings,
    useCaCertificate,
    useNetworkMutations,
    useProxySettings,
} from "@/queries/manage";

/** Sites that break or should never be decrypted (banking, health, OS/app stores with pinning). */
export const SUGGESTED_NO_INTERCEPT = [
    "hdfcbank.com",
    "icicibank.com",
    "sbi.co.in",
    "onlinesbi.sbi",
    "axisbank.com",
    "paypal.com",
    "stripe.com",
    "apple.com",
    "icloud.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "googleapis.com",
    "mychart.com",
    "practo.com",
];
export const CA_WARN_DAYS = 60;

export default function ProxyPage() {
    const canEdit = useIsAdmin();
    useEffect(() => {
        document.title = "Proxy · SentinelProxy";
    }, []);
    return (
        <div className="space-y-6">
            <PageHeader
                title="Proxy"
                description="The HTTPS forward proxy: what it inspects, what it logs, and the root certificate clients must trust."
            />
            {canEdit ? null : <ReadOnlyBanner />}
            <SettingsSection canEdit={canEdit} />
            <CaCard />
        </div>
    );
}

const proxySchema = z.object({
    enabled: z.boolean(),
    port: z.coerce.number().int().min(1, "1–65535").max(65535, "1–65535"),
    tls_interception: z.boolean(),
    no_intercept_hosts: z.array(z.string()).max(1000),
    allowed_connect_ports: z
        .array(z.number().int().min(1).max(65535))
        .min(1, "Allow at least one port (443)")
        .max(100),
    block_private_destinations: z.boolean(),
    log_mode: z.enum(["host_only", "full_url"]),
    safesearch_enabled: z.boolean(),
});
type ProxyForm = z.infer<typeof proxySchema>;
const FIELDS = [
    "enabled",
    "port",
    "tls_interception",
    "no_intercept_hosts",
    "allowed_connect_ports",
    "block_private_destinations",
    "log_mode",
    "safesearch_enabled",
] as const;

function SettingsSection({ canEdit }: { canEdit: boolean }) {
    const settings = useProxySettings();
    if (settings.isPending) return <TableSkeleton rows={5} columns={2} />;
    if (settings.isError)
        return <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />;
    return <SettingsCard initial={settings.data} canEdit={canEdit} />;
}

function SettingsCard({ initial, canEdit }: { initial: ProxySettings; canEdit: boolean }) {
    const m = useNetworkMutations();
    const values = useMemo(() => ({ ...initial }) as ProxyForm, [initial]);
    const form = useForm<ProxyForm, unknown, ProxyForm>({
        resolver: zodResolver(proxySchema) as never,
        values,
        resetOptions: { keepDirtyValues: true },
    });
    const [confirmMitm, setConfirmMitm] = useState(false);
    const dirty = form.formState.isDirty;
    const blocker = useUnsavedGuard(dirty);
    const e = form.formState.errors;
    const tls = form.watch("tls_interception");
    const hosts = form.watch("no_intercept_hosts");
    const logMode = form.watch("log_mode");
    const missingSuggestions = SUGGESTED_NO_INTERCEPT.filter((h) => !hosts.includes(h));

    const submit = form.handleSubmit((v) =>
        m.proxySettings.mutate(v, {
            onSuccess: (saved) => {
                form.reset(saved as ProxyForm);
                toast.success("Proxy settings saved");
            },
            onError: (err) => applyApiErrors(err, form.setError, FIELDS),
        }),
    );

    return (
        <SectionCard title="Proxy settings" description="The engine applies changes within a second.">
            <form onSubmit={submit} noValidate>
                <fieldset disabled={!canEdit} className="grid min-w-0 grid-cols-1 gap-6">
                    <div className="grid gap-5 lg:grid-cols-2">
                        <div className="divide-y rounded-lg border px-4 py-1">
                            <Controller
                                control={form.control}
                                name="enabled"
                                render={({ field }) => (
                                    <SwitchRow
                                        label="Proxy"
                                        description="Listen for proxy connections."
                                        checked={field.value}
                                        onCheckedChange={field.onChange}
                                        disabled={!canEdit}
                                    />
                                )}
                            />
                            <Controller
                                control={form.control}
                                name="block_private_destinations"
                                render={({ field }) => (
                                    <SwitchRow
                                        label="Block private destinations"
                                        description="Refuse CONNECTs to loopback, LAN and link-local addresses (stops the proxy from being used to reach your network)."
                                        checked={field.value}
                                        onCheckedChange={field.onChange}
                                        disabled={!canEdit}
                                        warning={
                                            field.value
                                                ? undefined
                                                : "Off: anyone who can use the proxy can reach your LAN through it."
                                        }
                                    />
                                )}
                            />
                            <Controller
                                control={form.control}
                                name="safesearch_enabled"
                                render={({ field }) => (
                                    <SwitchRow
                                        label="Proxy SafeSearch"
                                        description="Enforce SafeSearch on inspected search traffic."
                                        checked={field.value}
                                        onCheckedChange={field.onChange}
                                        disabled={!canEdit}
                                    />
                                )}
                            />
                        </div>
                        <div className="grid content-start gap-4">
                            <FormField label="Port" error={e.port?.message}>
                                {(p) => (
                                    <Input
                                        id={p.id}
                                        inputMode="numeric"
                                        className="w-32"
                                        aria-invalid={p.invalid}
                                        {...form.register("port")}
                                    />
                                )}
                            </FormField>
                            <FormField
                                label="Allowed CONNECT ports"
                                error={e.allowed_connect_ports?.message}
                                description="HTTPS tunnels are allowed only to these ports."
                            >
                                {(p) => (
                                    <Controller
                                        control={form.control}
                                        name="allowed_connect_ports"
                                        render={({ field }) => (
                                            <TagInput
                                                id={p.id}
                                                describedBy={p.describedBy}
                                                label="Allowed CONNECT ports"
                                                value={field.value.map(String)}
                                                onChange={(v) => field.onChange(v.map(Number))}
                                                disabled={!canEdit}
                                                validate={(v) =>
                                                    /^\d+$/.test(v) && +v >= 1 && +v <= 65535
                                                        ? null
                                                        : "a port 1–65535"
                                                }
                                                normalize={(v) => v.trim()}
                                            />
                                        )}
                                    />
                                )}
                            </FormField>
                        </div>
                    </div>

                    <div className={cn("rounded-lg border p-4", tls ? "border-warn/40 bg-warn/5" : "")}>
                        <div className="flex items-start justify-between gap-4">
                            <div className="grid gap-1">
                                <Label htmlFor="tls-toggle" className="flex items-center gap-2 text-sm">
                                    {tls ? (
                                        <ShieldOff className="size-4 text-warn" aria-hidden />
                                    ) : (
                                        <ShieldCheck className="size-4 text-allowed" aria-hidden />
                                    )}
                                    TLS interception (HTTPS inspection)
                                </Label>
                                <p className="max-w-2xl text-xs text-muted-foreground">
                                    The proxy decrypts HTTPS, inspects it and re-encrypts it with certificates
                                    signed by the SentinelProxy root CA (a “man-in-the-middle”). It enables
                                    path-level blocking and SafeSearch on HTTPS, but the proxy can then read
                                    passwords and messages, apps with certificate pinning break, and every
                                    device must trust the root CA below. Off: HTTPS is only tunnelled and
                                    filtered by host name.
                                </p>
                            </div>
                            <Controller
                                control={form.control}
                                name="tls_interception"
                                render={({ field }) => (
                                    <SwitchToggle
                                        id="tls-toggle"
                                        checked={field.value}
                                        disabled={!canEdit}
                                        onChange={(next) =>
                                            next ? setConfirmMitm(true) : field.onChange(false)
                                        }
                                        label="TLS interception"
                                    />
                                )}
                            />
                        </div>
                        {tls ? (
                            <div className="mt-4 grid gap-2">
                                <FormField
                                    label="Never intercept"
                                    error={e.no_intercept_hosts?.message}
                                    description="These hosts (and subdomains) are always tunnelled: banking, health and pinned apps."
                                >
                                    {(p) => (
                                        <Controller
                                            control={form.control}
                                            name="no_intercept_hosts"
                                            render={({ field }) => (
                                                <TagInput
                                                    id={p.id}
                                                    describedBy={p.describedBy}
                                                    label="Never intercept"
                                                    value={field.value}
                                                    onChange={field.onChange}
                                                    disabled={!canEdit}
                                                    placeholder="bank.example"
                                                    normalize={(v) => {
                                                        const r = normalizeDomain(v);
                                                        return "domain" in r
                                                            ? r.domain
                                                            : v.trim().toLowerCase();
                                                    }}
                                                    validate={(v) => {
                                                        const r = normalizeDomain(v);
                                                        return "error" in r ? r.error : null;
                                                    }}
                                                />
                                            )}
                                        />
                                    )}
                                </FormField>
                                {canEdit && missingSuggestions.length ? (
                                    <div className="flex flex-wrap items-center gap-2 text-xs">
                                        <span className="text-muted-foreground">Suggested:</span>
                                        <Button
                                            type="button"
                                            size="sm"
                                            variant="outline"
                                            className="h-7"
                                            onClick={() =>
                                                form.setValue(
                                                    "no_intercept_hosts",
                                                    [...hosts, ...missingSuggestions],
                                                    { shouldDirty: true },
                                                )
                                            }
                                        >
                                            Add {missingSuggestions.length} banking / health / OS defaults
                                        </Button>
                                    </div>
                                ) : null}
                            </div>
                        ) : null}
                    </div>

                    <fieldset className="grid min-w-0 grid-cols-1 gap-3">
                        <legend className="mb-2 text-sm font-medium">Request logging</legend>
                        <Controller
                            control={form.control}
                            name="log_mode"
                            render={({ field }) => (
                                <RadioGroup
                                    value={field.value}
                                    onValueChange={field.onChange}
                                    disabled={!canEdit}
                                    className="grid gap-2 sm:grid-cols-2"
                                >
                                    <label
                                        htmlFor="log-host"
                                        className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-primary/50 has-[[data-state=checked]]:bg-primary/5"
                                    >
                                        <RadioGroupItem
                                            id="log-host"
                                            value="host_only"
                                            aria-label="Host only"
                                            className="mt-0.5"
                                        />
                                        <span className="text-sm">
                                            <span className="font-medium">Host only</span> (recommended)
                                            <span className="block text-xs text-muted-foreground">
                                                Logs which sites were visited, never the page or query.
                                            </span>
                                        </span>
                                    </label>
                                    <label
                                        htmlFor="log-full"
                                        className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-warn/50 has-[[data-state=checked]]:bg-warn/5"
                                    >
                                        <RadioGroupItem
                                            id="log-full"
                                            value="full_url"
                                            aria-label="Full URL"
                                            className="mt-0.5"
                                        />
                                        <span className="text-sm">
                                            <span className="font-medium">Full URL</span>
                                            <span className="block text-xs text-muted-foreground">
                                                Also logs paths and query strings of inspected requests.
                                            </span>
                                        </span>
                                    </label>
                                </RadioGroup>
                            )}
                        />
                        {logMode === "full_url" ? (
                            <p className="flex items-start gap-2 text-xs text-warn">
                                <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                                Full URLs can contain search terms, tokens and personal data. Everyone with
                                console access (including viewers) can read them in Logs. Keep retention
                                short.
                            </p>
                        ) : null}
                    </fieldset>
                </fieldset>
                {canEdit ? (
                    <SaveBar
                        dirty={dirty}
                        pending={m.proxySettings.isPending}
                        onReset={() => form.reset()}
                        error={e.root?.message}
                    />
                ) : null}
            </form>
            <UnsavedChangesDialog blocker={blocker} />
            <ConfirmDialog
                open={confirmMitm}
                onOpenChange={setConfirmMitm}
                title="Enable TLS interception?"
                description="The proxy will decrypt HTTPS for every device that uses it. Only do this on devices you own, and install the root CA on them first. Save the form afterwards to apply."
                confirmText="INTERCEPT"
                confirmLabel="Enable interception"
                onConfirm={() => {
                    form.setValue("tls_interception", true, { shouldDirty: true });
                    setConfirmMitm(false);
                }}
            />
        </SectionCard>
    );
}

/** Switch whose checked state is controlled by the parent (so turning ON can require confirmation). */
function SwitchToggle({
    id,
    checked,
    onChange,
    disabled,
    label,
}: {
    id: string;
    checked: boolean;
    onChange: (next: boolean) => void;
    disabled?: boolean;
    label: string;
}) {
    return (
        <button
            id={id}
            type="button"
            role="switch"
            aria-checked={checked}
            aria-label={label}
            disabled={disabled}
            onClick={() => onChange(!checked)}
            data-testid="tls-toggle"
            className={cn(
                "inline-flex h-[1.15rem] w-8 shrink-0 items-center rounded-full border border-transparent shadow-xs transition-all outline-none focus-visible:ring-[3px] focus-visible:ring-ring/50 disabled:cursor-not-allowed disabled:opacity-50",
                checked ? "bg-primary" : "bg-input dark:bg-input/80",
            )}
        >
            <span
                className={cn(
                    "pointer-events-none block size-4 rounded-full bg-background ring-0 transition-transform dark:bg-foreground",
                    checked ? "translate-x-[calc(100%-2px)] dark:bg-primary-foreground" : "translate-x-0",
                )}
            />
        </button>
    );
}

function CaCard() {
    const ca = useCaCertificate();
    const missing = ca.data?.present === false;
    const d = ca.data?.present ? ca.data : undefined;
    const days = d?.days_remaining ?? 0;
    const expiring = d && days < CA_WARN_DAYS;
    return (
        <SectionCard
            title="Root CA certificate"
            description="Devices must trust this certificate for TLS interception. Only the public certificate is downloadable; the key never leaves the host."
            actions={
                d ? (
                    <>
                        <Button asChild variant="outline" size="sm">
                            <a href="/api/v1/system/ca-certificate?format=pem" download>
                                <Download aria-hidden /> PEM (.crt)
                            </a>
                        </Button>
                        <Button asChild variant="outline" size="sm">
                            <a href="/api/v1/system/ca-certificate?format=der" download>
                                <Download aria-hidden /> DER (.cer)
                            </a>
                        </Button>
                    </>
                ) : null
            }
        >
            {ca.isPending ? (
                <TableSkeleton rows={3} columns={2} />
            ) : missing ? (
                <p className="text-sm text-muted-foreground">
                    No root CA yet. Generate it on the host with <Mono>pnpm ca:generate</Mono> (see
                    docs/certificates.md).
                </p>
            ) : ca.isError ? (
                <ErrorState error={ca.error} onRetry={() => void ca.refetch()} />
            ) : d ? (
                <div className="space-y-5">
                    {expiring ? (
                        <p
                            role="alert"
                            className="flex items-center gap-2 rounded-md border border-warn/40 bg-warn/10 px-3 py-2 text-sm text-warn"
                        >
                            <AlertTriangle className="size-4 shrink-0" aria-hidden />
                            {days < 0
                                ? "The root CA has expired. Rotate it (docs/certificates.md §5)."
                                : `The root CA expires in ${days} days. Plan a rotation (docs/certificates.md §5).`}
                        </p>
                    ) : null}
                    <dl className="grid gap-x-6 gap-y-2 text-sm sm:grid-cols-[10rem_1fr]">
                        <dt className="text-muted-foreground">Subject</dt>
                        <dd className="break-all">{d.subject ?? "—"}</dd>
                        <dt className="text-muted-foreground">SHA-256 fingerprint</dt>
                        <dd className="group/cell flex items-start gap-1">
                            <Mono className="text-xs break-all">{d.fingerprint_sha256 ?? "—"}</Mono>
                            <CopyButton
                                value={d.fingerprint_sha256 ?? ""}
                                label="Copy fingerprint"
                                className="opacity-100"
                            />
                        </dd>
                        <dt className="text-muted-foreground">Valid</dt>
                        <dd>
                            {formatDateTime(d.not_before).slice(0, 10)} →{" "}
                            {formatDateTime(d.not_after).slice(0, 10)}{" "}
                            <span className={cn("text-xs", expiring ? "text-warn" : "text-muted-foreground")}>
                                ({days} days left)
                            </span>
                        </dd>
                    </dl>
                    <InstallSteps />
                </div>
            ) : null}
        </SectionCard>
    );
}

function InstallSteps() {
    return (
        <div>
            <p className="mb-2 text-sm font-medium">Install on clients</p>
            <Accordion type="single" collapsible className="rounded-lg border px-4">
                <AccordionItem value="windows">
                    <AccordionTrigger>Windows</AccordionTrigger>
                    <AccordionContent className="space-y-2 text-sm">
                        <p>Download the PEM file, then in an Administrator terminal:</p>
                        <pre className="overflow-x-auto rounded-md bg-muted p-3 font-mono text-xs">
                            certutil -addstore -f Root sentinel-root-ca.crt
                        </pre>
                        <p className="text-muted-foreground">
                            Only for your user (no Administrator):{" "}
                            <Mono>certutil -user -addstore -f Root sentinel-root-ca.crt</Mono>
                        </p>
                    </AccordionContent>
                </AccordionItem>
                <AccordionItem value="firefox">
                    <AccordionTrigger>Firefox</AccordionTrigger>
                    <AccordionContent className="space-y-2 text-sm">
                        <p>
                            Either trust the Windows store: open <Mono>about:config</Mono>, set{" "}
                            <Mono>security.enterprise_roots.enabled</Mono> to <Mono>true</Mono> and restart
                            Firefox.
                        </p>
                        <p>
                            Or import it: Settings → Privacy &amp; Security → Certificates → View
                            Certificates… → Authorities → Import… → choose the file → tick “Trust this CA to
                            identify websites”.
                        </p>
                    </AccordionContent>
                </AccordionItem>
                <AccordionItem value="android">
                    <AccordionTrigger>Android</AccordionTrigger>
                    <AccordionContent className="space-y-2 text-sm">
                        <ol className="list-decimal space-y-1 pl-5">
                            <li>
                                Settings → Security &amp; privacy → More security settings → Encryption &amp;
                                credentials → Install a certificate → CA certificate → Install anyway.
                            </li>
                            <li>Pick the downloaded .crt file and confirm with your screen-lock PIN.</li>
                            <li>Check it under Trusted credentials → User.</li>
                        </ol>
                        <p className="text-muted-foreground">
                            Many apps (banking, pinned apps) ignore user CAs on Android 7+. That is expected.
                        </p>
                    </AccordionContent>
                </AccordionItem>
                <AccordionItem value="ios" className="border-b-0">
                    <AccordionTrigger>iPhone / iPad</AccordionTrigger>
                    <AccordionContent className="space-y-2 text-sm">
                        <ol className="list-decimal space-y-1 pl-5">
                            <li>Open the .crt in Safari (or AirDrop / Mail it to the device).</li>
                            <li>Settings → Profile Downloaded → Install → enter the passcode.</li>
                            <li>
                                Settings → General → About → Certificate Trust Settings → enable
                                “SentinelProxy Local Root CA”.
                            </li>
                        </ol>
                    </AccordionContent>
                </AccordionItem>
            </Accordion>
        </div>
    );
}
