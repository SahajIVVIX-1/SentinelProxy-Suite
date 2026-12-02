import { zodResolver } from "@hookform/resolvers/zod";
import {
    AlertTriangle,
    CheckCircle2,
    CircleAlert,
    Download,
    ExternalLink,
    Info,
    RefreshCw,
    XCircle,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { toast } from "sonner";
import { z } from "zod";
import { Mono, ToneBadge } from "@/components/data/cells";
import { GatewaySection } from "@/components/app/gateway-settings";
import { HostTrialBanner } from "@/components/app/host-trial";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import { FormField, SaveBar, SectionCard, SwitchRow, UnsavedChangesDialog } from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
import { ErrorState, TableSkeleton } from "@/components/data/states";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { applyApiErrors } from "@/lib/form-errors";
import { formatDateTime, formatDuration, formatNumber, formatRelative } from "@/lib/format";
import { ENGINE_HEALTH_LABEL, engineHealth, TONE_CLASSES } from "@/lib/status";
import { cn } from "@/lib/utils";
import {
    type AuditCheck,
    type SystemSettings,
    useAbout,
    useConfigVersion,
    useSelfAudit,
    useSystemMutations,
    useSystemSettings,
} from "@/queries/manage";
import { useEngineStatus } from "@/queries/monitor";

export const COMPONENT_LABEL: Record<string, string> = {
    dns_listening: "DNS server listening",
    proxy_listening: "Proxy listening",
    system_dns_applied: "System DNS applied",
    system_proxy_applied: "System proxy applied",
    kill_switch_active: "Kill switch active",
};

/** Plain-language explanation for each drift field the API can report. */
export const DRIFT_HELP: Record<string, string> = {
    engine: "The engine has not sent a heartbeat recently. Start it on the host, or check its logs.",
    config_version: "The engine runs an older configuration. It normally catches up within seconds.",
    "blocklist_version.dns": "The engine's DNS blocklist is behind. It re-downloads on the next poll.",
    "blocklist_version.proxy": "The engine's proxy blocklist is behind. It re-downloads on the next poll.",
    system_dns_applied: "System DNS on the host does not match the setting below.",
    system_proxy_applied: "The system proxy on the host does not match the setting below.",
    dns_listening: "The DNS server should be listening but is not (port in use or no permission?).",
    proxy_listening: "The proxy should be listening but is not (port in use?).",
    kill_switch_active: "The kill switch is active although its mode is off. Restart the engine to clear it.",
};

export default function SystemPage() {
    useEffect(() => {
        document.title = "System · SentinelProxy";
    }, []);
    return (
        <div className="space-y-6">
            <PageHeader
                title="System"
                description="Engine health, host settings, the security self-audit and versions."
            />
            <HostTrialBanner />
            <EngineCard />
            <SettingsSection />
            <GatewaySection />
            <SelfAuditSection />
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
                <ConfigCard />
                <AboutCard />
            </div>
        </div>
    );
}

function EngineCard() {
    const engine = useEngineStatus();
    const d = engine.data;
    const health = engineHealth(d);
    return (
        <SectionCard
            title="Engine"
            description="The data plane on this host (DNS server, proxy, host reconciler). Status comes from its heartbeats."
            actions={
                <ToneBadge
                    tone={health === "unknown" ? "neutral" : health}
                    label={ENGINE_HEALTH_LABEL[health]}
                />
            }
        >
            {engine.isPending ? (
                <TableSkeleton rows={3} columns={3} />
            ) : engine.isError ? (
                <ErrorState error={engine.error} onRetry={() => void engine.refetch()} />
            ) : d ? (
                <div className="grid gap-6 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)]">
                    <dl className="grid grid-cols-[10rem_1fr] gap-y-2 text-sm">
                        <dt className="text-muted-foreground">Last heartbeat</dt>
                        <dd title={d.last_heartbeat_at ? formatDateTime(d.last_heartbeat_at) : undefined}>
                            {formatRelative(d.last_heartbeat_at)}
                        </dd>
                        <dt className="text-muted-foreground">Engine version</dt>
                        <dd>
                            <Mono>{d.engine_version ?? "—"}</Mono>
                        </dd>
                        <dt className="text-muted-foreground">Uptime</dt>
                        <dd>{formatDuration(d.uptime_seconds)}</dd>
                        <dt className="text-muted-foreground">Config applied</dt>
                        <dd>
                            <Mono>v{d.applied_config_version ?? "—"}</Mono>{" "}
                            <span className="text-muted-foreground">of</span>{" "}
                            <Mono>v{d.desired.config_version}</Mono>
                        </dd>
                        <dt className="text-muted-foreground">Blocklists applied</dt>
                        <dd>
                            DNS <Mono>v{d.applied_blocklist_versions.dns ?? "—"}</Mono> /{" "}
                            <Mono>v{d.desired.blocklist_versions.dns}</Mono> · proxy{" "}
                            <Mono>v{d.applied_blocklist_versions.proxy ?? "—"}</Mono> /{" "}
                            <Mono>v{d.desired.blocklist_versions.proxy}</Mono>
                        </dd>
                    </dl>
                    <div className="space-y-3">
                        {Object.keys(d.components).length ? (
                            <ul className="flex flex-wrap gap-1.5" aria-label="Components">
                                {Object.entries(d.components).map(([k, v]) => (
                                    <li
                                        key={k}
                                        className={cn(
                                            "inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-xs font-medium",
                                            v ? TONE_CLASSES.online : TONE_CLASSES.neutral,
                                        )}
                                    >
                                        {v ? (
                                            <CheckCircle2 className="size-3" aria-hidden />
                                        ) : (
                                            <XCircle className="size-3" aria-hidden />
                                        )}
                                        {COMPONENT_LABEL[k] ?? k}
                                        <span className="sr-only">{v ? "yes" : "no"}</span>
                                    </li>
                                ))}
                            </ul>
                        ) : null}
                        {d.drift.length ? (
                            <ul className="space-y-2" aria-label="Drift">
                                {d.drift.map((item) => (
                                    <li
                                        key={item.field}
                                        className="rounded-md border border-drift/30 bg-drift/8 px-3 py-2 text-sm"
                                    >
                                        <p className="font-medium text-drift">{item.message}</p>
                                        <p className="mt-0.5 text-xs text-muted-foreground">
                                            {DRIFT_HELP[item.field] ??
                                                "The engine's state differs from the desired state."}{" "}
                                            Desired <Mono>{String(item.desired)}</Mono>, actual{" "}
                                            <Mono>{String(item.actual)}</Mono>.
                                        </p>
                                    </li>
                                ))}
                            </ul>
                        ) : (
                            <p className="flex items-center gap-2 text-sm text-allowed">
                                <CheckCircle2 className="size-4" aria-hidden /> No drift: the engine matches
                                the desired state.
                            </p>
                        )}
                        {d.last_errors.length ? (
                            <details className="text-sm">
                                <summary className="cursor-pointer text-muted-foreground">
                                    {d.last_errors.length} recent engine errors
                                </summary>
                                <ul className="mt-2 space-y-1 font-mono text-xs text-error">
                                    {d.last_errors.map((e, i) => (
                                        <li key={i}>{e}</li>
                                    ))}
                                </ul>
                            </details>
                        ) : null}
                    </div>
                </div>
            ) : null}
        </SectionCard>
    );
}

const HOSTNAME =
    /^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
const systemSchema = z.object({
    set_system_dns_on_start: z.boolean(),
    set_system_proxy_on_start: z.boolean(),
    kill_switch_mode: z.enum(["off", "proxy_only", "full"]),
    fail_mode: z.enum(["fail_open", "fail_closed"]),
    log_retention_days: z.coerce.number().int().min(1, "At least 1 day").max(3650, "At most 3650 days"),
    max_log_rows: z.coerce.number().int().min(1000, "At least 1,000").max(100_000_000, "At most 100,000,000"),
    dashboard_hostname: z.string().trim().regex(HOSTNAME, "A host name like sentinel.local"),
});
type SystemForm = z.infer<typeof systemSchema>;
const FIELDS = [
    "set_system_dns_on_start",
    "set_system_proxy_on_start",
    "kill_switch_mode",
    "fail_mode",
    "log_retention_days",
    "max_log_rows",
    "dashboard_hostname",
] as const;

/** Only the fields this form edits (client access lives on the DNS page). */
function pickSystemForm(s: SystemSettings): SystemForm {
    return {
        set_system_dns_on_start: s.set_system_dns_on_start,
        set_system_proxy_on_start: s.set_system_proxy_on_start,
        kill_switch_mode: s.kill_switch_mode,
        fail_mode: s.fail_mode,
        log_retention_days: s.log_retention_days,
        max_log_rows: s.max_log_rows,
        dashboard_hostname: s.dashboard_hostname,
    };
}

function SettingsSection() {
    const settings = useSystemSettings();
    if (settings.isPending) return <TableSkeleton rows={5} columns={2} />;
    if (settings.isError)
        return <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />;
    return <SettingsCard initial={settings.data} />;
}

function SettingsCard({ initial }: { initial: SystemSettings }) {
    const m = useSystemMutations();
    const values = useMemo(() => {
        return pickSystemForm(initial);
    }, [initial]);
    const form = useForm<SystemForm, unknown, SystemForm>({
        resolver: zodResolver(systemSchema) as never,
        values,
        resetOptions: { keepDirtyValues: true },
    });
    const [confirmFull, setConfirmFull] = useState(false);
    const dirty = form.formState.isDirty;
    const blocker = useUnsavedGuard(dirty);
    const e = form.formState.errors;
    const killSwitch = form.watch("kill_switch_mode");
    const failMode = form.watch("fail_mode");
    const submit = form.handleSubmit((v) =>
        m.settings.mutate(v, {
            onSuccess: (saved) => {
                form.reset(pickSystemForm(saved));
                toast.success("System settings saved");
            },
            onError: (err) => applyApiErrors(err, form.setError, FIELDS),
        }),
    );
    return (
        <SectionCard
            title="Host settings"
            description="The desired state the engine applies to this computer when it starts or reconciles."
        >
            <form onSubmit={submit} noValidate className="grid gap-6">
                <div className="grid gap-6 lg:grid-cols-2">
                    <div className="divide-y rounded-lg border px-4 py-1">
                        <Controller
                            control={form.control}
                            name="set_system_dns_on_start"
                            render={({ field }) => (
                                <SwitchRow
                                    label="Set system DNS on start"
                                    description="Point this host's DNS at the SentinelProxy DNS server (restored on stop)."
                                    checked={field.value}
                                    onCheckedChange={field.onChange}
                                />
                            )}
                        />
                        <Controller
                            control={form.control}
                            name="set_system_proxy_on_start"
                            render={({ field }) => (
                                <SwitchRow
                                    label="Set system proxy on start"
                                    description="Point this host's proxy setting at the SentinelProxy proxy (restored on stop)."
                                    checked={field.value}
                                    onCheckedChange={field.onChange}
                                />
                            )}
                        />
                    </div>
                    <div className="grid content-start gap-4 sm:grid-cols-2">
                        <FormField label="Log retention (days)" error={e.log_retention_days?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    {...form.register("log_retention_days")}
                                />
                            )}
                        </FormField>
                        <FormField label="Max rows per log table" error={e.max_log_rows?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    inputMode="numeric"
                                    aria-invalid={p.invalid}
                                    {...form.register("max_log_rows")}
                                />
                            )}
                        </FormField>
                        <FormField
                            label="Dashboard hostname"
                            error={e.dashboard_hostname?.message}
                            className="sm:col-span-2"
                            description="The local HTTPS name of this console."
                        >
                            {(p) => (
                                <Input
                                    id={p.id}
                                    className="font-mono"
                                    aria-invalid={p.invalid}
                                    aria-describedby={p.describedBy}
                                    {...form.register("dashboard_hostname")}
                                />
                            )}
                        </FormField>
                    </div>
                </div>
                <fieldset
                    className={cn(
                        "grid min-w-0 gap-3 rounded-lg border p-4",
                        killSwitch === "full" && "border-blocked/40 bg-blocked/5",
                    )}
                >
                    <legend className="px-1 text-sm font-medium">Kill switch</legend>
                    <p className="text-xs text-muted-foreground">
                        Windows Firewall rules that stop traffic from bypassing SentinelProxy on this
                        computer. The engine itself, this computer (loopback) and the local network are always
                        allowed.
                    </p>
                    <RadioGroup
                        value={killSwitch}
                        onValueChange={(v) => {
                            if (v === "full") setConfirmFull(true);
                            else
                                form.setValue("kill_switch_mode", v as SystemForm["kill_switch_mode"], {
                                    shouldDirty: true,
                                });
                        }}
                        className="grid gap-2 sm:grid-cols-3"
                        aria-label="Kill switch mode"
                    >
                        <label
                            htmlFor="ks-off"
                            className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-primary/50 has-[[data-state=checked]]:bg-primary/5"
                        >
                            <RadioGroupItem id="ks-off" value="off" aria-label="Off" className="mt-0.5" />
                            <span className="text-sm">
                                <span className="font-medium">Off</span> (default)
                                <span className="block text-xs text-muted-foreground">
                                    No firewall rules. Programs that ignore the proxy reach the internet
                                    directly.
                                </span>
                            </span>
                        </label>
                        <label
                            htmlFor="ks-proxy"
                            className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-primary/50 has-[[data-state=checked]]:bg-primary/5"
                        >
                            <RadioGroupItem
                                id="ks-proxy"
                                value="proxy_only"
                                aria-label="Proxy only"
                                className="mt-0.5"
                            />
                            <span className="text-sm">
                                <span className="font-medium">Proxy only</span>
                                <span className="block text-xs text-muted-foreground">
                                    Web traffic (ports 80 and 443) can only leave through the proxy.
                                </span>
                            </span>
                        </label>
                        <label
                            htmlFor="ks-full"
                            className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-blocked/50 has-[[data-state=checked]]:bg-blocked/5"
                        >
                            <RadioGroupItem id="ks-full" value="full" aria-label="Full" className="mt-0.5" />
                            <span className="text-sm">
                                <span className="font-medium">Full</span>
                                <span className="block text-xs text-muted-foreground">
                                    Blocks all other outbound traffic on this host.
                                </span>
                            </span>
                        </label>
                    </RadioGroup>
                    {killSwitch === "full" ? (
                        <p className="flex items-start gap-2 text-xs font-medium text-blocked" role="alert">
                            <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />
                            "Full" blocks all outbound traffic on this computer except SentinelProxy itself
                            and the local network: remote-access tools, updates and other programs are cut
                            off. With "fail closed" this stays in place while the engine is stopped.
                        </p>
                    ) : null}
                </fieldset>
                <fieldset className="grid min-w-0 gap-3 rounded-lg border p-4">
                    <legend className="px-1 text-sm font-medium">If the engine stops</legend>
                    <p className="text-xs text-muted-foreground">
                        What devices using SentinelProxy experience while the engine is not running.
                    </p>
                    <RadioGroup
                        value={failMode}
                        onValueChange={(v) =>
                            form.setValue("fail_mode", v as SystemForm["fail_mode"], { shouldDirty: true })
                        }
                        className="grid gap-2 sm:grid-cols-2"
                        aria-label="Fail mode"
                    >
                        <label
                            htmlFor="fm-open"
                            className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-primary/50 has-[[data-state=checked]]:bg-primary/5"
                        >
                            <RadioGroupItem id="fm-open" value="fail_open" className="mt-0.5" />
                            <span className="text-sm">
                                <span className="font-medium">Fail open</span> (default)
                                <span className="block text-xs text-muted-foreground">
                                    This host's DNS and proxy settings are restored, so the internet keeps
                                    working, unfiltered.
                                </span>
                            </span>
                        </label>
                        <label
                            htmlFor="fm-closed"
                            className="flex cursor-pointer gap-3 rounded-lg border p-3 has-[[data-state=checked]]:border-blocked/50 has-[[data-state=checked]]:bg-blocked/5"
                        >
                            <RadioGroupItem id="fm-closed" value="fail_closed" className="mt-0.5" />
                            <span className="text-sm">
                                <span className="font-medium">Fail closed</span>
                                <span className="block text-xs text-muted-foreground">
                                    Settings stay pointed at SentinelProxy, so nothing resolves until the
                                    engine is back. Nothing is ever unfiltered.
                                </span>
                            </span>
                        </label>
                    </RadioGroup>
                </fieldset>
                <SaveBar
                    dirty={dirty}
                    pending={m.settings.isPending}
                    onReset={() => form.reset()}
                    error={e.root?.message}
                />
            </form>
            <UnsavedChangesDialog blocker={blocker} />
            <ConfirmDialog
                open={confirmFull}
                onOpenChange={setConfirmFull}
                title="Turn the kill switch to FULL?"
                description="It blocks all outbound traffic on this host except SentinelProxy, loopback and the local network (Windows Firewall). You may lose remote access to this machine. Save the form afterwards to apply."
                confirmText="FULL"
                confirmLabel="Set to full"
                onConfirm={() => {
                    form.setValue("kill_switch_mode", "full", { shouldDirty: true });
                    setConfirmFull(false);
                }}
            />
        </SectionCard>
    );
}

const STATUS_ICON = {
    ok: <CheckCircle2 className="size-4 text-allowed" aria-hidden />,
    warn: <CircleAlert className="size-4 text-warn" aria-hidden />,
    fail: <XCircle className="size-4 text-blocked" aria-hidden />,
};

export function sortChecks(checks: AuditCheck[]): AuditCheck[] {
    const rank = { fail: 0, warn: 1, ok: 2 } as const;
    return [...checks].sort((a, b) => rank[a.status] - rank[b.status] || a.id.localeCompare(b.id));
}

function SelfAuditSection() {
    const audit = useSelfAudit();
    const checks = sortChecks(audit.data?.checks ?? []);
    const counts = {
        ok: 0,
        warn: 0,
        fail: 0,
        ...Object.fromEntries(
            ["ok", "warn", "fail"].map((s) => [s, checks.filter((c) => c.status === s).length]),
        ),
    };
    return (
        <SectionCard
            title="Security self-audit"
            description={
                audit.data
                    ? `Run ${formatRelative(audit.data.generated_at)} · ${counts.fail} failing, ${counts.warn} warnings, ${counts.ok} passing`
                    : "Checks secrets, the CA, users, the engine and settings."
            }
            actions={
                <Button
                    variant="outline"
                    size="sm"
                    onClick={() => void audit.refetch()}
                    disabled={audit.isFetching}
                >
                    <RefreshCw className={cn(audit.isFetching && "animate-spin")} aria-hidden /> Re-run
                </Button>
            }
        >
            {audit.isPending ? (
                <TableSkeleton rows={6} columns={2} />
            ) : audit.isError ? (
                <ErrorState error={audit.error} onRetry={() => void audit.refetch()} />
            ) : (
                <ul
                    className="divide-y rounded-lg border"
                    aria-label="Self-audit checks"
                    data-testid="self-audit"
                >
                    {checks.map((c) => (
                        <li key={c.id} className="flex gap-3 px-4 py-3">
                            <span className="mt-0.5">{STATUS_ICON[c.status]}</span>
                            <div className="min-w-0 flex-1">
                                <p className="flex flex-wrap items-center gap-2 text-sm">
                                    <span className="font-medium">{c.message}</span>
                                    <span className="sr-only">status {c.status}</span>
                                </p>
                                <p className="font-mono text-xs text-muted-foreground">{c.id}</p>
                                {c.fix && c.status !== "ok" ? (
                                    <p className="mt-1 text-xs">Fix: {c.fix}</p>
                                ) : null}
                            </div>
                        </li>
                    ))}
                </ul>
            )}
        </SectionCard>
    );
}

function ConfigCard() {
    const version = useConfigVersion();
    return (
        <SectionCard
            title="Configuration"
            description="Every change bumps the version once and is recorded in the audit log."
        >
            <div className="flex flex-wrap items-center justify-between gap-4">
                <p className="text-sm">
                    Current version{" "}
                    <span className="tabular ml-1 text-2xl font-semibold">
                        {version.data ? formatNumber(version.data.version) : "—"}
                    </span>
                </p>
                <Button asChild variant="outline" size="sm">
                    <a href="/api/v1/config/snapshot" download="sentinel-config-snapshot.json">
                        <Download aria-hidden /> Snapshot JSON
                    </a>
                </Button>
            </div>
        </SectionCard>
    );
}

function AboutCard() {
    const about = useAbout();
    const d = about.data;
    return (
        <SectionCard title="About" description="SentinelProxy v2 control plane and console.">
            {about.isPending ? (
                <TableSkeleton rows={3} columns={2} />
            ) : d ? (
                <dl className="grid grid-cols-[9rem_1fr] gap-y-1.5 text-sm">
                    <dt className="text-muted-foreground">API</dt>
                    <dd>
                        <Mono>{d.api_version}</Mono>{" "}
                        <span className="text-xs text-muted-foreground">({d.environment})</span>
                    </dd>
                    <dt className="text-muted-foreground">Database schema</dt>
                    <dd>
                        <Mono>{d.schema_revision ?? "—"}</Mono>
                    </dd>
                    <dt className="text-muted-foreground">Engine</dt>
                    <dd>
                        <Mono>{d.engine_version ?? "not seen yet"}</Mono>
                    </dd>
                    <dt className="text-muted-foreground">Python</dt>
                    <dd>
                        <Mono>{d.python_version}</Mono>
                    </dd>
                    <dt className="text-muted-foreground">Docs</dt>
                    <dd className="flex flex-wrap gap-x-3">
                        <a
                            className="inline-flex items-center gap-1 text-primary hover:underline"
                            href="/api/docs"
                            target="_blank"
                            rel="noreferrer"
                        >
                            API reference <ExternalLink className="size-3" aria-hidden />
                        </a>
                        <span className="inline-flex items-center gap-1 text-muted-foreground">
                            <Info className="size-3" aria-hidden /> docs/ in the repository
                        </span>
                    </dd>
                </dl>
            ) : null}
        </SectionCard>
    );
}
