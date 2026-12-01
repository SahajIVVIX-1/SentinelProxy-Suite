import { zodResolver } from "@hookform/resolvers/zod";
import { Clock, Loader2, Lock, MonitorSmartphone, Plus, Trash2, UserPlus } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Controller, useForm } from "react-hook-form";
import { useSearchParams } from "react-router";
import { toast } from "sonner";
import { z } from "zod";
import { ClientCell, Mono, ToneBadge } from "@/components/data/cells";
import { ConfirmDialog } from "@/components/data/confirm-dialog";
import {
    FormField,
    InfoTip,
    ReadOnlyBanner,
    SaveBar,
    SectionCard,
    SwitchRow,
    UnsavedChangesDialog,
} from "@/components/data/form";
import { PageHeader } from "@/components/data/page-header";
import { ScheduleEditor } from "@/components/data/schedule-editor";
import { EmptyState, ErrorState, TableSkeleton } from "@/components/data/states";
import { TagInput } from "@/components/data/tag-input";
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
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { useUnsavedGuard } from "@/hooks/use-unsaved-guard";
import { errorMessage } from "@/lib/api/errors";
import type { Assignment } from "@/lib/api/types";
import { normalizeDomain } from "@/lib/domain-parse";
import { applyApiErrors } from "@/lib/form-errors";
import { formatNumber, formatRelative } from "@/lib/format";
import { describeSchedule, normalizeSchedule, type Schedule, validateSchedule } from "@/lib/schedule";
import { cn } from "@/lib/utils";
import { useIsAdmin } from "@/queries/auth";
import { type Profile, usePolicyMutations, useProfiles } from "@/queries/manage";
import { useAssignments, useClients } from "@/queries/monitor";

const TIMEZONES: string[] = (() => {
    try {
        return Intl.supportedValuesOf("timeZone");
    } catch {
        return ["UTC", "Asia/Kolkata", "Europe/London", "America/New_York"];
    }
})();

/** Browsers list canonical zone names (Chromium: Asia/Calcutta); always offer the stored value too. */
export function timezoneOptions(current: string, zones: readonly string[] = TIMEZONES): string[] {
    return current && !zones.includes(current) ? [current, ...zones] : [...zones];
}

export default function PoliciesPage() {
    const canEdit = useIsAdmin();
    useEffect(() => {
        document.title = "Policies · SentinelProxy";
    }, []);
    return (
        <div className="space-y-6">
            <PageHeader
                title="Policies"
                description="Profiles decide what a device may reach and when. Assign devices by MAC or IP; unassigned devices use the default rules."
            />
            {canEdit ? null : <ReadOnlyBanner />}
            <ProfilesSection canEdit={canEdit} />
            <AssignmentsSection canEdit={canEdit} />
        </div>
    );
}

// ------------------------------------------------------------------ profiles

function ProfilesSection({ canEdit }: { canEdit: boolean }) {
    const profiles = useProfiles();
    const [params, setParams] = useSearchParams();
    const selectedParam = params.get("profile");
    const select = (id: string | null) =>
        setParams((p) => {
            const n = new URLSearchParams(p);
            if (id) n.set("profile", id);
            else n.delete("profile");
            return n;
        });

    if (profiles.isPending) return <TableSkeleton rows={4} />;
    if (profiles.isError)
        return <ErrorState error={profiles.error} onRetry={() => void profiles.refetch()} />;
    const list = profiles.data;
    const current =
        selectedParam === "new"
            ? null
            : (list.find((p) => String(p.id) === selectedParam) ?? list[0] ?? null);
    const creating = selectedParam === "new";

    return (
        <section
            aria-labelledby="profiles-heading"
            className="grid grid-cols-1 gap-6 lg:grid-cols-[18rem_minmax(0,1fr)]"
        >
            <div className="space-y-3">
                <div className="flex items-center justify-between">
                    <h2 id="profiles-heading" className="text-base font-semibold">
                        Profiles
                    </h2>
                    {canEdit ? (
                        <Button size="sm" variant="outline" onClick={() => select("new")}>
                            <Plus aria-hidden /> New
                        </Button>
                    ) : null}
                </div>
                <nav aria-label="Profiles">
                    <ul className="space-y-1.5">
                        {list.map((p) => {
                            const active = !creating && current?.id === p.id;
                            return (
                                <li key={p.id}>
                                    <button
                                        type="button"
                                        aria-current={active ? "true" : undefined}
                                        onClick={() => select(String(p.id))}
                                        className={cn(
                                            "w-full rounded-lg border px-3 py-2.5 text-left transition-colors focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none",
                                            active
                                                ? "border-primary/50 bg-primary/8"
                                                : "bg-card hover:bg-muted/50",
                                        )}
                                    >
                                        <span className="flex items-center gap-2 text-sm font-medium">
                                            {p.name}
                                            {p.builtin ? <ToneBadge tone="neutral" label="built-in" /> : null}
                                        </span>
                                        <span className="mt-0.5 block text-xs text-muted-foreground">
                                            <Clock className="mr-1 inline size-3" aria-hidden />
                                            {describeSchedule(p.schedule as Schedule)}
                                        </span>
                                    </button>
                                </li>
                            );
                        })}
                    </ul>
                </nav>
            </div>
            {creating || current ? (
                <ProfileEditor
                    key={creating ? "new" : current!.id}
                    profile={creating ? null : current}
                    canEdit={canEdit}
                    onSaved={(p) => select(String(p.id))}
                    onDeleted={() => select(null)}
                />
            ) : (
                <EmptyState title="No profiles" description="Create a profile to apply rules to devices." />
            )}
        </section>
    );
}

const NAME = /^[A-Za-z0-9][A-Za-z0-9 _.-]{0,31}$/;
const profileSchema = z.object({
    name: z.string().trim().regex(NAME, "1–32 characters: letters, digits, space, _ . -"),
    description: z.string().max(200),
    safe_search: z.boolean(),
    block_trackers: z.boolean(),
    block_suspicious_tlds: z.boolean(),
    blocked_domains: z.array(z.string()).max(1000),
    out_of_schedule_action: z.enum(["allow", "block"]),
    timezone: z.string().min(1).max(64),
    schedule: z.custom<Schedule>(
        (v) => validateSchedule(v as Schedule).length === 0,
        "Fix the schedule problems listed above",
    ),
});
type ProfileForm = z.infer<typeof profileSchema>;
const PROFILE_FIELDS = [
    "name",
    "description",
    "safe_search",
    "block_trackers",
    "block_suspicious_tlds",
    "blocked_domains",
    "out_of_schedule_action",
    "timezone",
    "schedule",
] as const;

function toForm(p: Profile | null): ProfileForm {
    return {
        name: p?.name ?? "",
        description: p?.description ?? "",
        safe_search: p?.safe_search ?? false,
        block_trackers: p?.block_trackers ?? false,
        block_suspicious_tlds: p?.block_suspicious_tlds ?? false,
        blocked_domains: p?.blocked_domains ?? [],
        out_of_schedule_action: (p?.out_of_schedule_action as "allow" | "block") ?? "block",
        timezone: p?.timezone ?? "Asia/Kolkata",
        schedule: (p?.schedule as Schedule) ?? {},
    };
}

function ProfileEditor({
    profile,
    canEdit,
    onSaved,
    onDeleted,
}: {
    profile: Profile | null;
    canEdit: boolean;
    onSaved: (p: Profile) => void;
    onDeleted: () => void;
}) {
    const m = usePolicyMutations();
    const [deleting, setDeleting] = useState(false);
    const values = useMemo(() => toForm(profile), [profile]);
    const form = useForm<ProfileForm>({
        resolver: zodResolver(profileSchema),
        values,
        resetOptions: { keepDirtyValues: true },
    });
    const dirty = form.formState.isDirty || !profile;
    const blocker = useUnsavedGuard(form.formState.isDirty);
    const e = form.formState.errors;
    const pending = m.createProfile.isPending || m.updateProfile.isPending;

    const submit = form.handleSubmit((v) => {
        const body = { ...v, schedule: normalizeSchedule(v.schedule) };
        const handlers = {
            onSuccess: (saved: Profile) => {
                form.reset(toForm(saved));
                toast.success(profile ? `${saved.name} saved` : `${saved.name} created`);
                onSaved(saved);
            },
            onError: (err: unknown) => applyApiErrors(err, form.setError, PROFILE_FIELDS),
        };
        if (profile) m.updateProfile.mutate({ id: profile.id, body }, handlers);
        else m.createProfile.mutate(body, handlers);
    });

    return (
        <SectionCard
            title={profile ? profile.name : "New profile"}
            description={
                profile?.builtin
                    ? "Built-in profile: you can change its rules, but it cannot be deleted."
                    : profile?.description || undefined
            }
            actions={
                canEdit && profile ? (
                    profile.builtin ? (
                        <span className="inline-flex items-center gap-1">
                            <Button variant="outline" size="sm" disabled>
                                <Lock aria-hidden /> Delete
                            </Button>
                            <InfoTip text="Built-in profiles ship with SentinelProxy and defaults refer to them, so they cannot be deleted. You can still change their rules." />
                        </span>
                    ) : (
                        <Button variant="outline" size="sm" onClick={() => setDeleting(true)}>
                            <Trash2 aria-hidden /> Delete
                        </Button>
                    )
                ) : null
            }
        >
            <form onSubmit={submit} noValidate>
                <fieldset disabled={!canEdit} className="grid min-w-0 grid-cols-1 gap-6">
                    <div className="grid gap-4 sm:grid-cols-2">
                        <FormField label="Name" error={e.name?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    aria-invalid={p.invalid}
                                    aria-describedby={p.describedBy}
                                    {...form.register("name")}
                                />
                            )}
                        </FormField>
                        <FormField
                            label="Timezone"
                            error={e.timezone?.message}
                            description="Schedules use this zone's local time."
                        >
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="timezone"
                                    render={({ field }) => (
                                        <Select
                                            value={field.value}
                                            onValueChange={field.onChange}
                                            disabled={!canEdit}
                                        >
                                            <SelectTrigger
                                                id={p.id}
                                                className="w-full"
                                                aria-describedby={p.describedBy}
                                            >
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent className="max-h-72">
                                                {timezoneOptions(field.value).map((tz) => (
                                                    <SelectItem key={tz} value={tz}>
                                                        {tz}
                                                    </SelectItem>
                                                ))}
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                    </div>
                    <FormField label="Description" optional error={e.description?.message}>
                        {(p) => (
                            <Textarea id={p.id} rows={2} maxLength={200} {...form.register("description")} />
                        )}
                    </FormField>
                    <div className="divide-y rounded-lg border px-4 py-1">
                        {(
                            [
                                [
                                    "safe_search",
                                    "SafeSearch",
                                    "Rewrites Google, Bing, YouTube and DuckDuckGo to their safe versions.",
                                ],
                                [
                                    "block_trackers",
                                    "Block trackers",
                                    "Blocks domains matching the adaptive tracker keywords.",
                                ],
                                [
                                    "block_suspicious_tlds",
                                    "Block suspicious TLDs",
                                    "Blocks the TLDs on the adaptive suspicious list (zip, top, …).",
                                ],
                            ] as const
                        ).map(([name, label, description]) => (
                            <Controller
                                key={name}
                                control={form.control}
                                name={name}
                                render={({ field }) => (
                                    <SwitchRow
                                        label={label}
                                        description={description}
                                        checked={field.value}
                                        onCheckedChange={field.onChange}
                                        disabled={!canEdit}
                                    />
                                )}
                            />
                        ))}
                    </div>
                    <FormField
                        label="Extra blocked domains"
                        error={e.blocked_domains?.message}
                        description="Blocked only for devices with this profile (subdomains included)."
                    >
                        {(p) => (
                            <Controller
                                control={form.control}
                                name="blocked_domains"
                                render={({ field }) => (
                                    <TagInput
                                        id={p.id}
                                        describedBy={p.describedBy}
                                        label="Extra blocked domains"
                                        value={field.value}
                                        onChange={field.onChange}
                                        disabled={!canEdit}
                                        placeholder="games.example, social.example"
                                        normalize={(v) => {
                                            const r = normalizeDomain(v);
                                            return "domain" in r ? r.domain : v.trim().toLowerCase();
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
                    <div className="grid min-w-0 grid-cols-1 gap-3">
                        <Label className="text-sm">Schedule</Label>
                        <Controller
                            control={form.control}
                            name="schedule"
                            render={({ field }) => (
                                <ScheduleEditor
                                    value={field.value}
                                    onChange={field.onChange}
                                    disabled={!canEdit}
                                />
                            )}
                        />
                        {e.schedule?.message ? (
                            <p className="text-xs text-blocked">{e.schedule.message}</p>
                        ) : null}
                        <FormField label="Outside the schedule">
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="out_of_schedule_action"
                                    render={({ field }) => (
                                        <Select
                                            value={field.value}
                                            onValueChange={field.onChange}
                                            disabled={!canEdit}
                                        >
                                            <SelectTrigger id={p.id} className="w-full sm:w-72">
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                <SelectItem value="block">Block all traffic</SelectItem>
                                                <SelectItem value="allow">
                                                    Allow (schedule is informational)
                                                </SelectItem>
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                    </div>
                </fieldset>
                {canEdit ? (
                    <SaveBar
                        dirty={dirty}
                        pending={pending}
                        onReset={() => form.reset(toForm(profile))}
                        error={e.root?.message}
                        saveLabel={profile ? "Save profile" : "Create profile"}
                    />
                ) : null}
            </form>
            <UnsavedChangesDialog blocker={blocker} />
            <ConfirmDialog
                open={deleting}
                onOpenChange={setDeleting}
                title={`Delete ${profile?.name}?`}
                description="Devices assigned to it must be reassigned first; the API refuses otherwise."
                confirmLabel="Delete profile"
                pending={m.deleteProfile.isPending}
                onConfirm={() =>
                    profile &&
                    m.deleteProfile.mutate(profile.id, {
                        onSuccess: () => {
                            toast.success(`${profile.name} deleted`);
                            setDeleting(false);
                            onDeleted();
                        },
                        onError: (err) => {
                            toast.error(errorMessage(err));
                            setDeleting(false);
                        },
                    })
                }
            />
        </SectionCard>
    );
}

// ------------------------------------------------------------------ assignments

function AssignmentsSection({ canEdit }: { canEdit: boolean }) {
    const assignments = useAssignments();
    const profiles = useProfiles();
    const m = usePolicyMutations();
    const [adding, setAdding] = useState(false);
    const [removing, setRemoving] = useState<Assignment | null>(null);
    const names = new Map((profiles.data ?? []).map((p) => [p.id, p.name]));
    const list = assignments.data ?? [];

    return (
        <SectionCard
            title="Device assignments"
            description="Which profile applies to which device. MAC is preferred (IPs change). Privacy shield: the device's DNS and proxy traffic is not logged."
            actions={
                canEdit ? (
                    <Button size="sm" onClick={() => setAdding(true)}>
                        <UserPlus aria-hidden /> Assign device
                    </Button>
                ) : null
            }
        >
            {assignments.isPending ? (
                <TableSkeleton rows={3} />
            ) : assignments.isError ? (
                <ErrorState error={assignments.error} onRetry={() => void assignments.refetch()} />
            ) : list.length === 0 ? (
                <EmptyState
                    icon={<MonitorSmartphone aria-hidden />}
                    title="No devices assigned"
                    description="Pick a device from recent clients and give it a profile."
                    action={
                        canEdit ? <Button onClick={() => setAdding(true)}>Assign a device</Button> : undefined
                    }
                    className="border-0"
                />
            ) : (
                <Table aria-label="Device assignments">
                    <TableHeader>
                        <TableRow className="hover:bg-transparent">
                            {["Device", "MAC", "IP", "Profile", "Privacy shield", ""].map((h) => (
                                <TableHead
                                    key={h || "actions"}
                                    className={cn(
                                        "text-xs font-medium tracking-wide text-muted-foreground uppercase",
                                        (h === "MAC" || h === "Privacy shield") && "hidden sm:table-cell",
                                    )}
                                >
                                    {h || <span className="sr-only">Actions</span>}
                                </TableHead>
                            ))}
                        </TableRow>
                    </TableHeader>
                    <TableBody>
                        {list.map((a) => (
                            <TableRow key={a.id}>
                                <TableCell className="font-medium">
                                    {a.label || <span className="text-muted-foreground">Unnamed</span>}
                                </TableCell>
                                <TableCell className="hidden sm:table-cell">
                                    {a.mac ? <Mono>{a.mac}</Mono> : "—"}
                                </TableCell>
                                <TableCell>{a.ip ? <Mono>{a.ip}</Mono> : "—"}</TableCell>
                                <TableCell>
                                    {canEdit ? (
                                        <Select
                                            value={String(a.profile_id)}
                                            onValueChange={(v) =>
                                                m.updateAssignment.mutate(
                                                    { id: a.id, body: { profile_id: Number(v) } },
                                                    {
                                                        onSuccess: () =>
                                                            toast.success(
                                                                `${a.label || a.mac || a.ip} → ${names.get(Number(v))}`,
                                                            ),
                                                        onError: (err) => toast.error(errorMessage(err)),
                                                    },
                                                )
                                            }
                                        >
                                            <SelectTrigger
                                                size="sm"
                                                className="w-36"
                                                aria-label={`Profile for ${a.label || a.mac || a.ip}`}
                                            >
                                                <SelectValue />
                                            </SelectTrigger>
                                            <SelectContent>
                                                {(profiles.data ?? []).map((p) => (
                                                    <SelectItem key={p.id} value={String(p.id)}>
                                                        {p.name}
                                                    </SelectItem>
                                                ))}
                                            </SelectContent>
                                        </Select>
                                    ) : (
                                        (names.get(a.profile_id) ?? a.profile_id)
                                    )}
                                </TableCell>
                                <TableCell className="hidden sm:table-cell">
                                    <Switch
                                        checked={a.privacy_shield}
                                        disabled={!canEdit}
                                        aria-label={`Privacy shield for ${a.label || a.mac || a.ip}`}
                                        onCheckedChange={(privacy_shield) =>
                                            m.updateAssignment.mutate(
                                                { id: a.id, body: { privacy_shield } },
                                                {
                                                    onSuccess: () =>
                                                        toast.success(
                                                            privacy_shield
                                                                ? "Privacy shield on: this device's traffic is no longer logged"
                                                                : "Privacy shield off",
                                                        ),
                                                    onError: (err) => toast.error(errorMessage(err)),
                                                },
                                            )
                                        }
                                    />
                                </TableCell>
                                <TableCell className="text-right">
                                    {canEdit ? (
                                        <Button
                                            variant="ghost"
                                            size="icon"
                                            aria-label={`Remove assignment ${a.label || a.mac || a.ip}`}
                                            onClick={() => setRemoving(a)}
                                        >
                                            <Trash2 aria-hidden />
                                        </Button>
                                    ) : null}
                                </TableCell>
                            </TableRow>
                        ))}
                    </TableBody>
                </Table>
            )}
            {adding ? <AssignDialog onClose={() => setAdding(false)} existing={list} /> : null}
            <ConfirmDialog
                open={!!removing}
                onOpenChange={(open) => !open && setRemoving(null)}
                title="Remove this assignment?"
                description="The device falls back to the default rules."
                confirmLabel="Remove"
                pending={m.deleteAssignment.isPending}
                onConfirm={() =>
                    removing &&
                    m.deleteAssignment.mutate(removing.id, {
                        onSuccess: () => {
                            toast.success("Assignment removed");
                            setRemoving(null);
                        },
                    })
                }
            />
        </SectionCard>
    );
}

const MAC = /^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i;
const IP = /^(\d{1,3}\.){3}\d{1,3}$|^[0-9a-f:]+$/i;
const assignSchema = z
    .object({
        mac: z
            .string()
            .trim()
            .refine((v) => !v || MAC.test(v), "Format aa:bb:cc:dd:ee:ff"),
        ip: z
            .string()
            .trim()
            .refine((v) => !v || IP.test(v), "An IPv4 or IPv6 address"),
        label: z.string().trim().max(64),
        profile_id: z.string().min(1, "Choose a profile"),
    })
    .refine((v) => v.mac || v.ip, { path: ["mac"], message: "Give a MAC address, an IP, or both" });
type AssignForm = z.infer<typeof assignSchema>;

function AssignDialog({ onClose, existing }: { onClose: () => void; existing: Assignment[] }) {
    const m = usePolicyMutations();
    const profiles = useProfiles();
    const clients = useClients("24h");
    const form = useForm<AssignForm>({
        resolver: zodResolver(assignSchema),
        defaultValues: { mac: "", ip: "", label: "", profile_id: "" },
    });
    const taken = useMemo(
        () => new Set(existing.flatMap((a) => [a.mac, a.ip].filter(Boolean) as string[])),
        [existing],
    );
    const recent = (clients.data?.items ?? [])
        .filter((c) => !taken.has(c.client_ip) && !(c.client_mac && taken.has(c.client_mac)))
        .slice(0, 8);
    const e = form.formState.errors;
    const submit = form.handleSubmit((v) =>
        m.createAssignment.mutate(
            {
                mac: v.mac || null,
                ip: v.ip || null,
                label: v.label,
                profile_id: Number(v.profile_id),
                privacy_shield: false,
            },
            {
                onSuccess: () => {
                    toast.success("Device assigned");
                    onClose();
                },
                onError: (err) => applyApiErrors(err, form.setError, ["mac", "ip", "label", "profile_id"]),
            },
        ),
    );
    return (
        <Dialog open onOpenChange={(open) => !open && onClose()}>
            <DialogContent className="sm:max-w-xl">
                <DialogHeader>
                    <DialogTitle>Assign a device</DialogTitle>
                    <DialogDescription>Pick a recent client or enter its MAC / IP.</DialogDescription>
                </DialogHeader>
                {recent.length ? (
                    <div className="space-y-2">
                        <p className="text-xs font-medium tracking-wide text-muted-foreground uppercase">
                            Recent clients (24 h)
                        </p>
                        <ul
                            className="grid max-h-48 gap-1 overflow-y-auto"
                            aria-label="Recent clients"
                            data-testid="recent-clients"
                        >
                            {recent.map((c) => (
                                <li key={c.client_ip}>
                                    <button
                                        type="button"
                                        className="flex w-full items-center justify-between gap-3 rounded-md border px-3 py-2 text-left hover:bg-muted/50 focus-visible:ring-2 focus-visible:ring-ring/50 focus-visible:outline-none"
                                        onClick={() => {
                                            form.setValue("ip", c.client_ip, { shouldDirty: true });
                                            form.setValue("mac", c.client_mac ?? "", { shouldDirty: true });
                                            if (!form.getValues("label"))
                                                form.setValue("label", c.label ?? "", { shouldDirty: true });
                                        }}
                                    >
                                        <ClientCell ip={c.client_ip} mac={c.client_mac} link={false} />
                                        <span className="text-xs whitespace-nowrap text-muted-foreground">
                                            {formatNumber(c.queries)} queries · {formatRelative(c.last_seen)}
                                        </span>
                                    </button>
                                </li>
                            ))}
                        </ul>
                    </div>
                ) : null}
                <form id="assign-form" onSubmit={submit} noValidate className="grid gap-4">
                    {e.root ? (
                        <p role="alert" className="text-sm text-blocked">
                            {e.root.message}
                        </p>
                    ) : null}
                    <div className="grid gap-4 sm:grid-cols-2">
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
                        <FormField label="IP address" error={e.ip?.message}>
                            {(p) => (
                                <Input
                                    id={p.id}
                                    className="font-mono"
                                    placeholder="192.168.1.20"
                                    aria-invalid={p.invalid}
                                    {...form.register("ip")}
                                />
                            )}
                        </FormField>
                    </div>
                    <div className="grid gap-4 sm:grid-cols-2">
                        <FormField label="Label" optional error={e.label?.message}>
                            {(p) => (
                                <Input id={p.id} placeholder="Kid's tablet" {...form.register("label")} />
                            )}
                        </FormField>
                        <FormField label="Profile" error={e.profile_id?.message}>
                            {(p) => (
                                <Controller
                                    control={form.control}
                                    name="profile_id"
                                    render={({ field }) => (
                                        <Select value={field.value} onValueChange={field.onChange}>
                                            <SelectTrigger
                                                id={p.id}
                                                className="w-full"
                                                aria-invalid={p.invalid}
                                            >
                                                <SelectValue placeholder="Choose…" />
                                            </SelectTrigger>
                                            <SelectContent>
                                                {(profiles.data ?? []).map((pr) => (
                                                    <SelectItem key={pr.id} value={String(pr.id)}>
                                                        {pr.name}
                                                    </SelectItem>
                                                ))}
                                            </SelectContent>
                                        </Select>
                                    )}
                                />
                            )}
                        </FormField>
                    </div>
                </form>
                <DialogFooter>
                    <Button variant="outline" onClick={onClose}>
                        Cancel
                    </Button>
                    <Button type="submit" form="assign-form" disabled={m.createAssignment.isPending}>
                        {m.createAssignment.isPending ? (
                            <Loader2 className="animate-spin" aria-hidden />
                        ) : null}
                        Assign
                    </Button>
                </DialogFooter>
            </DialogContent>
        </Dialog>
    );
}
