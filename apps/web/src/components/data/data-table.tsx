import {
    type ColumnDef,
    flexRender,
    getCoreRowModel,
    useReactTable,
    type VisibilityState,
} from "@tanstack/react-table";
import { ChevronLeft, ChevronRight, ChevronsLeft, Columns3 } from "lucide-react";
import { type ReactNode, useState } from "react";
import { Button } from "@/components/ui/button";
import {
    DropdownMenu,
    DropdownMenuCheckboxItem,
    DropdownMenuContent,
    DropdownMenuLabel,
    DropdownMenuSeparator,
    DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { cn } from "@/lib/utils";
import { EmptyState, ErrorState, TableSkeleton } from "./states";

export interface CursorPagination {
    /** 1-based page number (for display). */
    page: number;
    hasNext: boolean;
    hasPrev: boolean;
    onNext: () => void;
    onPrev: () => void;
    onFirst: () => void;
}

export interface DataTableProps<T> {
    columns: ColumnDef<T, unknown>[];
    data: T[] | undefined;
    /** Stable row id (e.g. the API id). */
    getRowId: (row: T) => string;
    loading?: boolean;
    /** True while a new page/filter loads on top of existing rows. */
    fetching?: boolean;
    error?: unknown;
    onRetry?: () => void;
    empty?: { title: string; description?: ReactNode; action?: ReactNode };
    filters?: ReactNode;
    toolbar?: ReactNode;
    pagination?: CursorPagination;
    onRowClick?: (row: T) => void;
    initialHidden?: string[];
    label: string;
    className?: string;
}

/**
 * Server-side table: the API filters and pages (opaque cursors), this renders.
 * Column visibility is local; filters and cursor live in the URL (owned by the page).
 */
export function DataTable<T>({
    columns,
    data,
    getRowId,
    loading,
    fetching,
    error,
    onRetry,
    empty,
    filters,
    toolbar,
    pagination,
    onRowClick,
    initialHidden = [],
    label,
    className,
}: DataTableProps<T>) {
    const [columnVisibility, setColumnVisibility] = useState<VisibilityState>(() =>
        Object.fromEntries(initialHidden.map((id) => [id, false])),
    );
    const table = useReactTable({
        data: data ?? [],
        columns,
        getRowId,
        state: { columnVisibility },
        onColumnVisibilityChange: setColumnVisibility,
        getCoreRowModel: getCoreRowModel(),
        manualPagination: true,
        manualFiltering: true,
    });
    const hideable = table.getAllLeafColumns().filter((c) => c.getCanHide());
    const rows = table.getRowModel().rows;

    return (
        <div className={cn("overflow-hidden rounded-lg border bg-card", className)}>
            {filters || toolbar || hideable.length ? (
                <div className="flex flex-wrap items-center gap-2 border-b p-3">
                    <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2">{filters}</div>
                    <div className="flex items-center gap-2">
                        {toolbar}
                        {hideable.length ? (
                            <DropdownMenu>
                                <DropdownMenuTrigger asChild>
                                    <Button variant="outline" size="sm" aria-label="Choose columns">
                                        <Columns3 aria-hidden />
                                        <span className="hidden sm:inline">Columns</span>
                                    </Button>
                                </DropdownMenuTrigger>
                                <DropdownMenuContent align="end" className="w-48">
                                    <DropdownMenuLabel>Visible columns</DropdownMenuLabel>
                                    <DropdownMenuSeparator />
                                    {hideable.map((column) => (
                                        <DropdownMenuCheckboxItem
                                            key={column.id}
                                            checked={column.getIsVisible()}
                                            onCheckedChange={(value) => column.toggleVisibility(!!value)}
                                            onSelect={(event) => event.preventDefault()}
                                        >
                                            {typeof column.columnDef.header === "string"
                                                ? column.columnDef.header
                                                : column.id}
                                        </DropdownMenuCheckboxItem>
                                    ))}
                                </DropdownMenuContent>
                            </DropdownMenu>
                        ) : null}
                    </div>
                </div>
            ) : null}

            {error && !data ? (
                <ErrorState error={error} onRetry={onRetry} className="m-3" />
            ) : loading && !data ? (
                <TableSkeleton columns={Math.min(table.getVisibleLeafColumns().length, 6)} />
            ) : rows.length === 0 ? (
                <EmptyState
                    title={empty?.title ?? "Nothing here yet"}
                    description={empty?.description}
                    action={empty?.action}
                    className="m-3 border-0"
                />
            ) : (
                <div
                    className={cn("relative transition-opacity", fetching && "opacity-60")}
                    aria-busy={fetching || undefined}
                >
                    <Table aria-label={label}>
                        <TableHeader className="bg-muted/40">
                            {table.getHeaderGroups().map((group) => (
                                <TableRow key={group.id} className="hover:bg-transparent">
                                    {group.headers.map((header) => (
                                        <TableHead
                                            key={header.id}
                                            className="h-9 text-xs font-medium tracking-wide text-muted-foreground uppercase"
                                            style={{
                                                width:
                                                    header.column.columnDef.size !== 150
                                                        ? header.column.columnDef.size
                                                        : undefined,
                                            }}
                                        >
                                            {header.isPlaceholder
                                                ? null
                                                : flexRender(
                                                      header.column.columnDef.header,
                                                      header.getContext(),
                                                  )}
                                        </TableHead>
                                    ))}
                                </TableRow>
                            ))}
                        </TableHeader>
                        <TableBody>
                            {rows.map((row) => (
                                <TableRow
                                    key={row.id}
                                    className={cn(onRowClick && "cursor-pointer")}
                                    tabIndex={onRowClick ? 0 : undefined}
                                    onClick={onRowClick ? () => onRowClick(row.original) : undefined}
                                    onKeyDown={
                                        onRowClick
                                            ? (event) => {
                                                  if (event.key === "Enter") onRowClick(row.original);
                                              }
                                            : undefined
                                    }
                                >
                                    {row.getVisibleCells().map((cell) => (
                                        <TableCell key={cell.id} className="py-2 align-middle">
                                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                                        </TableCell>
                                    ))}
                                </TableRow>
                            ))}
                        </TableBody>
                    </Table>
                </div>
            )}

            {pagination && (rows.length > 0 || pagination.hasPrev) ? (
                <nav
                    aria-label="Pagination"
                    className="flex items-center justify-between gap-2 border-t px-3 py-2"
                >
                    <p className="text-xs text-muted-foreground">
                        Page <span className="tabular font-medium text-foreground">{pagination.page}</span> ·
                        newest first
                    </p>
                    <div className="flex items-center gap-1">
                        <Button
                            variant="ghost"
                            size="sm"
                            disabled={!pagination.hasPrev}
                            onClick={pagination.onFirst}
                        >
                            <ChevronsLeft aria-hidden />
                            <span className="hidden sm:inline">Newest</span>
                        </Button>
                        <Button
                            variant="outline"
                            size="sm"
                            disabled={!pagination.hasPrev}
                            onClick={pagination.onPrev}
                        >
                            <ChevronLeft aria-hidden /> Newer
                        </Button>
                        <Button
                            variant="outline"
                            size="sm"
                            disabled={!pagination.hasNext}
                            onClick={pagination.onNext}
                        >
                            Older <ChevronRight aria-hidden />
                        </Button>
                    </div>
                </nav>
            ) : null}
        </div>
    );
}
