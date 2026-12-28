// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-509 — shared atoms for the Lookup Tables redesign.
// Ports `design-ref/shadcn/lookup-shared.jsx` to the real app's tokens
// (`var(--primary)`/`var(--warning)`/`var(--success)` instead of brand/warn/good).

import { ArrowUpRight, ChevronDown, Download, Pencil } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';

// --------------------------------------------------------------------
// Type chips — mirrors LOOKUP_TYPES from the mockup. Used wherever a
// column's data type needs to be surfaced (schema view, type picker,
// upload preview type confirmation).
// --------------------------------------------------------------------

export type LookupColumnType =
  | 'string' | 'int' | 'float' | 'bool' | 'ip' | 'cidr'
  | 'enum' | 'ts' | 'email' | 'url';

interface TypeMeta {
  label: string;
  hint: string;
}

const TYPE_META: Record<LookupColumnType, TypeMeta> = {
  string: { label: 'string', hint: 'free text' },
  int:    { label: 'int',    hint: 'integer' },
  float:  { label: 'float',  hint: 'decimal' },
  bool:   { label: 'bool',   hint: 'true / false' },
  ip:     { label: 'ip',     hint: 'IPv4 / IPv6' },
  cidr:   { label: 'cidr',   hint: 'IP block' },
  enum:   { label: 'enum',   hint: 'fixed set' },
  ts:     { label: 'ts',     hint: 'timestamp' },
  email:  { label: 'email',  hint: 'user@host' },
  url:    { label: 'url',    hint: 'http(s)' },
};

export function metaForType(type: string): TypeMeta {
  return (TYPE_META as Record<string, TypeMeta | undefined>)[type] ?? {
    label: type || 'unknown',
    hint: '',
  };
}

export const LOOKUP_TYPES: ReadonlyArray<{ id: LookupColumnType; meta: TypeMeta }> = (
  Object.keys(TYPE_META) as LookupColumnType[]
).map((id) => ({ id, meta: TYPE_META[id] }));

/** A column type, as plain mono text. */
export function TypeChip({ type, className }: { type: string; className?: string }) {
  return <span className={cn('font-mono text-[11px] text-muted-foreground', className)}>{metaForType(type).label}</span>;
}

// --------------------------------------------------------------------
// Source tag — distinguishes how a table was populated (file upload,
// schema definition, URL ingestion).
// --------------------------------------------------------------------

export type LookupSource = 'upload' | 'define' | 'url';

const SOURCE_META: Record<LookupSource, { label: string; Icon: typeof Download }> = {
  upload: { label: 'Upload', Icon: Download },
  define: { label: 'Define', Icon: Pencil },
  url:    { label: 'URL',    Icon: ArrowUpRight },
};

export function SourceTag({
  source,
  className,
}: {
  source: LookupSource | string;
  className?: string;
}) {
  const meta = SOURCE_META[source as LookupSource] ?? SOURCE_META.define;
  const Icon = meta.Icon;
  return (
    <span className={cn('inline-flex items-center gap-1 text-[11px] text-muted-foreground', className)}>
      <Icon className="w-[11px] h-[11px]" strokeWidth={1.5} />
      <span>{meta.label}</span>
    </span>
  );
}

// --------------------------------------------------------------------
// Type picker: a menu of the column types a table can use.
// --------------------------------------------------------------------

interface TypePickerProps {
  value: string;
  onChange: (type: string) => void;
  types: ReadonlyArray<{ id: string; hint: string }>;
  disabled?: boolean;
}

export function TypePicker({ value, onChange, types, disabled }: TypePickerProps) {
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          disabled={disabled}
          className="inline-flex h-6 shrink-0 items-center gap-1 rounded-sm px-1 font-mono text-[11px] text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-50"
        >
          {metaForType(value).label}
          <ChevronDown aria-hidden="true" className="h-3 w-3" strokeWidth={1.5} />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="start" className="w-[200px]">
        {types.map((t) => (
          <DropdownMenuItem key={t.id} onSelect={() => onChange(t.id)} className={cn(value === t.id && 'bg-muted')}>
            <span className="font-mono text-[12px]">{t.id}</span>
            <span className="ml-auto text-[11px] text-muted-foreground">{t.hint}</span>
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}
