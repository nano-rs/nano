// SPDX-License-Identifier: AGPL-3.0-or-later

// NAN-509 (slice 2/3) — Lookup Tables create wizard. Ports
// `design-ref/shadcn/lookup-create.jsx` (mode picker + 3 modes) to the real
// app. Preserves the existing API wiring (createTable + createFromSchema +
// addRows + upsertIngestion + triggerIngestion).
//
// Update mode (query param `?update=<name>`) routes back into the upload
// mode pre-filled with the existing table's name. Replace-data flows from
// the detail page hit this same surface.

import { Term } from '@/components/ui/term';
import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  ArrowUpRight,
  Check,
  CircleAlert,
  Download,
  Pencil,
  Plus,
  X,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useToast } from '@/hooks/use-toast';
import { usePivtPage } from '@/contexts/pivt-page';
import {
  useAddLookupRows,
  useCreateLookupTable,
  useCreateLookupTableFromSchema,
  useDeleteLookupTable,
  useLookupTables,
  usePreviewUpload,
  useTriggerLookupIngestion,
  useUpsertLookupIngestion,
} from '@/hooks/use-api';
import type {
  CreateLookupTableConfig,
  FileFormat,
  PreviewResult,
  UpsertLookupIngestionRequest,
} from '@/lib/api';
import { parseValueForType } from '@/lib/lookup-utils';
import { cn } from '@/lib/utils';
import { Checkbox } from '@/components/ui/checkbox';
import { firstRowIsHeader, urlFirstRowIsHeader } from '@/lib/lookup-header';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { TypeChip, TypePicker } from '@/components/lookup/shared';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { Notice } from '@/components/ui/notice';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select';
import { InputGroup } from '@/components/ui/input-group';


// --------------------------------------------------------------------
// Types
// --------------------------------------------------------------------

type Mode = 'upload' | 'define' | 'url';

// Backend-canonical column types. Mockup uses richer labels (ip, cidr, enum,
// etc) but the backend persists `text | integer | float | boolean | timestamp
// | json`. We keep the backend names so saving doesn't need translation.
const BACKEND_COLUMN_TYPES = [
  { id: 'text',      hint: 'free text' },
  { id: 'integer',   hint: 'whole number' },
  { id: 'float',     hint: 'decimal' },
  { id: 'boolean',   hint: 'true / false' },
  { id: 'timestamp', hint: 'ISO datetime' },
  { id: 'json',      hint: 'object / array' },
];

interface SchemaColumn {
  name: string;
  data_type: string;
  nullable: boolean;
}

const CRON_PRESETS = [
  { label: 'Every hour',          value: '0 * * * *' },
  { label: 'Every 6 hours',       value: '0 */6 * * *' },
  { label: 'Daily at midnight',   value: '0 0 * * *' },
  { label: 'Daily at 6 AM',       value: '0 6 * * *' },
  { label: 'Weekly on Sunday',    value: '0 0 * * 0' },
  { label: 'Monthly on 1st',      value: '0 0 1 * *' },
];

const MAX_FILE_SIZE = 100 * 1024 * 1024; // 100 MB

const btnGhost = 'h-8 px-3 rounded-md border border-border text-[12px] text-muted-foreground hover:text-foreground flex items-center gap-1.5';

interface CreateHeaderProps {
  mode: Mode;
  name: string;
  setName: (v: string) => void;
  desc: string;
  setDesc: (v: string) => void;
  onBack: () => void;
  onCancel: () => void;
  onSave: () => void;
  saveEnabled: boolean;
  saving: boolean;
  saveLabel?: string;
  isUpdate?: boolean;
  nameInputRef?: RefObject<HTMLInputElement | null>;
}

function CreateHeader({
  name,
  setName,
  desc,
  setDesc,
  onBack,
  onCancel,
  onSave,
  saveEnabled,
  saving,
  saveLabel = 'Save table',
  isUpdate,
  nameInputRef,
}: CreateHeaderProps) {
  return (
    <div className="shrink-0 border-b border-border pb-3">
      <div className="flex items-start gap-3">
        <div className="flex-1 min-w-0">
          <input
            ref={nameInputRef}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="untitled_lookup_table"
            disabled={isUpdate}
            className="w-full bg-transparent text-[20px] font-semibold text-foreground tracking-[-0.015em] placeholder:text-muted-foreground/60 outline-none font-mono disabled:opacity-70"
          />
          <input
            value={desc}
            onChange={(e) => setDesc(e.target.value)}
            placeholder={isUpdate ? 'Description unchanged' : 'Short description: what is this table for?'}
            disabled={isUpdate}
            className="w-full bg-transparent text-[12px] text-foreground/80 placeholder:text-muted-foreground/60 outline-none mt-0.5 disabled:opacity-70"
          />
        </div>
        <div className="flex items-center gap-2 shrink-0">
          {!isUpdate && (
            <button
              type="button"
              onClick={onBack}
              className="h-8 px-3 rounded-md border border-border text-[12px] text-muted-foreground hover:text-foreground flex items-center gap-1.5"
            >
              <ArrowLeft className="w-3 h-3" strokeWidth={1.5} />
              Change source
            </button>
          )}
          <button
            type="button"
            onClick={onCancel}
            className="h-8 px-3 rounded-md text-[12px] text-muted-foreground hover:text-foreground"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={onSave}
            disabled={!saveEnabled || saving}
            className={cn(
              'h-8 px-4 rounded-md text-[12px] font-semibold flex items-center gap-1.5',
              saveEnabled && !saving
                ? 'bg-primary text-[var(--brand-ink)] hover:bg-primary/90'
                : 'bg-foreground/10 text-muted-foreground cursor-not-allowed',
            )}
          >
            {saving ? <LoadingIcon variant="stripes" className="w-3 h-3" strokeWidth={1.5} /> : <Check className="w-3 h-3" strokeWidth={1.5} />}
            {saveLabel}
          </button>
        </div>
      </div>
    </div>
  );
}

// --------------------------------------------------------------------
// Mode picker
// --------------------------------------------------------------------

const MODE_CARDS = [
  {
    id: 'upload' as Mode,
    title: 'Upload a file',
    blurb: 'Types are inferred; review before saving.',
    Icon: Download,
    meta: 'CSV, TSV or JSON, up to 100 MB',
  },
  {
    id: 'define' as Mode,
    title: 'Define a schema',
    blurb: 'Start empty and enter rows inline.',
    Icon: Pencil,
    meta: 'Blank table, best for small lists',
  },
  {
    id: 'url' as Mode,
    title: 'Import from URL',
    blurb: 'Pull from an HTTP endpoint on a schedule.',
    Icon: ArrowUpRight,
    meta: 'Remote CSV or JSON, scheduled refresh',
  },
];

function ModePicker({
  onPick,
  onCancel,
}: {
  onPick: (m: Mode) => void;
  onCancel: () => void;
}) {
  return (
    <div className="flex-1 min-h-0 overflow-y-auto">
      <PageHeader
        title={<>Create a <Term id="lookup-table">lookup table</Term></>}
        description="Pick where the data comes from."
      />
      <div className="mt-4 divide-y divide-border/60 border-y border-border">
        {MODE_CARDS.map((m) => {
          const Icon = m.Icon;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => onPick(m.id)}
              className="group flex w-full items-center gap-3 px-2 py-3 text-left transition-colors hover:bg-card/50"
            >
              <Icon className="h-4 w-4 shrink-0 text-muted-foreground" strokeWidth={1.5} />
              <span className="min-w-0 flex-1">
                <span className="block text-[12.5px] font-medium text-foreground">{m.title}</span>
                <span className="block text-[12px] text-muted-foreground">{m.blurb}</span>
              </span>
              <span className="shrink-0 text-[11px] text-muted-foreground">{m.meta}</span>
              <ArrowRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" strokeWidth={1.5} />
            </button>
          );
        })}
      </div>
      <button type="button" onClick={onCancel} className={cn(btnGhost, 'mt-4')}>
        <ArrowLeft className="w-3 h-3" strokeWidth={1.5} />
        Back to library
      </button>
    </div>
  );
}

// --------------------------------------------------------------------
// Upload mode
// --------------------------------------------------------------------

interface UploadModeProps {
  onBack: () => void;
  onCancel: () => void;
  onSaved?: (name: string) => void;
  initialName?: string;
  isUpdate?: boolean;
}

function detectFormatFromFile(file: File): FileFormat | undefined {
  const ext = file.name.split('.').pop()?.toLowerCase();
  if (ext === 'csv' || ext === 'tsv') return 'csv';
  if (ext === 'json') return 'json';
  if (ext === 'ndjson' || ext === 'jsonl') return 'ndjson';
  return undefined;
}

function UploadMode({ onBack, onCancel, onSaved, initialName, isUpdate }: UploadModeProps) {
  const navigate = useNavigate();
  const { toast } = useToast();
  const { mutate: createTable } = useCreateLookupTable();
  const { mutate: previewUpload } = usePreviewUpload();
  // NAN-515 — list of existing tables, used to detect when the user's typed
  // name collides with a table that already exists. The wizard would
  // otherwise silently append (mode default is `append`).
  const { data: existingTables } = useLookupTables();

  const [stage, setStage] = useState<'drop' | 'preview'>('drop');
  const [file, setFile] = useState<File | null>(null);
  const [hasHeader, setHasHeader] = useState(true);
  const [name, setName] = useState(initialName ?? '');
  const [desc, setDesc] = useState('');
  const [primaryKey, setPrimaryKey] = useState('');
  const [mode, setMode] = useState<'replace' | 'append'>(isUpdate ? 'replace' : 'append');
  const [flattenJson, setFlattenJson] = useState(false);
  const [columnTypes, setColumnTypes] = useState<Record<string, string>>({});
  const [progress, setProgress] = useState(0);
  const [saving, setSaving] = useState(false);
  const [preview, setPreview] = useState<PreviewResult | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [previewError, setPreviewError] = useState<string | null>(null);
  // NAN-515 — save-time confirm dialog when the user pushes through the
  // inline ribbon and saves with mode=append on an existing name.
  const [collisionConfirmOpen, setCollisionConfirmOpen] = useState(false);

  const fileInputRef = useRef<HTMLInputElement>(null);
  const nameInputRef = useRef<HTMLInputElement>(null);

  // NAN-515 — case-insensitive name collision against existing tables.
  // `isUpdate` mode (Replace data flow) intentionally targets an existing
  // table, so collision is expected and not flagged.
  const trimmedName = name.trim();
  const collidingTable = useMemo(() => {
    if (!trimmedName || isUpdate || !existingTables) return null;
    const needle = trimmedName.toLowerCase();
    return existingTables.find((t) => t.name.toLowerCase() === needle) ?? null;
  }, [trimmedName, isUpdate, existingTables]);
  const showCollisionWarning = !!collidingTable && mode === 'append';

  const handleSelectFile = async (selected: File) => {
    if (selected.size > MAX_FILE_SIZE) {
      toast({ title: 'File too large', description: 'Max 100 MB', variant: 'destructive' });
      return;
    }
    setFile(selected);
    const detectedHeader = firstRowIsHeader(await selected.slice(0, 4096).text());
    setHasHeader(detectedHeader);
    if (!isUpdate && !name) {
      const inferred = selected.name
        .replace(/\.[^.]+$/, '')
        .replace(/[^a-z0-9_]/gi, '_')
        .toLowerCase();
      setName(inferred);
    }
    if (!desc && !isUpdate) setDesc(`Imported from ${selected.name}`);
    setStage('preview');
    setPreview(null);
    setPreviewError(null);
    setPreviewLoading(true);
    try {
      const result = await previewUpload({ file: selected, format: detectFormatFromFile(selected), hasHeader: detectedHeader });
      setPreview(result);
    } catch (err) {
      setPreviewError(err instanceof Error ? err.message : 'Preview failed');
    } finally {
      setPreviewLoading(false);
    }
  };

  const onDrop = (e: React.DragEvent<HTMLButtonElement>) => {
    e.preventDefault();
    const f = e.dataTransfer.files?.[0];
    if (f) handleSelectFile(f);
  };

  // NAN-515 — gate Save behind a confirm dialog when the user is about to
  // append into an existing table without explicitly choosing Replace.
  const handleSaveClick = () => {
    if (!file || !name.trim()) {
      toast({ title: 'Missing information', description: 'File + name required', variant: 'destructive' });
      return;
    }
    if (showCollisionWarning) {
      setCollisionConfirmOpen(true);
      return;
    }
    handleSave();
  };

  const handleSave = async (selectedMode: 'replace' | 'append' = mode) => {
    if (!file || !name.trim()) {
      toast({ title: 'Missing information', description: 'File + name required', variant: 'destructive' });
      return;
    }
    setSaving(true);
    setProgress(50);
    try {
      const config: CreateLookupTableConfig = {
        name: name.trim(),
        description: isUpdate ? undefined : desc.trim() || undefined,
        primary_key: primaryKey || undefined,
        format: detectFormatFromFile(file),
        mode: isUpdate ? 'replace' : selectedMode,
        flatten_json: flattenJson,
        has_header: hasHeader,
        column_types: Object.entries(columnTypes).map(([column, data_type]) => ({ column, data_type })),
      };
      const result = await createTable({ file, config });
      setProgress(100);
      const renames = result.renamed_columns ?? [];
      const baseDesc = `${result.records_inserted.toLocaleString()} rows imported`;
      const renameDesc = renames.length === 0
        ? ''
        : `, renamed ${renames.length} column${renames.length === 1 ? '' : 's'}: ${renames
            .slice(0, 3)
            .map((r) => `${r.original} → ${r.sanitized}`)
            .join(', ')}${renames.length > 3 ? `, +${renames.length - 3} more` : ''}`;
      toast({
        title: isUpdate ? 'Data replaced' : 'Lookup table created',
        description: baseDesc + renameDesc,
      });
      if (onSaved) onSaved(result.table.name); else navigate(`/rules/lookup-tables/${encodeURIComponent(result.table.name)}`);
    } catch (err) {
      toast({
        title: isUpdate ? 'Failed to replace data' : 'Failed to create table',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
      setProgress(0);
    } finally {
      setSaving(false);
    }
  };

  if (stage === 'drop') {
    return (
      <div className="flex-1 min-h-0 overflow-y-auto">
        <div>
          <PageHeader title={isUpdate ? `Replace data in ${initialName}` : 'Upload a file'} />

          <input
            ref={fileInputRef}
            type="file"
            accept=".csv,.tsv,.json,.ndjson,.jsonl"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0];
              if (f) handleSelectFile(f);
            }}
          />
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            onDragOver={(e) => e.preventDefault()}
            onDrop={onDrop}
            className="mt-4 w-full rounded-md border border-dashed border-border hover:bg-card/50 transition-colors py-16 flex flex-col items-center gap-3"
          >
            <Download className="w-5 h-5 text-muted-foreground" strokeWidth={1.5} />
            <div className="text-center">
              <div className="text-[12.5px] text-foreground font-medium">Drop a file here</div>
              <div className="text-[11.5px] text-muted-foreground mt-0.5">
                or <span className="text-primary">click to browse</span>
              </div>
            </div>
            <div className="text-[11px] text-muted-foreground mt-1">
              CSV, TSV, JSON or NDJSON, up to 100 MB
            </div>
          </button>

          <div className="mt-4 flex items-center justify-between">
            {!isUpdate && (
              <button
                type="button"
                onClick={onBack}
                className="text-[12px] text-muted-foreground hover:text-foreground flex items-center gap-1.5"
              >
                <ArrowLeft className="w-3 h-3" strokeWidth={1.5} />
                Change source
              </button>
            )}
          </div>
        </div>
      </div>
    );
  }

  // Preview stage
  return (
    <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
      <CreateHeader
        mode="upload"
        name={name}
        setName={setName}
        desc={desc}
        setDesc={setDesc}
        onBack={onBack}
        onCancel={onCancel}
        saveEnabled={!!file && !!name.trim() && !saving}
        saving={saving}
        onSave={handleSaveClick}
        saveLabel={isUpdate ? 'Replace data' : 'Save table'}
        isUpdate={isUpdate}
        nameInputRef={nameInputRef}
      />

      <div className="flex-1 min-h-0 overflow-y-auto">
        <div className="py-4 flex flex-col gap-5">
          {/* File card */}
          {file && (
            <div className="flex items-center gap-3">
              <Download className="w-3.5 h-3.5 text-muted-foreground" strokeWidth={1.5} />
              <div className="min-w-0">
                <div className="text-[12px] text-foreground truncate">{file.name}</div>
                <div className="flex gap-3 text-[11px] text-muted-foreground">
                  <span className="tabular-nums">{formatBytes(file.size)}</span>
                  <span>{detectFormatFromFile(file)?.toUpperCase() ?? 'Unknown format'}</span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setFile(null);
                  setStage('drop');
                  setPreview(null);
                  setPreviewError(null);
                }}
                className="h-7 rounded-md border border-border px-2 text-[11.5px] text-muted-foreground hover:text-foreground"
              >
                Replace file
              </button>
            </div>
          )}

          {/* NAN-515 — name-collision warning ribbon. Surfaces when the
              inferred (or typed) name matches an existing table and the
              default `append` mode would silently merge data. Hidden once
              the user picks Replace mode (showCollisionWarning gates on it). */}
          {showCollisionWarning && (
            <div className="rounded-md border border-warning/30 bg-warning/10 p-3 flex items-start gap-2.5">
              <CircleAlert className="w-3.5 h-3.5 text-warning mt-0.5 shrink-0" strokeWidth={1.5} />
              <div className="flex-1 min-w-0">
                <p className="text-[11.5px] text-foreground">
                  A lookup table named{' '}
                  <span className="font-mono text-warning">{trimmedName}</span>{' '}
                  already exists ({collidingTable!.row_count.toLocaleString()} rows). Append merges new rows into it.
                </p>
                <div className="mt-2 flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      nameInputRef.current?.focus();
                      nameInputRef.current?.select();
                    }}
                    className="h-7 px-2 rounded-md border border-border text-[11.5px] text-foreground/80 hover:text-foreground hover:border-border/80"
                  >
                    Use a different name
                  </button>
                  <button
                    type="button"
                    onClick={() => setMode('replace')}
                    className="h-7 px-2 rounded-md border border-warning/30 bg-warning/10 text-warning text-[11.5px] hover:brightness-110"
                  >
                    Replace existing data
                  </button>
                </div>
              </div>
            </div>
          )}

          {/* Config */}
          <div>
            <h2 className="mb-2.5 text-[12.5px] font-semibold text-foreground">Settings</h2>
            <div className="grid grid-cols-1 @min-[640px]:grid-cols-2 gap-3">
              <div className="flex flex-col gap-1.5">
                <span className="text-[11px] text-muted-foreground">
                  <Term id="lookup-primary-key">Primary key</Term> (optional)
                </span>
                <input
                  aria-label="Primary key (optional)"
                  value={primaryKey}
                  onChange={(e) => setPrimaryKey(e.target.value)}
                  placeholder="e.g. ip, user, hash"
                  className="h-8 rounded-md border border-border bg-background px-2 text-[12px] text-foreground placeholder:text-muted-foreground/60 outline-none focus:border-primary/50 font-mono"
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <span className="text-[11px] text-muted-foreground">Mode</span>
                <Select value={mode} onValueChange={(v) => setMode(v as 'replace' | 'append')}>
                  <SelectTrigger aria-label="Mode" className="h-8 text-[12px]"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="append">Append (add to existing)</SelectItem>
                    <SelectItem value="replace">Replace existing data</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <label className="flex items-center gap-2 col-span-full cursor-pointer">
                <Checkbox
                  checked={hasHeader}
                  onCheckedChange={async (value) => {
                    const next = Boolean(value);
                    setHasHeader(next);
                    if (!file) return;
                    setPreviewLoading(true);
                    setPreviewError(null);
                    try { setPreview(await previewUpload({ file, format: detectFormatFromFile(file), hasHeader: next })); }
                    catch (err) { setPreviewError(err instanceof Error ? err.message : 'Preview failed'); }
                    finally { setPreviewLoading(false); }
                  }}
                />
                <span className="text-[12px] text-foreground">First row is header</span>
              </label>
              <label className="flex items-center gap-2 col-span-full cursor-pointer">
                <Checkbox
                  checked={flattenJson}
                  onCheckedChange={(v) => setFlattenJson(Boolean(v))}
                />
                <span className="text-[12px] text-foreground">Flatten nested JSON into dotted columns</span>
              </label>
            </div>
          </div>

          {/* Column type overrides */}
          <div>
            <div className="flex items-baseline gap-2 mb-2">
              <h2 className="text-[12.5px] font-semibold text-foreground">Column type overrides</h2>
              <span className="text-[11px] text-muted-foreground">Optional; inferred by default.</span>
            </div>
            <ColumnOverrideEditor types={columnTypes} onChange={setColumnTypes} />
          </div>

          {/* Data preview */}
          <DataPreview loading={previewLoading} error={previewError} preview={preview} />

          {/* Save progress */}
          {saving && (
            <div>
              <div className="h-[6px] rounded-full overflow-hidden bg-foreground/[0.05]">
                <div className="h-full bg-primary transition-[width]" style={{ width: `${progress}%` }} />
              </div>
              <div className="mt-1.5 text-[11px] tabular-nums text-muted-foreground">
                Uploading and parsing… {progress}%
              </div>
            </div>
          )}
        </div>
      </div>

      {/* NAN-515 — last-line-of-defense confirm dialog. Fires if the user
          pushes Save while a name collision is still active in append mode. */}
      <ConfirmDialog
        open={collisionConfirmOpen}
        onOpenChange={setCollisionConfirmOpen}
        title="Append into existing table?"
        description={
          <>
            <span className="font-mono">{trimmedName}</span> already exists with{' '}
            <span className="font-mono tabular-nums">{collidingTable?.row_count.toLocaleString()}</span> rows. Saving will append{' '}
            <span className="font-mono tabular-nums">{preview?.total_rows_estimate.toLocaleString() ?? '?'}</span> new rows
            into it. Choose a different name to create a new table instead, or switch to Replace mode to drop existing rows first.
          </>
        }
        cancelLabel="Use a different name"
        confirmLabel="Append anyway"
        onCancel={() => {
          // Restore the NAN-515 affordance: refocus + select the name field so
          // the user can immediately type a new, non-colliding table name.
          nameInputRef.current?.focus();
          nameInputRef.current?.select();
        }}
        onConfirm={() => {
          setCollisionConfirmOpen(false);
          handleSave();
        }}
      >
        {/* Third action — switch to Replace mode instead of appending. Lives in
            the body because ConfirmDialog's footer only renders Cancel + Confirm. */}
        <button
          type="button"
          onClick={() => {
            setMode('replace');
            setCollisionConfirmOpen(false);
            handleSave('replace');
          }}
          className="h-8 px-3 rounded-md border border-warning/30 bg-warning/10 text-warning text-[12px] hover:brightness-110"
        >
          Replace existing data
        </button>
      </ConfirmDialog>
    </div>
  );
}

function ColumnOverrideEditor({
  types,
  onChange,
}: {
  types: Record<string, string>;
  onChange: (next: Record<string, string>) => void;
}) {
  const [draftCol, setDraftCol] = useState('');
  const entries = Object.entries(types);
  return (
    <div className="flex flex-col gap-2">
      {entries.length > 0 && (
        <div className="flex flex-col gap-1.5">
          {entries.map(([col, t]) => (
            <div key={col} className="flex items-center gap-2 text-[11.5px]">
              <span className="font-mono text-foreground/80 flex-1">{col}</span>
              <TypePicker types={BACKEND_COLUMN_TYPES} value={t} onChange={(nt) => onChange({ ...types, [col]: nt })} />
              <button
                type="button"
                onClick={() => {
                  const next = { ...types };
                  delete next[col];
                  onChange(next);
                }}
                aria-label={`Remove type override for ${col}`}
                className="text-muted-foreground hover:text-destructive"
              >
                <X className="w-3 h-3" strokeWidth={1.5} />
              </button>
            </div>
          ))}
        </div>
      )}
      <div className="flex items-center gap-2">
        <input
          value={draftCol}
          onChange={(e) => setDraftCol(e.target.value)}
          placeholder="Column name"
          className="h-8 flex-1 rounded-md border border-border bg-background px-2 text-[11.5px] text-foreground placeholder:text-muted-foreground/60 outline-none focus:border-primary/50 font-mono"
        />
        <button
          type="button"
          onClick={() => {
            const c = draftCol.trim();
            if (!c || c in types) return;
            onChange({ ...types, [c]: 'text' });
            setDraftCol('');
          }}
          disabled={!draftCol.trim()}
          className="h-8 px-2.5 rounded-md border border-border text-[12px] text-muted-foreground hover:text-foreground flex items-center gap-1 disabled:opacity-50"
        >
          <Plus className="w-3 h-3" strokeWidth={1.5} />
          Add
        </button>
      </div>
    </div>
  );
}

function DataPreview({
  loading,
  error,
  preview,
}: {
  loading: boolean;
  error: string | null;
  preview: PreviewResult | null;
}) {
  if (loading) {
    return (
      <div className="flex items-center gap-2 text-[12px] text-muted-foreground">
        <LoadingIcon variant="stripes" className="w-3.5 h-3.5" strokeWidth={1.5} />
        Parsing file…
      </div>
    );
  }
  if (error) {
    return (
      <Notice tone="danger" role="alert">Preview failed: {error}</Notice>
    );
  }
  if (!preview) return null;

  const remaining = Math.max(0, preview.total_rows_estimate - preview.rows.length);
  return (
    <div>
      <div className="flex items-baseline gap-2 mb-2">
        <h2 className="text-[12.5px] font-semibold text-foreground">Data preview</h2>
        <span className="text-[11px] text-muted-foreground">
          First <span className="tabular-nums">{preview.rows.length}</span> of{' '}
          <span className="tabular-nums">{preview.total_rows_estimate.toLocaleString()}</span> rows
        </span>
      </div>
      <div className="border-y border-border">
        <div className="overflow-x-auto">
          <table className="w-full font-mono text-[11px]" style={{ borderCollapse: 'collapse' }}>
            <thead>
              <tr className="border-b border-border">
                {preview.columns.map((c) => (
                  <th key={c.name} className="px-2.5 py-1.5 text-left align-top">
                    <div className="flex items-center gap-1.5">
                      <span className="text-[11px] text-foreground truncate">{c.name}</span>
                      <TypeChip type={c.detected_type} />
                    </div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {preview.rows.map((row, ri) => (
                <tr key={ri} className={ri !== preview.rows.length - 1 ? 'border-b border-border/40' : ''}>
                  {preview.columns.map((c) => {
                    const v = row[c.name];
                    const display =
                      v === null || v === undefined ? '-' :
                      typeof v === 'object' ? JSON.stringify(v) :
                      String(v);
                    return (
                      <td
                        key={c.name}
                        className="px-2.5 py-1 text-foreground/80 whitespace-nowrap truncate max-w-[420px]"
                        title={display}
                      >
                        {display}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {remaining > 0 && (
          <div className="h-[26px] px-3 flex items-center border-t border-border text-[11px] text-muted-foreground tabular-nums">
            {remaining.toLocaleString()} more rows will be imported on save
          </div>
        )}
      </div>
    </div>
  );
}

// --------------------------------------------------------------------
// Define mode (spreadsheet)
// --------------------------------------------------------------------

const NO_KEY = '__none__';

const INITIAL_DEFINE_COLS: SchemaColumn[] = [
  { name: 'col_1', data_type: 'text', nullable: true },
  { name: 'col_2', data_type: 'text', nullable: true },
  { name: 'col_3', data_type: 'text', nullable: true },
];
const INITIAL_DEFINE_ROWS = 8;

function makeEmptyRows(colCount: number, rowCount: number): string[][] {
  return Array.from({ length: rowCount }, () => Array(colCount).fill(''));
}

function DefineMode({ onBack, onCancel, onSaved }: { onBack: () => void; onCancel: () => void; onSaved?: (name: string) => void }) {
  const navigate = useNavigate();
  const { toast } = useToast();
  const { mutate: createFromSchema } = useCreateLookupTableFromSchema();
  const { mutate: addRows } = useAddLookupRows();

  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [primaryKey, setPrimaryKey] = useState('');
  const [cols, setCols] = useState<SchemaColumn[]>(INITIAL_DEFINE_COLS);
  const [rows, setRows] = useState<string[][]>(makeEmptyRows(INITIAL_DEFINE_COLS.length, INITIAL_DEFINE_ROWS));
  const [cursor, setCursor] = useState({ r: 0, c: 0 });
  const [editing, setEditing] = useState<{ r: number; c: number; value: string } | null>(null);
  const [saving, setSaving] = useState(false);
  const tableRef = useRef<HTMLDivElement>(null);

  useEffect(() => { tableRef.current?.focus(); }, []);

  const updateCell = (r: number, c: number, v: string) => {
    setRows((rs) => {
      const next = rs.map((row) => row.slice());
      while (next.length <= r) next.push(Array(cols.length).fill(''));
      next[r][c] = v;
      return next;
    });
  };

  const addRow = useCallback(() => {
    setRows((rs) => [...rs, Array(cols.length).fill('')]);
  }, [cols.length]);

  const addCol = () => {
    setCols((cs) => [...cs, { name: `col_${cs.length + 1}`, data_type: 'text', nullable: true }]);
    setRows((rs) => rs.map((r) => [...r, '']));
  };

  const deleteRow = (i: number) => setRows((rs) => rs.filter((_, ii) => ii !== i));
  const deleteCol = (i: number) => {
    if (cols.length <= 1) return;
    const removed = cols[i].name;
    setCols((cs) => cs.filter((_, ii) => ii !== i));
    setRows((rs) => rs.map((r) => r.filter((_, ii) => ii !== i)));
    if (primaryKey === removed) setPrimaryKey('');
  };

  const renameCol = (i: number, v: string) =>
    setCols((cs) => cs.map((c, ii) => (ii === i ? { ...c, name: v } : c)));
  const retypeCol = (i: number, t: string) =>
    setCols((cs) => cs.map((c, ii) => (ii === i ? { ...c, data_type: t } : c)));

  const onKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    if (editing) return;
    const { r, c } = cursor;
    if (e.key === 'ArrowRight') { e.preventDefault(); setCursor({ r, c: Math.min(cols.length - 1, c + 1) }); }
    else if (e.key === 'ArrowLeft')  { e.preventDefault(); setCursor({ r, c: Math.max(0, c - 1) }); }
    else if (e.key === 'ArrowDown')  { e.preventDefault(); if (r === rows.length - 1) addRow(); setCursor({ r: r + 1, c }); }
    else if (e.key === 'ArrowUp')    { e.preventDefault(); setCursor({ r: Math.max(0, r - 1), c }); }
    else if (e.key === 'Tab') {
      e.preventDefault();
      if (c === cols.length - 1) { if (r === rows.length - 1) addRow(); setCursor({ r: r + 1, c: 0 }); }
      else setCursor({ r, c: c + 1 });
    }
    else if (e.key === 'Enter' || e.key === 'F2') {
      e.preventDefault(); setEditing({ r, c, value: rows[r]?.[c] ?? '' });
    }
    else if (e.key === 'Delete' || e.key === 'Backspace') { e.preventDefault(); updateCell(r, c, ''); }
    else if (e.key.length === 1 && !e.metaKey && !e.ctrlKey) {
      setEditing({ r, c, value: e.key });
    }
  };

  const commitEdit = () => {
    if (!editing) return;
    updateCell(editing.r, editing.c, editing.value);
    setEditing(null);
    tableRef.current?.focus();
  };
  const cancelEdit = () => { setEditing(null); tableRef.current?.focus(); };

  const nonEmptyRows = useMemo(
    () => rows.filter((r) => r.some((c) => c !== '')).length,
    [rows],
  );
  // Select items need unique, non-empty values; half-typed names are left out.
  const keyOptions = [...new Set(cols.map((c) => c.name).filter((n) => n.trim() !== ''))];
  const saveEnabled = name.trim() !== '' && cols.length > 0 && cols.every((c) => c.name.trim());

  const handleSave = async () => {
    setSaving(true);
    try {
      const validCols = cols.filter((c) => c.name.trim());
      const dupes = validCols
        .map((c) => c.name.trim().toLowerCase())
        .filter((n, i, a) => a.indexOf(n) !== i);
      if (dupes.length > 0) {
        toast({ title: 'Duplicate column names', description: dupes[0], variant: 'destructive' });
        setSaving(false);
        return;
      }
      const result = await createFromSchema({
        name: name.trim(),
        description: desc.trim() || undefined,
        columns: validCols.map((c) => ({ name: c.name.trim(), data_type: c.data_type, nullable: c.nullable })),
        primary_key: primaryKey || undefined,
      });
      const dataRows: Record<string, unknown>[] = [];
      for (const row of rows) {
        if (!row.some((cell) => cell.trim() !== '')) continue;
        const record: Record<string, unknown> = {};
        validCols.forEach((col) => {
          const idx = cols.indexOf(col);
          record[col.name] = parseValueForType(row[idx] || '', col.data_type);
        });
        dataRows.push(record);
      }
      let inserted = 0;
      if (dataRows.length > 0) {
        const res = await addRows({ name: result.name, rows: dataRows });
        inserted = res.inserted;
      }
      toast({
        title: 'Lookup table created',
        description: `${validCols.length} columns${inserted > 0 ? `, ${inserted} rows` : ''}`,
      });
      if (onSaved) onSaved(result.name); else navigate(`/rules/lookup-tables/${encodeURIComponent(result.name)}`);
    } catch (err) {
      toast({
        title: 'Failed to create table',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
      <CreateHeader
        mode="define"
        name={name}
        setName={setName}
        desc={desc}
        setDesc={setDesc}
        onBack={onBack}
        onCancel={onCancel}
        saveEnabled={saveEnabled && !saving}
        saving={saving}
        onSave={handleSave}
      />

      <div className="shrink-0 py-2 flex flex-wrap items-center gap-2">
        <button
          type="button"
          onClick={addRow}
          className="h-7 px-2 rounded-md border border-border text-[11.5px] text-foreground/80 hover:text-foreground flex items-center gap-1"
        >
          <Plus className="w-2.5 h-2.5" strokeWidth={1.5} />
          Row
        </button>
        <button
          type="button"
          onClick={addCol}
          className="h-7 px-2 rounded-md border border-border text-[11.5px] text-foreground/80 hover:text-foreground flex items-center gap-1"
        >
          <Plus className="w-2.5 h-2.5" strokeWidth={1.5} />
          Column
        </button>
        <div className="flex items-center gap-1.5 text-[12px] text-muted-foreground">
          Primary key
          <Select
            value={keyOptions.includes(primaryKey) ? primaryKey : NO_KEY}
            onValueChange={(v) => setPrimaryKey(v === NO_KEY ? '' : v)}
          >
            <SelectTrigger aria-label="Primary key" className="h-7 w-[160px] text-[12px]"><SelectValue /></SelectTrigger>
            <SelectContent>
              <SelectItem value={NO_KEY}>None</SelectItem>
              {keyOptions.map((c) => <SelectItem key={c} value={c}>{c}</SelectItem>)}
            </SelectContent>
          </Select>
        </div>
        <MetaRow items={[`${cols.length} columns`, `${nonEmptyRows} filled rows`, `${rows.length - nonEmptyRows} empty rows`]} />
        <span className="flex-1" />
        <span className="text-[11px] text-muted-foreground">Arrow keys or Tab to move, Enter to edit, Backspace to clear</span>
      </div>

      <div className="flex-1 min-h-0 overflow-auto p-0.5">
        <div
          ref={tableRef}
          tabIndex={0}
          onKeyDown={onKeyDown}
          className="inline-block rounded-md border border-border overflow-hidden bg-card outline-none focus:ring-2 focus:ring-primary/30"
        >
          <table className="font-mono text-[11.5px]" style={{ borderCollapse: 'separate', borderSpacing: 0 }}>
            <thead>
              <tr className="bg-foreground/[0.04]">
                <th className="w-[32px] h-[28px] border-r border-b border-border text-[11px] text-muted-foreground/70 sticky left-0 bg-foreground/[0.04] z-10">
                  #
                </th>
                {cols.map((c, i) => (
                  <th key={i} className="min-w-[140px] h-[28px] border-r border-b border-border px-2 text-left group">
                    <div className="flex items-center gap-1.5">
                      <input
                        value={c.name}
                        onChange={(e) => renameCol(i, e.target.value)}
                        className="bg-transparent text-[11.5px] text-foreground outline-none w-full border-b border-transparent hover:border-border focus:border-primary"
                      />
                      <TypePicker types={BACKEND_COLUMN_TYPES} value={c.data_type} onChange={(t) => retypeCol(i, t)} />
                      {cols.length > 1 && (
                        <button
                          type="button"
                          onClick={() => deleteCol(i)}
                          className="opacity-0 group-hover:opacity-100 text-muted-foreground/70 hover:text-destructive"
                        >
                          <X className="w-2.5 h-2.5" strokeWidth={1.5} />
                        </button>
                      )}
                    </div>
                  </th>
                ))}
                <th className="w-[32px] h-[28px] border-b border-border" />
              </tr>
            </thead>
            <tbody>
              {rows.map((row, r) => (
                <tr key={r} className="group/row">
                  <td className="w-[32px] h-[26px] border-r border-b border-border text-center text-[11px] text-muted-foreground/70 sticky left-0 bg-foreground/[0.04] z-[1] tabular-nums">
                    {r + 1}
                  </td>
                  {row.map((v, c) => {
                    const isCur = cursor.r === r && cursor.c === c;
                    const isEdit = editing?.r === r && editing?.c === c;
                    return (
                      <td
                        key={c}
                        onClick={() => { setCursor({ r, c }); tableRef.current?.focus(); }}
                        onDoubleClick={() => setEditing({ r, c, value: v })}
                        className={cn(
                          'h-[26px] px-2 border-r border-b border-border cursor-cell relative whitespace-nowrap',
                          isCur && !isEdit && 'ring-2 ring-primary ring-inset bg-primary/5 z-[2]',
                          isEdit && 'p-0 bg-card ring-2 ring-primary ring-inset z-[3]',
                        )}
                      >
                        {isEdit ? (
                          <input
                            autoFocus
                            value={editing.value}
                            onChange={(e) => setEditing({ ...editing, value: e.target.value })}
                            onBlur={commitEdit}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter') {
                                commitEdit();
                                setCursor((cur) => ({ r: Math.min(rows.length - 1, cur.r + 1), c: cur.c }));
                              } else if (e.key === 'Escape') cancelEdit();
                              else if (e.key === 'Tab') {
                                e.preventDefault();
                                commitEdit();
                                if (c === cols.length - 1) {
                                  if (r === rows.length - 1) addRow();
                                  setCursor({ r: r + 1, c: 0 });
                                } else setCursor({ r, c: c + 1 });
                              }
                            }}
                            className="w-full h-full px-2 bg-transparent text-foreground outline-none"
                          />
                        ) : (
                          <span className={cn('block truncate max-w-[220px]', v ? 'text-foreground/80' : 'text-muted-foreground/70')}>
                            {v || '-'}
                          </span>
                        )}
                      </td>
                    );
                  })}
                  <td className="w-[32px] h-[26px] border-b border-border text-center">
                    {rows.length > 1 && (
                      <button
                        type="button"
                        onClick={() => deleteRow(r)}
                        className="opacity-0 group-hover/row:opacity-100 text-muted-foreground/70 hover:text-destructive w-full h-full flex items-center justify-center"
                      >
                        <X className="w-2.5 h-2.5" strokeWidth={1.5} />
                      </button>
                    )}
                  </td>
                </tr>
              ))}
              <tr>
                <td colSpan={cols.length + 2} className="h-[26px]">
                  <button
                    type="button"
                    onClick={addRow}
                    className="w-full h-full text-left px-3 text-[11px] font-sans text-muted-foreground hover:text-primary hover:bg-primary/5 flex items-center gap-1.5"
                  >
                    <Plus className="w-2.5 h-2.5" strokeWidth={1.5} />
                    Add row
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}

// --------------------------------------------------------------------
// URL mode
// --------------------------------------------------------------------

function UrlMode({ onBack, onCancel, onSaved }: { onBack: () => void; onCancel: () => void; onSaved?: (name: string) => void }) {
  const navigate = useNavigate();
  const { toast } = useToast();
  const { mutate: createFromSchema } = useCreateLookupTableFromSchema();
  const { mutate: deleteTable } = useDeleteLookupTable();
  const { mutate: upsertIngestion } = useUpsertLookupIngestion();
  const { mutate: triggerIngestion } = useTriggerLookupIngestion();

  const [name, setName] = useState('');
  const [desc, setDesc] = useState('');
  const [url, setUrl] = useState('');
  const [hasHeader, setHasHeader] = useState(true);
  const [headerEdited, setHeaderEdited] = useState(false);
  const [format, setFormat] = useState<'csv' | 'tsv' | 'json' | 'ndjson'>('csv');
  const [cron, setCron] = useState('0 0 * * *');
  const [mode, setMode] = useState<'replace' | 'append'>('replace');
  const [enabled, setEnabled] = useState(true);
  const [saving, setSaving] = useState(false);

  const saveEnabled = !!name.trim() && !!url.trim();

  const handleSave = async () => {
    setSaving(true);
    const trimmedName = name.trim();
    let createdPlaceholder = false;
    try {
      // Create placeholder schema, then attach ingestion + trigger first fetch.
      await createFromSchema({
        name: trimmedName,
        description: desc.trim() || undefined,
        columns: [{ name: '_placeholder', data_type: 'text', nullable: true }],
      });
      createdPlaceholder = true;
      const ingestionReq: UpsertLookupIngestionRequest = {
        url,
        cron_expression: cron,
        parser_config: { format: format === 'tsv' ? 'csv' : format, csv_delimiter: format === 'tsv' ? '\t' : undefined, has_header: headerEdited ? hasHeader : undefined },
        mode,
        enabled,
      };
      await upsertIngestion({ name: trimmedName, request: ingestionReq });
      createdPlaceholder = false;
      try {
        const trig = await triggerIngestion(trimmedName);
        if (trig.status === 'success') {
          toast({ title: 'Lookup table created', description: `${trig.records_ingested ?? 0} rows imported` });
        } else {
          toast({
            title: 'Table created, first fetch failed',
            description: trig.error || 'Will run on schedule',
            variant: 'destructive',
          });
        }
      } catch {
        toast({ title: 'Table created, first fetch failed', description: 'Will run on schedule' });
      }
      if (onSaved) onSaved(trimmedName); else navigate(`/rules/lookup-tables/${encodeURIComponent(trimmedName)}`);
    } catch (err) {
      if (createdPlaceholder) {
        await deleteTable(trimmedName).catch(() => {});
      }
      toast({
        title: 'Failed to create table',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="flex-1 min-h-0 overflow-hidden flex flex-col">
      <CreateHeader
        mode="url"
        name={name}
        setName={setName}
        desc={desc}
        setDesc={setDesc}
        onBack={onBack}
        onCancel={onCancel}
        saveEnabled={saveEnabled && !saving}
        saving={saving}
        onSave={handleSave}
      />

      <div className="flex-1 min-h-0 overflow-y-auto">
        <div className="py-4 flex flex-col gap-5">
          {/* URL + format */}
          <div>
            <label htmlFor="lookup-source-url" className="text-[11px] font-medium text-muted-foreground">
              Source URL
            </label>
            <div className="mt-1.5 flex items-center gap-2">
              <InputGroup icon={ArrowUpRight} className="flex-1">
                <input
                  id="lookup-source-url"
                  value={url}
                  onChange={(e) => {
                    setUrl(e.target.value);
                    if (!headerEdited) setHasHeader(urlFirstRowIsHeader(e.target.value));
                  }}
                  placeholder="https://intel.example.com/feeds/ips.csv"
                  className="w-full h-8 pr-3 rounded-md border border-border bg-background text-[12px] text-foreground placeholder:text-muted-foreground/60 outline-none focus:border-primary/50 font-mono"
                />
              </InputGroup>
              <FilterTabs
                aria-label="File format"
                value={format}
                onValueChange={setFormat}
                options={[
                  { value: 'csv', label: 'CSV' },
                  { value: 'tsv', label: 'TSV' },
                  { value: 'json', label: 'JSON' },
                ]}
              />
            </div>
            <div className="mt-2 text-[11px] text-muted-foreground">
              Fetched on save, then on the schedule below.
            </div>
          </div>

          <label className="flex items-center gap-2 text-[12px] text-foreground cursor-pointer">
            <Checkbox checked={hasHeader} onCheckedChange={(value) => { setHasHeader(Boolean(value)); setHeaderEdited(true); }} />
            First row is header
          </label>

          {/* Schedule */}
          <div>
            <label htmlFor="lookup-refresh-cron" className="text-[11px] font-medium text-muted-foreground">
              Refresh schedule
            </label>
            <div className="mt-1.5 grid grid-cols-1 @min-[640px]:grid-cols-[1fr_auto] gap-2">
              <input
                id="lookup-refresh-cron"
                value={cron}
                onChange={(e) => setCron(e.target.value)}
                placeholder="0 0 * * *"
                className="h-8 rounded-md border border-border bg-background px-3 text-[12px] text-foreground placeholder:text-muted-foreground/60 outline-none focus:border-primary/50 font-mono"
              />
              <Select value={CRON_PRESETS.some((p) => p.value === cron) ? cron : ''} onValueChange={setCron}>
                <SelectTrigger aria-label="Schedule preset" className="h-8 w-[180px] text-[12px]"><SelectValue placeholder="Custom" /></SelectTrigger>
                <SelectContent>
                  {CRON_PRESETS.map((p) => (
                    <SelectItem key={p.value} value={p.value}>{p.label}</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="mt-3 grid grid-cols-1 @min-[640px]:grid-cols-2 gap-3">
              <div className="flex flex-col gap-1.5">
                <span className="text-[11px] text-muted-foreground">Mode</span>
                <Select value={mode} onValueChange={(v) => setMode(v as 'replace' | 'append')}>
                  <SelectTrigger aria-label="Mode" className="h-8 text-[12px]"><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="replace">Replace (drop existing on each fetch)</SelectItem>
                    <SelectItem value="append">Append (add new rows only)</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <label className="flex items-center gap-2 mt-auto cursor-pointer">
                <Checkbox
                  checked={enabled}
                  onCheckedChange={(v) => setEnabled(Boolean(v))}
                />
                <span className="text-[12px] text-foreground">Enable scheduled refresh</span>
              </label>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

// --------------------------------------------------------------------
// Main page
// --------------------------------------------------------------------

export function LookupTableCreate({ tableName, onClose, onSaved }: {
  tableName?: string; onClose?: () => void; onSaved?: (name: string) => void;
} = {}) {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const updateName = tableName ?? (onClose ? null : searchParams.get('update'));
  const isUpdate = !!updateName;

  // In update mode (replace data) we skip the picker entirely — the only
  // sensible flow is upload, and the route's table name seeds the form.
  const [mode, setMode] = useState<Mode | null>(isUpdate ? 'upload' : null);
  useEffect(() => {
    if (isUpdate && mode === null) setMode('upload');
  }, [isUpdate, mode]);

  useDocumentTitle(isUpdate ? `Replace data · ${updateName}` : 'New lookup table');

  usePivtPage({
    icon: 'Grid',
    getContext: () => ({
      pageKey: 'lookup-tables',
      title: isUpdate ? `Replace Lookup Data · ${updateName}` : 'New Lookup Table',
      facts: [
        { label: 'mode', value: mode ?? 'choose source' },
        ...(updateName ? [{ label: 'table', value: updateName }] : []),
      ],
      data: { is_update: isUpdate, table_name: updateName ?? null, mode },
    }),
    suggestions: ['How should I structure columns and primary keys for a lookup table?'],
  });

  const onCancel = () => { if (onClose) onClose(); else navigate('/rules/lookup-tables'); };
  const onBack = () => setMode(null);
  // In the Marketplace sheet the sheet body scrolls and pads; on its own page this fills the viewport.
  const shell = onClose
    ? 'flex min-h-[560px] flex-col'
    : '-m-3 flex h-[calc(100%+1.5rem)] min-h-0 flex-col overflow-hidden px-9 pt-8 pb-3';

  if (mode === null) {
    return (
      <div
        className={shell}
        style={{ containerType: 'inline-size' }}
      >
        <ModePicker onPick={setMode} onCancel={onCancel} />
      </div>
    );
  }

  return (
    <div
      className={shell}
      style={{ containerType: 'inline-size' }}
    >
      {mode === 'upload' && (
        <UploadMode
          onBack={onBack}
          onCancel={onCancel}
          onSaved={onSaved}
          initialName={updateName ?? undefined}
          isUpdate={isUpdate}
        />
      )}
      {mode === 'define' && <DefineMode onBack={onBack} onCancel={onCancel} onSaved={onSaved} />}
      {mode === 'url' && <UrlMode onBack={onBack} onCancel={onCancel} onSaved={onSaved} />}
    </div>
  );
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

export default LookupTableCreate;
