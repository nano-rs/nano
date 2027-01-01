// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { List, Search, Filter as FilterIcon, Copy, Check } from 'lucide-react';
import { cn } from '@/lib/utils';
import { copyText } from '@/lib/clipboard';
import type { CloudDossierStreamEvent } from '@/lib/api/types';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import type { SchemaFieldMap, SchemaProfileId } from '@/lib/schema-fields';
import { formatCloudTime, isMultiDayTimestamps } from '../cloud-overview/shared';

interface StreamProps {
  events: CloudDossierStreamEvent[];
  totalEvents?: number;
  /** Click a summary KV / expanded detail field → scope the base search by it.
   * Signature matches the `handleAddFilter` dossier helper (drops | cloud). */
  onPivotField?: (field: string, value: string) => void;
}

// Column each stream-row or detail key maps to when the user clicks, resolved
// through the profile-aware field map (NAN-4903). Keys NOT in the map are shown
// read-only. Concepts the shared map does not carry (resource name, API
// operation) use the per-profile pair below.
const CLOUD_RESOURCE_NAME: Record<SchemaProfileId, string> = { udm: 'resource_name', ocsf: 'resources.name' };
const CLOUD_API_ACTION: Record<SchemaProfileId, string> = { udm: 'action', ocsf: 'api.operation' };

function streamFieldMap(map: SchemaFieldMap): Record<string, string> {
  const user = map.field('user');
  const srcIp = map.field('srcIp');
  const region = map.field('cloudRegion');
  const resource = CLOUD_RESOURCE_NAME[map.profile];
  const status = map.field('status');
  return {
    user,
    account: map.field('cloudAccountId'),
    region,
    source_ip: srcIp,
    sourceIP: srcIp,
    sourceIPAddress: srcIp,
    resource,
    service: map.field('cloudService'),
    eventName: CLOUD_API_ACTION[map.profile],
    error_code: status,
    status,
    error: status,
    secret: resource,
    secretId: resource,
    target: resource,
    bucket: resource,
    policy: resource,
    awsRegion: region,
    role: user,
  };
}

const CLOUD_ACCENT_KEYS = new Set([
  'user',
  'sourceIPAddress',
  'sourceIP',
  'source_ip',
  'secret',
  'secretId',
  'target',
  'bucket',
  'key',
  'resource',
  'policy',
  'role',
]);

const BENIGN_STATUS_CODES = new Set([
  'ok',
  'success',
  'succeeded',
  'allow',
  'allowed',
  'none',
  'unknown',
  '0',
]);

function isBenignErrorCode(code: string): boolean {
  const trimmed = code.trim();
  if (!trimmed) return true;
  if (BENIGN_STATUS_CODES.has(trimmed.toLowerCase())) return true;
  if (/^\d{3}$/.test(trimmed)) {
    const n = Number(trimmed);
    return n >= 100 && n < 400;
  }
  return false;
}

/**
 * Return the actionable error code for a stream event, or `null` when the
 * event succeeded (e.g. HTTP 2xx / `status_detail="200"` with `failed=false`
 * and `status="Success"`).
 */
export function effectiveStreamErrorCode(ev: CloudDossierStreamEvent): string | null {
  const raw = ev.error_code?.trim();
  if (!raw) return null;
  if (isBenignErrorCode(raw)) return null;
  if (ev.summary && ev.summary.failed === false) {
    const status =
      typeof ev.summary.status === 'string' ? ev.summary.status.trim().toLowerCase() : '';
    if (BENIGN_STATUS_CODES.has(status)) return null;
  }
  return raw;
}

function typeColor(t: string): string {
  switch (t.toUpperCase()) {
    case 'AUTH':
      return 'oklch(70% 0.15 50)';
    case 'READ':
      return 'oklch(66% 0.14 240)';
    case 'WRITE':
    case 'CREATE':
    case 'UPDATE':
    case 'DELETE':
      return 'oklch(70% 0.13 170)';
    case 'PERM':
    case 'PERMISSION_CHANGE':
      return 'oklch(68% 0.18 28)';
    default:
      return 'oklch(65% 0.05 250)';
  }
}

function serviceAccent(service: string): string {
  switch (service) {
    case 'iam':
      return 'oklch(65% 0.19 30)';
    case 'sts':
      return 'oklch(68% 0.14 30)';
    case 'secretsmanager':
    case 'secrets':
      return 'oklch(62% 0.18 0)';
    case 's3':
      return 'oklch(66% 0.16 170)';
    case 'kms':
      return 'oklch(68% 0.13 290)';
    case 'ec2':
      return 'oklch(66% 0.13 240)';
    case 'lambda':
      return 'oklch(66% 0.15 30)';
    case 'cloudformation':
    case 'cfn':
      return 'oklch(62% 0.12 280)';
    default:
      return 'oklch(65% 0.05 250)';
  }
}

function truncateVal(v: unknown): string {
  const s = typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '');
  if (s.length > 52) return s.slice(0, 48) + '…';
  return s;
}

export function Stream({ events, totalEvents, onPivotField }: StreamProps) {
  const [selType, setSelType] = useState<string | null>(null);
  const [selService, setSelService] = useState<string | null>(null);
  const [selUser, setSelUser] = useState<string | null>(null);
  const [q, setQ] = useState('');
  const [showErrors, setShowErrors] = useState(false);
  const [expanded, setExpanded] = useState<Set<string>>(new Set());

  // Aggregate facets from the loaded events.
  const facets = useMemo(() => {
    const by = (key: keyof CloudDossierStreamEvent): [string, number][] => {
      const m = new Map<string, number>();
      for (const ev of events) {
        const v = String((ev[key] ?? '') as string);
        if (!v) continue;
        m.set(v, (m.get(v) ?? 0) + 1);
      }
      return [...m.entries()].sort((a, b) => b[1] - a[1]);
    };
    return {
      type: by('type'),
      service: by('service'),
      user: by('user'),
    };
  }, [events]);

  const multiDay = useMemo(() => isMultiDayTimestamps(events.map((e) => e.ts)), [events]);
  const timeColWidth = multiDay ? 'w-[116px]' : 'w-[68px]';

  const filtered = useMemo(() => {
    const qq = q.trim().toLowerCase();
    return events.filter((ev) => {
      if (selType && ev.type !== selType) return false;
      if (selService && ev.service !== selService) return false;
      if (selUser && ev.user !== selUser) return false;
      if (showErrors && !effectiveStreamErrorCode(ev)) return false;
      if (qq) {
        const hay = JSON.stringify(ev).toLowerCase();
        if (!hay.includes(qq)) return false;
      }
      return true;
    });
  }, [events, selType, selService, selUser, q, showErrors]);

  const hasFilter = selType || selService || selUser || q || showErrors;
  const clearFilters = () => {
    setSelType(null);
    setSelService(null);
    setSelUser(null);
    setQ('');
    setShowErrors(false);
  };

  const toggleExpanded = (id: string) => {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  return (
    <div className="bg-card border border-border rounded-lg flex flex-col">
      {/* Header */}
      <div className="px-3.5 py-2 border-b border-border flex items-center gap-2 font-mono text-[10.5px] tracking-[0.12em] uppercase text-foreground/70 font-semibold">
        <List className="w-[12px] h-[12px] text-primary" strokeWidth={1.5} />
        Cloud event stream ·{' '}
        <span className="normal-case tracking-normal text-foreground">
          {filtered.length} of {events.length} loaded
          {totalEvents && totalEvents > events.length
            ? ` · ${totalEvents.toLocaleString()} total events`
            : ''}
        </span>
        <span className="flex-1" />
        {hasFilter && (
          <button
            onClick={clearFilters}
            className="text-[10px] font-mono normal-case text-primary hover:underline"
          >
            clear filters
          </button>
        )}
      </div>

      {/* Facet row */}
      <div className="px-3 py-2 border-b border-border flex items-center gap-1.5 flex-wrap">
        <span className="text-[9.5px] font-mono uppercase tracking-[0.1em] text-muted-foreground/70 mr-1">
          facets
        </span>
        {facets.type.map(([v, c]) => (
          <FacetChip
            key={`t:${v}`}
            label="type"
            value={v.toLowerCase()}
            count={c}
            active={selType === v}
            onClick={() => setSelType(selType === v ? null : v)}
            accent={typeColor(v)}
          />
        ))}
        {facets.service.length > 0 && (
          <span className="text-muted-foreground/70 mx-1">·</span>
        )}
        {facets.service.slice(0, 6).map(([v, c]) => (
          <FacetChip
            key={`s:${v}`}
            label="svc"
            value={v}
            count={c}
            active={selService === v}
            onClick={() => setSelService(selService === v ? null : v)}
            accent={serviceAccent(v)}
          />
        ))}
        {facets.user.length > 0 && (
          <span className="text-muted-foreground/70 mx-1">·</span>
        )}
        {facets.user.slice(0, 4).map(([v, c]) => (
          <FacetChip
            key={`u:${v}`}
            label="user"
            value={v}
            count={c}
            active={selUser === v}
            onClick={() => setSelUser(selUser === v ? null : v)}
          />
        ))}
      </div>

      {/* Toolbar */}
      <div className="px-3 py-1.5 border-b border-border flex items-center gap-2">
        <div className="flex-1 flex items-center gap-2 h-7 px-2 rounded-md border border-border bg-background/50">
          <Search className="w-[13px] h-[13px] text-muted-foreground/70" strokeWidth={1.5} />
          <input
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Search events (user, IP, resource, action…)"
            className="flex-1 bg-transparent outline-none text-[12px] font-mono text-foreground placeholder:text-muted-foreground/70"
          />
        </div>
        <button
          onClick={() => setShowErrors((e) => !e)}
          className={cn(
            'h-7 px-2.5 rounded-md border text-[11px] font-mono transition-colors',
            showErrors
              ? 'border-[oklch(62%_0.18_28/0.4)] bg-[oklch(62%_0.18_28/0.1)] text-[oklch(72%_0.17_28)]'
              : 'border-border text-muted-foreground/90 hover:text-foreground hover:bg-foreground/[0.04]'
          )}
        >
          errors only
        </button>
      </div>

      {/* Column headers */}
      <div className="px-3 h-[22px] flex items-center gap-2 border-b border-border text-[9.5px] font-mono uppercase tracking-[0.08em] text-muted-foreground/70">
        <span className="w-[9px] shrink-0" />
        <span className={cn(timeColWidth, 'shrink-0 whitespace-nowrap')}>time</span>
        <span className="w-[136px] shrink-0 whitespace-nowrap">type</span>
        <span className="w-[110px] shrink-0 whitespace-nowrap">service</span>
        <span className="w-[160px] shrink-0 whitespace-nowrap">action</span>
        <span className="shrink-0">|</span>
        <span className="flex-1 min-w-0">summary</span>
      </div>

      {/* Rows */}
      <div className="max-h-[560px] overflow-auto">
        {filtered.length === 0 ? (
          <div className="flex flex-col items-center justify-center gap-2 py-10">
            <FilterIcon className="w-5 h-5 text-muted-foreground/40" strokeWidth={1.5} />
            <div className="text-[12.5px] font-medium text-foreground">
              No events match your filters
            </div>
            <div className="text-[11px] font-mono text-muted-foreground/70">
              Try a broader time range or remove a filter.
            </div>
          </div>
        ) : (
          filtered.map((ev) => (
            <EventRow
              key={ev.id}
              ev={ev}
              multiDay={multiDay}
              timeColWidth={timeColWidth}
              expanded={expanded.has(ev.id)}
              onToggle={() => toggleExpanded(ev.id)}
              onPivotField={onPivotField}
            />
          ))
        )}
      </div>
    </div>
  );
}

function FacetChip({
  label,
  value,
  count,
  active,
  onClick,
  accent,
}: {
  label: string;
  value: string;
  count: number;
  active: boolean;
  onClick: () => void;
  accent?: string;
}) {
  return (
    <button
      onClick={onClick}
      className={cn(
        'inline-flex items-center gap-1.5 h-6 px-2 rounded-md border text-[10.5px] font-mono transition-colors',
        active
          ? 'border-primary/40 bg-primary/10 text-primary'
          : 'border-border text-muted-foreground/90 hover:text-foreground hover:bg-foreground/[0.04]'
      )}
    >
      {accent && (
        <span className="w-1 h-2.5 rounded-sm" style={{ background: accent }} />
      )}
      <span className={active ? 'text-primary' : 'text-muted-foreground/70'}>{label}:</span>
      <span className="text-foreground truncate max-w-[140px]">{value}</span>
      <span className="tabular-nums text-muted-foreground/70">({count})</span>
    </button>
  );
}

function EventRow({
  ev,
  multiDay,
  timeColWidth,
  expanded,
  onToggle,
  onPivotField,
}: {
  ev: CloudDossierStreamEvent;
  multiDay: boolean;
  timeColWidth: string;
  expanded: boolean;
  onToggle: () => void;
  onPivotField?: (field: string, value: string) => void;
}) {
  const [copied, setCopied] = useState<string | null>(null);
  const fieldMap = useSchemaFieldMap();
  const pivotFields = useMemo(() => streamFieldMap(fieldMap), [fieldMap]);
  const errCode = effectiveStreamErrorCode(ev);
  const { display: tsDisplay, full: tsFull } = formatCloudTime(ev.ts, { includeDate: multiDay });
  const rawJson = JSON.stringify(
    {
      ts: ev.ts,
      eventName: ev.event_name,
      service: ev.service,
      user: ev.user,
      account: ev.account,
      region: ev.region,
      sourceIP: ev.source_ip,
      resource: ev.resource,
      errorCode: errCode,
      ...ev.detail,
    },
    null,
    2
  );
  const doCopy = (label: string, text: string, e?: React.MouseEvent) => {
    e?.stopPropagation();
    void copyText(text).then((ok) => {
      if (ok) {
        setCopied(label);
        setTimeout(() => setCopied(null), 1200);
      }
    });
  };
  const summaryEntries = Object.entries(ev.summary ?? {}) as [string, unknown][];

  return (
    <>
      <div
        onClick={onToggle}
        className={cn(
          'group flex items-center gap-2 px-3 h-[28px] text-[11.5px] font-mono cursor-pointer border-b border-border/40 hover:bg-foreground/[0.03]',
          expanded && 'bg-foreground/[0.04]',
          errCode && 'bg-[oklch(62%_0.18_28/0.04)]'
        )}
      >
        <svg
          viewBox="0 0 10 10"
          className={cn(
            'w-[9px] h-[9px] text-muted-foreground/70 shrink-0 transition-transform',
            expanded && 'rotate-90'
          )}
          fill="currentColor"
        >
          <path d="M3 1.5l4 3.5-4 3.5z" />
        </svg>
        <span
          className={cn(
            timeColWidth,
            'text-muted-foreground/80 tabular-nums shrink-0 whitespace-nowrap'
          )}
          title={tsFull || undefined}
        >
          {tsDisplay}
        </span>
        <span
          className="w-[136px] shrink-0 min-w-0 overflow-hidden inline-flex items-center gap-1.5 uppercase tracking-[0.06em] text-[10px]"
          title={ev.type}
        >
          <span
            className="w-1.5 h-1.5 rounded-sm shrink-0"
            style={{ background: typeColor(ev.type) }}
          />
          <span className="text-muted-foreground/90 truncate whitespace-nowrap">
            {ev.type.toLowerCase()}
          </span>
        </span>
        <span
          className="w-[110px] shrink-0 min-w-0 overflow-hidden flex items-center gap-1.5"
          title={ev.service}
        >
          <span
            className="w-1 h-2.5 rounded-sm shrink-0"
            style={{ background: serviceAccent(ev.service) }}
          />
          <span className="text-muted-foreground/90 truncate whitespace-nowrap">{ev.service}</span>
        </span>
        <span
          className="w-[160px] shrink-0 min-w-0 truncate whitespace-nowrap text-primary"
          title={ev.event_name}
        >
          {ev.event_name}
        </span>
        <span className="text-muted-foreground/70 shrink-0">|</span>
        <div className="flex-1 min-w-0 flex items-center gap-x-3 overflow-hidden whitespace-nowrap">
          {summaryEntries.slice(0, 4).map(([k, v]) => {
            const udmField = pivotFields[k];
            const rawValue =
              typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '');
            const clickable = !!onPivotField && !!udmField && rawValue.length > 0;
            return (
              <span key={k} className="inline-flex items-baseline gap-1 whitespace-nowrap">
                <span className="text-muted-foreground/70">{k}=</span>
                {clickable ? (
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onPivotField(udmField, rawValue);
                    }}
                    className={cn(
                      'hover:underline',
                      CLOUD_ACCENT_KEYS.has(k) ? 'text-primary' : 'text-muted-foreground/90 hover:text-primary'
                    )}
                    title={`Filter by ${udmField}=${rawValue}`}
                  >
                    {truncateVal(v)}
                  </button>
                ) : (
                  <span
                    className={cn(
                      CLOUD_ACCENT_KEYS.has(k) ? 'text-primary' : 'text-muted-foreground/90'
                    )}
                  >
                    {truncateVal(v)}
                  </span>
                )}
              </span>
            );
          })}
          {summaryEntries.length > 4 && (
            <span className="text-muted-foreground/70 text-[10.5px]">
              +{summaryEntries.length - 4} more
            </span>
          )}
        </div>
        {errCode && (
          <span className="text-[10px] font-mono px-1 rounded-sm bg-[oklch(62%_0.18_28/0.15)] text-[oklch(72%_0.17_28)] shrink-0 whitespace-nowrap">
            {errCode}
          </span>
        )}
        {ev.interesting && (
          <span className="text-[10px] font-mono px-1 rounded-sm bg-[oklch(72%_0.14_80/0.15)] text-[oklch(78%_0.14_80)] shrink-0">
            ★
          </span>
        )}
        <button
          onClick={(e) => doCopy('row', rawJson, e)}
          title="Copy event JSON"
          className={cn(
            'shrink-0 w-5 h-5 flex items-center justify-center rounded-sm transition-opacity',
            copied === 'row'
              ? 'opacity-100 text-primary'
              : 'opacity-0 group-hover:opacity-100 text-muted-foreground/70 hover:text-foreground hover:bg-foreground/[0.06]'
          )}
        >
          {copied === 'row' ? (
            <Check className="w-3 h-3" strokeWidth={1.8} />
          ) : (
            <Copy className="w-3 h-3" strokeWidth={1.4} />
          )}
        </button>
      </div>

      {expanded && (
        <div className="border-b border-border/60 bg-muted/20 px-3 py-3">
          <div className="pl-[100px] pr-4 grid grid-cols-[150px_1fr] gap-y-[3px] gap-x-4 font-mono text-[11.5px]">
            {Object.entries(ev.detail ?? {}).map(([k, v]) => {
              const isAccent = CLOUD_ACCENT_KEYS.has(k);
              const display = typeof v === 'object' && v !== null ? JSON.stringify(v) : String(v ?? '');
              const udmField = pivotFields[k];
              const clickable = !!onPivotField && !!udmField && display.length > 0;
              return (
                <div key={k} className="contents">
                  <span className="text-muted-foreground/80 text-right">{k}:</span>
                  <span className="group/kv flex items-start gap-1.5 min-w-0">
                    {clickable ? (
                      <button
                        onClick={(e) => {
                          e.stopPropagation();
                          onPivotField(udmField, display);
                        }}
                        className={cn(
                          'break-all flex-1 min-w-0 text-left hover:underline',
                          isAccent ? 'text-primary' : 'text-foreground hover:text-primary'
                        )}
                        title={`Filter by ${udmField}=${display}`}
                      >
                        {display}
                      </button>
                    ) : (
                      <span
                        className={cn(
                          'break-all flex-1 min-w-0',
                          isAccent ? 'text-primary' : 'text-foreground'
                        )}
                      >
                        {display}
                      </span>
                    )}
                    <button
                      onClick={(e) => doCopy(`kv:${k}`, display, e)}
                      title={`Copy ${k}`}
                      className={cn(
                        'shrink-0 w-4 h-4 flex items-center justify-center rounded-sm transition-opacity mt-[1px]',
                        copied === `kv:${k}`
                          ? 'opacity-100 text-primary'
                          : 'opacity-0 group-hover/kv:opacity-100 text-muted-foreground/70 hover:text-foreground'
                      )}
                    >
                      {copied === `kv:${k}` ? (
                        <Check className="w-[10px] h-[10px]" strokeWidth={1.8} />
                      ) : (
                        <Copy className="w-[10px] h-[10px]" strokeWidth={1.4} />
                      )}
                    </button>
                  </span>
                </div>
              );
            })}
          </div>
          <div className="pl-[100px] pt-2 mt-2 border-t border-border/40 flex gap-2 items-center">
            <button className="text-[10.5px] font-mono font-semibold text-primary hover:underline">
              Pivot to events
            </button>
            <span className="text-muted-foreground/70 text-[10px]">·</span>
            <button
              onClick={(e) => doCopy('raw', rawJson, e)}
              className="text-[10.5px] font-mono text-muted-foreground/80 hover:text-foreground"
            >
              {copied === 'raw' ? (
                <span className="text-primary">✓ JSON copied</span>
              ) : (
                'Copy JSON'
              )}
            </button>
            <span className="text-muted-foreground/70 text-[10px]">·</span>
            <button className="text-[10.5px] font-mono text-muted-foreground/80 hover:text-foreground">
              Open in | asset view
            </button>
            <span className="text-muted-foreground/70 text-[10px]">·</span>
            <button className="text-[10.5px] font-mono text-muted-foreground/80 hover:text-foreground">
              Create case
            </button>
          </div>
        </div>
      )}
    </>
  );
}
