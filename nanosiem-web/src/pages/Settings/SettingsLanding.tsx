// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Settings landing page (`/settings`).
 *
 * Search-first overview that surfaces:
 *   1. Big global search across sections + descriptions.
 *   2. Grouped browse grid (Workspace / Detection & Search / Administration).
 *   3. Recent-changes preview (last 6 audit entries) — full drawer is on the
 *      Settings topbar.
 *
 * Mirrors `design-ref/shadcn/settings-landing.jsx`.
 */

import { useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search as SearchIcon, ChevronRight } from 'lucide-react';
import { MetaRow, PageHeader } from '@/components/ui/page-header';
import { Term } from '@/components/ui/term';
import { cn } from '@/lib/utils';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useDeploymentFlags } from '@/hooks/use-air-gap';
import { useSelfHostedFlags } from '@/lib/update-banner';
import { useRecentAuditChanges } from '@/hooks/use-api';
import { SHELL_READ_PERMISSIONS } from '@/lib/shell-permissions';
import {
  AUTH_DENIED_AUDIT_HREF,
  auditActorLabel,
  isAuthDeniedSummaryEntry,
} from '@/lib/audit-feed';
import { LastBackupCard } from '@/components/settings/LastBackupCard';
import {
  SETTINGS_GROUPS,
  SETTINGS_SECTIONS,
  GROUP_LABEL,
  isSectionVisible,
  isSectionChildVisible,
  type SettingsSection,
} from '@/components/layout/settings/sections';

interface SearchResult {
  id: string;
  label: string;
  desc: string;
  group: string;
  href: string;
}

function LandingSearch({ visibleSections }: { visibleSections: SettingsSection[] }) {
  const navigate = useNavigate();
  const [q, setQ] = useState('');
  const [activeIdx, setActiveIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  const results = useMemo<SearchResult[]>(() => {
    const query = q.trim().toLowerCase();
    if (!query) return [];
    const out: SearchResult[] = [];
    for (const s of visibleSections) {
      const selfMatch = s.label.toLowerCase().includes(query) || s.desc.toLowerCase().includes(query);
      if (selfMatch) {
        out.push({ id: s.id, label: s.label, desc: s.desc, group: s.group, href: s.href });
      }
      for (const c of s.children || []) {
        if (c.label.toLowerCase().includes(query)) {
          out.push({
            id: c.id,
            label: `${s.label} / ${c.label}`,
            desc: s.desc,
            group: s.group,
            href: c.href,
          });
        }
      }
    }
    return out.slice(0, 8);
  }, [q, visibleSections]);

  useEffect(() => { setActiveIdx(0); }, [q]);

  // UI-022: on /settings landing, ⌘K focuses the main landing search input.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && !e.shiftKey && !e.altKey && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        inputRef.current?.focus();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const handleKey = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!results.length) return;
    if (e.key === 'ArrowDown') { e.preventDefault(); setActiveIdx(i => (i + 1) % results.length); }
    if (e.key === 'ArrowUp') { e.preventDefault(); setActiveIdx(i => (i - 1 + results.length) % results.length); }
    if (e.key === 'Enter') { e.preventDefault(); navigate(results[activeIdx].href); }
  };

  return (
    <div className="relative w-full max-w-[680px]">
      <div className={cn(
        'rounded-md border border-border bg-card overflow-hidden',
        results.length > 0 && 'rounded-b-none',
      )}>
        <div className="flex items-center gap-2.5 px-3 h-9">
          <SearchIcon className="w-[14px] h-[14px] text-muted-foreground" />
          <input
            ref={inputRef}
            value={q}
            onChange={e => setQ(e.target.value)}
            onKeyDown={handleKey}
            aria-keyshortcuts="Meta+K Control+K"
            placeholder="Search all settings: session timeout, SSO, storage retention…"
            className="flex-1 bg-transparent outline-none text-[13px] text-foreground placeholder:text-muted-foreground"
          />
        </div>
      </div>
      {results.length > 0 && (
        <div className="absolute left-0 right-0 top-full border border-t-0 border-border bg-popover text-popover-foreground rounded-b-md overflow-hidden shadow-md z-30">
          {results.map((r, i) => {
            const active = i === activeIdx;
            return (
              <button
                key={r.id}
                onClick={() => navigate(r.href)}
                onMouseEnter={() => setActiveIdx(i)}
                className={cn(
                  'w-full flex items-center gap-2.5 px-3.5 py-2 text-left transition-colors',
                  active ? 'bg-foreground/[0.04]' : 'hover:bg-foreground/[0.04]',
                )}
              >
                <span className="text-[12.5px] text-foreground">{r.label}</span>
                <span className="text-[11px] text-muted-foreground/70 ml-auto">
                  {GROUP_LABEL[r.group as keyof typeof GROUP_LABEL]}
                </span>
                {active && <ChevronRight className="w-[11px] h-[11px] text-muted-foreground" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
}

function SettingsGrid({ visibleSections }: { visibleSections: SettingsSection[] }) {
  const navigate = useNavigate();
  return (
    <div className="flex flex-col gap-5">
      {SETTINGS_GROUPS.map(g => {
        const items = visibleSections.filter(s => s.group === g.id);
        if (items.length === 0) return null;
        return (
          <div key={g.id}>
            <div className="flex items-baseline gap-2 border-b border-border pb-1.5">
              <h2 className="text-[12.5px] text-foreground font-semibold">{g.label}</h2>
              <span className="text-[12px] text-muted-foreground">{g.desc}</span>
            </div>
            <div className="grid grid-cols-1 gap-x-6 sm:grid-cols-2 xl:grid-cols-3">
              {items.map(s => {
                const Icon = s.icon;
                return (
                  <button
                    key={s.id}
                    onClick={() => navigate(s.href)}
                    className="group border-b border-border/60 px-2 py-2.5 text-left transition-colors hover:bg-card/50"
                  >
                    <div className="flex items-center gap-2">
                      <Icon className="w-[14px] h-[14px] text-muted-foreground group-hover:text-foreground/80" />
                      <span className="text-[12.5px] text-foreground font-medium">{s.label}</span>
                    </div>
                    <div className="text-[11.5px] text-muted-foreground mt-1 leading-snug">{s.desc}</div>
                  </button>
                );
              })}
            </div>
          </div>
        );
      })}
    </div>
  );
}

function relativeAge(ts: string): string {
  const then = new Date(ts).getTime();
  if (Number.isNaN(then)) return '';
  const diff = Date.now() - then;
  if (diff < 60_000) return `${Math.max(1, Math.round(diff / 1000))}s`;
  if (diff < 3_600_000) return `${Math.round(diff / 60_000)}m`;
  if (diff < 86_400_000) return `${Math.round(diff / 3_600_000)}h`;
  return `${Math.round(diff / 86_400_000)}d`;
}

function RecentChangesPreview() {
  const navigate = useNavigate();
  const query = useMemo(() => ({ limit: 6 }), []);
  const { data, loading, error } = useRecentAuditChanges(query);
  const entries = data?.logs ?? [];

  return (
    <div>
      <div className="flex items-baseline gap-2 border-b border-border pb-1.5">
        <h2 className="text-[12.5px] font-semibold text-foreground">Recent changes</h2>
        <span className="text-[11px] text-muted-foreground">Last 6</span>
      </div>
      <div className="divide-y divide-border/60">
        {loading && entries.length === 0 && (
          <div className="px-3 py-6 text-center text-[11px] text-muted-foreground">Loading…</div>
        )}
        {error && (
          <div role="alert" className="px-3 py-6 text-center text-[11px] text-destructive">
            Couldn&apos;t load recent changes.{' '}
            {error instanceof Error
              ? error.message
              : typeof error === 'object' && error !== null && 'message' in error
                ? String((error as { message: unknown }).message)
                : String(error)}
          </div>
        )}
        {!loading && !error && entries.length === 0 && (
          <div className="px-3 py-6 text-center text-[11px] text-muted-foreground">No recent changes.</div>
        )}
        {entries.map(ev => {
          const isBlockedSummary = isAuthDeniedSummaryEntry(ev);
          const tone: 'good' | 'warn' | 'danger' | 'neutral' = !ev.success
            ? 'danger'
            : (ev.action || '').toLowerCase().includes('delete') || (ev.action || '').toLowerCase().includes('revoke')
            ? 'warn'
            : (ev.action || '').toLowerCase().includes('create') || (ev.action || '').toLowerCase().includes('add')
            ? 'good'
            : 'neutral';
          return (
            <button
              key={ev.id}
              onClick={() => navigate(isBlockedSummary ? AUTH_DENIED_AUDIT_HREF : '/settings/audit')}
              data-testid={isBlockedSummary ? 'recent-changes-blocked-summary' : undefined}
              className="w-full text-left flex items-center gap-2 py-2 hover:bg-card/50 transition-colors"
            >
              <span className={cn(
                'w-1.5 h-1.5 rounded-full shrink-0',
                tone === 'good' && 'bg-success',
                tone === 'warn' && 'bg-warning',
                tone === 'danger' && 'bg-destructive',
                tone === 'neutral' && 'bg-muted-foreground',
              )} />
              <span className="font-mono text-[11px] text-muted-foreground/70 tabular-nums w-[34px] shrink-0">{relativeAge(ev.timestamp)}</span>
              {isBlockedSummary ? (
                <>
                  <span className="text-[11px] font-medium text-foreground/90 flex-1 min-w-0 truncate">
                    {ev.message || ev.resource_name}
                  </span>
                  <span className="text-[11px] text-muted-foreground/70 ml-auto shrink-0">
                    <Term id="audit-log">Audit log</Term>
                  </span>
                </>
              ) : (
                <>
                  <span className="font-mono text-[11px] text-foreground/80 shrink-0 truncate max-w-[80px]">
                    {auditActorLabel(ev)}
                  </span>
                  <span className="text-[11px] text-muted-foreground min-w-0 truncate">{ev.action}</span>
                  <span className="text-[11px] text-foreground/90 flex-1 min-w-0 truncate">{ev.message || ev.resource_name}</span>
                  {ev.resource_type && (
                    <span className="text-[11px] text-muted-foreground/70 ml-auto shrink-0">
                      {ev.resource_type.replace(/_/g, ' ')}
                    </span>
                  )}
                </>
              )}
            </button>
          );
        })}
      </div>
    </div>
  );
}

export function SettingsLanding() {
  useDocumentTitle('Settings');
  const { hasPermission, hasAnyPermission, isDemoUser } = useAuth();
  const { capabilities, edition } = useCapabilities();
  const {
    isAirGap,
    storageEngine,
    isManaged,
    isMsspEnclave,
    isHostedOperator,
    isSelfUpgradeCallerEligible: callerEligible,
  } = useSelfHostedFlags(useDeploymentFlags());

  const visibleSections = useMemo(() => {
    const ctx = {
      capabilities,
      edition,
      isDemoUser,
      isAirGap,
      storageEngine,
      isManaged,
      isMsspEnclave,
      isHostedOperator,
      isSelfUpgradeCallerEligible: callerEligible,
      hasPermission,
      hasAnyPermission,
    };
    return SETTINGS_SECTIONS
      .map((s): SettingsSection | null => {
        if (!isSectionVisible(s, ctx)) return null;
        if (!s.children) return s;
        const children = s.children.filter(c => isSectionChildVisible(c, ctx));
        return { ...s, children };
      })
      .filter((s): s is SettingsSection => s !== null);
  }, [hasPermission, hasAnyPermission, isDemoUser, capabilities, edition, isAirGap, storageEngine, isManaged, isMsspEnclave, isHostedOperator, callerEligible]);

  usePivtPage({
    icon: 'Info',
    getContext: () => ({
      pageKey: 'settings',
      title: 'Settings',
      facts: [
        { label: 'sections', value: String(visibleSections.length) },
        ...(isAirGap ? [{ label: 'mode', value: 'air-gapped' }] : []),
      ],
      data: {
        edition,
        air_gap: isAirGap,
        sections: visibleSections.slice(0, 20).map((s) => ({
          id: s.id,
          label: s.label,
          group: s.group,
          href: s.href,
        })),
      },
    }),
    suggestions: ['Where do I configure log retention or SSO?'],
  });

  return (
    <div className="w-full px-3 sm:px-6 pt-5 pb-6 flex flex-col gap-6">
        <PageHeader
          title="Settings"
          description="Configure access control, workspace workflows, storage retention, and detection behavior."
          meta={
            <MetaRow>
              <span className="tabular-nums">{visibleSections.length} sections</span>
            </MetaRow>
          }
        />

        <LandingSearch visibleSections={visibleSections} />

        <div className="grid grid-cols-1 gap-8 lg:grid-cols-[minmax(0,1fr)_360px]">
          <SettingsGrid visibleSections={visibleSections} />
          <div className="flex flex-col gap-6">
            {/* NAN-5204: open core, admins only (the endpoint needs settings:system). */}
            {hasPermission('settings:system') && <LastBackupCard />}
            {hasPermission(SHELL_READ_PERMISSIONS.audit) && <RecentChangesPreview />}
          </div>
        </div>
    </div>
  );
}

export default SettingsLanding;
