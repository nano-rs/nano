// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * User Settings — ported to Wave 18+ aesthetic from
 * `design-ref/user-settings.html` + `design-ref/shadcn/user-settings.jsx`
 * (zip 16). Three sections in a 2-column grid + full-width MFA card:
 *   - General (landing / time range / auto-collapse / auto-suggest / theme)
 *   - Query mode (Standard nPL / Advanced SQL + live sample preview)
 *   - Account security (TOTP wizard with QR / verify / backup-codes)
 *
 * All real backend wiring preserved: `useUserPreferences`, `next-themes`,
 * localStorage for sidebar/autosuggest, and the full MFA flow via
 * `api.auth.{getMfaStatus, setupMfa, verifyMfaSetup, disableMfa,
 * regenerateBackupCodes}`.
 *
 * Konami code (↑↑↓↓←→←→ba) unlocks an ops-mode panel with three
 * developer-leaning prefs (query.profiler, kbd.vim, ui.density). Pure
 * flair — not persisted, not shipped. Bypassed when typing into inputs.
 */

import { useState, useEffect, useRef, useCallback } from 'react';
import { Link as RouterLink, useNavigate } from 'react-router-dom';
import { useResetOnboarding } from '@/hooks/use-api';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Switch } from '@/components/ui/switch';
import {
  Terminal,
  Sun,
  Contrast,
  Moon,
  Monitor,
  Lock,
  ShieldCheck,
  ShieldOff,
  KeyRound,
  ChevronRight,
  Copy,
  Download,
  ArrowLeft,
  ArrowRight,
  CheckCircle2,
  Database,
  X,
  RotateCcw,
} from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import type { LucideIcon } from 'lucide-react';
import { useTheme } from 'next-themes';
import { useToast } from '@/hooks/use-toast';
import { useAuth } from '@/contexts/AuthContext';
import { usePivtPage } from '@/contexts/pivt-page';
import { INSTANCE_SETUP_PERMISSION } from '@/lib/onboarding-access';
import { SETTINGS_LANDING_PERMISSIONS } from '@/components/layout/settings/sections';
import {
  useUserPreferences,
  QueryMode,
  TimeRangePreset,
  LandingPage,
} from '@/contexts/UserPreferencesContext';
import { api } from '@/lib/api';
import type { MfaStatusResponse, MfaSetupResponse } from '@/lib/api/types';
import { cn } from '@/lib/utils';
import { THEMES, THEME_LABELS, type Theme } from '@/lib/theme';
import { ThemeSwatches } from '@/components/ui/theme-swatches';
import { Checkbox } from '@/components/ui/checkbox';
import { PageHeader } from '@/components/ui/page-header';
import { SectionLabel } from '@/components/ui/section-label';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { Notice } from '@/components/ui/notice';
import { Kbd } from '@/components/ui/kbd';
import { copyText } from '@/lib/clipboard';

type MfaStep = 'idle' | 'scan' | 'verify' | 'backup';

// ── Display labels (match real persisted enum values) ───────────────
const timeRangeLabels: Record<TimeRangePreset, string> = {
  last_15_minutes: 'Last 15 minutes',
  last_hour: 'Last hour',
  last_4_hours: 'Last 4 hours',
  last_24_hours: 'Last 24 hours',
  last_7_days: 'Last 7 days',
  last_30_days: 'Last 30 days',
};

/** Picker icons, keyed by theme. Labels live in `@/lib/theme`. */
const THEME_ICONS: Record<Theme, LucideIcon> = {
  light: Sun,
  paper: Sun,
  'catppuccin-latte': Sun,
  dark: Moon,
  // Matte Black is dark-appearance but not "the dark theme" — a second moon
  // would read as a duplicate, so it gets the contrast mark.
  matte: Contrast,
  mono: Contrast,
  'dark-pink': Moon,
  'dark-violet': Moon,
  'dark-emerald': Moon,
  'dark-amber': Moon,
  'catppuccin-mocha': Moon,
};

const landingPageLabels: Record<LandingPage, string> = {
  search: 'Search',
  home: 'Home',
  cases: 'Cases',
  dashboards: 'Dashboards',
  rules: 'Rules',
};

// ── Atoms ───────────────────────────────────────────────────────────

function SectionCard({ children }: { children: React.ReactNode }) {
  return <div className="min-w-0">{children}</div>;
}

function CardHeader({
  title,
  desc,
  id,
}: {
  title: string;
  desc: React.ReactNode;
  id?: string;
}) {
  return (
    <div id={id} className="border-b border-border pb-2">
      <h2 className="text-[12.5px] font-semibold text-foreground">{title}</h2>
      <div className="mt-0.5 text-[12px] text-muted-foreground">{desc}</div>
    </div>
  );
}

function Row({
  label,
  desc,
  children,
  last,
}: {
  label: string;
  desc?: React.ReactNode;
  children: React.ReactNode;
  last?: boolean;
}) {
  return (
    <div className={cn('flex flex-col sm:flex-row sm:items-start gap-2.5 sm:gap-6 py-3', !last && 'border-b border-border/60')}>
      <div className="flex-1 min-w-0">
        <div className="text-[12.5px] font-medium text-foreground">
          {label}
        </div>
        {desc && (
          <div className="text-[11.5px] text-muted-foreground mt-0.5 leading-snug">{desc}</div>
        )}
      </div>
      <div className="shrink-0">{children}</div>
    </div>
  );
}

function Chip({
  tone,
  children,
}: {
  tone: 'good' | 'brand' | 'warn' | 'fg';
  children: React.ReactNode;
}) {
  return (
    <span
      className={cn(
        'text-[11px]',
        tone === 'warn'
          ? 'font-medium text-warning'
          : 'text-muted-foreground',
      )}
    >
      {children}
    </span>
  );
}

function QueryModeOption({
  active,
  onSelect,
  icon,
  title,
  desc,
  chips,
  badge,
  disabled,
}: {
  active: boolean;
  onSelect: () => void;
  icon: React.ReactNode;
  title: string;
  desc: React.ReactNode;
  chips: { label: string; tone: 'good' | 'brand' | 'warn' | 'fg' }[];
  badge?: React.ReactNode;
  disabled?: boolean;
}) {
  return (
    <button
      onClick={disabled ? undefined : onSelect}
      disabled={disabled}
      className={cn(
        '-mx-2 w-[calc(100%+1rem)] text-left px-2 py-2.5 rounded-md transition-colors flex gap-3',
        active ? 'bg-muted' : 'hover:bg-card/50',
        disabled && 'opacity-60 cursor-not-allowed',
      )}
    >
      <div className="pt-0.5">
        <div
          className={cn(
            'w-[18px] h-[18px] rounded-full border flex items-center justify-center transition-colors',
            active ? 'border-primary bg-primary/20' : 'border-foreground/25',
          )}
        >
          {active && <span className="w-2 h-2 rounded-full bg-primary" />}
        </div>
      </div>
      <div className="flex-1 min-w-0">
        <div className="flex items-center gap-2">
          <span className={cn('w-[14px] h-[14px]', active ? 'text-primary' : 'text-foreground/85')}>
            {icon}
          </span>
          <span className="text-[12.5px] font-medium text-foreground">
            {title}
          </span>
          {badge}
        </div>
        <div className="text-[12px] text-muted-foreground mt-0.5 leading-snug">{desc}</div>
        <div className="flex flex-wrap gap-x-4 gap-y-1 mt-1.5">
          {chips.map((c) => (
            <Chip key={c.label} tone={c.tone}>
              {c.label}
            </Chip>
          ))}
        </div>
      </div>
    </button>
  );
}

// ── Konami sequence (easter egg) ────────────────────────────────────
const KONAMI = [
  'ArrowUp',
  'ArrowUp',
  'ArrowDown',
  'ArrowDown',
  'ArrowLeft',
  'ArrowRight',
  'ArrowLeft',
  'ArrowRight',
  'b',
  'a',
];

function useKonamiCode(onUnlock: () => void): { hinted: boolean } {
  const [idx, setIdx] = useState(0);
  const [hinted, setHinted] = useState(false);
  const idxRef = useRef(0);
  idxRef.current = idx;

  useEffect(() => {
    const handler = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const tag = target?.tagName ?? '';
      if (tag === 'INPUT' || tag === 'TEXTAREA' || target?.isContentEditable) return;
      const want = KONAMI[idxRef.current];
      const got = e.key.length === 1 ? e.key.toLowerCase() : e.key;
      if (got === want) {
        if (got.startsWith('Arrow')) e.preventDefault();
        const next = idxRef.current + 1;
        if (next === KONAMI.length) {
          onUnlock();
          setIdx(0);
        } else {
          setIdx(next);
          if (next >= 3) setHinted(true);
        }
      } else if (idxRef.current > 0) {
        setIdx(0);
      }
    };
    window.addEventListener('keydown', handler);
    return () => window.removeEventListener('keydown', handler);
  }, [onUnlock]);

  return { hinted };
}

// ── Page ────────────────────────────────────────────────────────────
export function UserSettings() {
  useDocumentTitle('User Settings');

  const { toast } = useToast();
  const { setTheme, theme } = useTheme();
  const { user, hasPermission, hasAnyPermission } = useAuth();
  const navigate = useNavigate();
  const { mutate: resetOnboarding } = useResetOnboarding();
  const handleReopenSetup = useCallback(async () => {
    try {
      await resetOnboarding();
      navigate('/getting-started');
    } catch (err) {
      console.error('Failed to reopen onboarding:', err);
      toast({
        title: "Couldn't reopen Getting Started",
        description: 'Setup wizard reset failed. Try refreshing the page.',
        variant: 'destructive',
      });
    }
  }, [resetOnboarding, navigate, toast]);
  const canSql = hasPermission('search:sql');
  const canRunSetup = hasPermission(INSTANCE_SETUP_PERMISSION);
  const canOpenWorkspaceSettings = hasAnyPermission([...SETTINGS_LANDING_PERMISSIONS]);
  const {
    queryMode,
    setQueryMode,
    defaultTimeRange,
    setDefaultTimeRange,
    landingPage,
    setLandingPage,
    isLoading,
  } = useUserPreferences();

  const [saving, setSaving] = useState(false);
  const [saveState, setSaveState] = useState<'idle' | 'saving' | 'saved' | 'error'>('idle');
  const [saveErrorText, setSaveErrorText] = useState<string | null>(null);
  const [smartSidebar, setSmartSidebar] = useState(
    () => localStorage.getItem('nanosiem-smart-sidebar') !== 'false',
  );
  const [autoAutocomplete, setAutoAutocomplete] = useState(
    () => localStorage.getItem('nanosiem-auto-autocomplete') !== 'false',
  );

  // ── MFA state ────────────────────────────────────────────────────
  const [mfaStatus, setMfaStatus] = useState<MfaStatusResponse | null>(null);
  const [mfaLoading, setMfaLoading] = useState(true);
  const [mfaLoadError, setMfaLoadError] = useState<string | null>(null);

  usePivtPage({
    icon: 'Info',
    getContext: () => ({
      pageKey: 'settings',
      title: 'User Settings',
      facts: [
        { label: 'query mode', value: queryMode },
        { label: 'default range', value: defaultTimeRange },
        { label: 'landing', value: landingPage },
        { label: 'mfa', value: mfaStatus ? (mfaStatus.mfa_enabled ? 'enabled' : 'disabled') : 'unknown' },
      ],
      data: {
        query_mode: queryMode,
        default_time_range: defaultTimeRange,
        landing_page: landingPage,
        theme: theme ?? null,
        mfa_enabled: mfaStatus?.mfa_enabled ?? null,
        mfa_required_globally: mfaStatus?.mfa_required_globally ?? null,
      },
    }),
    suggestions: ['Explain the difference between Standard nPL and Advanced SQL query modes'],
  });
  const [mfaStep, setMfaStep] = useState<MfaStep>('idle');
  const [setupData, setSetupData] = useState<MfaSetupResponse | null>(null);
  const [showManualKey, setShowManualKey] = useState(false);
  const [verifyCode, setVerifyCode] = useState('');
  const [backupCodes, setBackupCodes] = useState<string[]>([]);
  const [mfaActionLoading, setMfaActionLoading] = useState(false);
  const [mfaError, setMfaError] = useState<string | null>(null);
  const [savedConfirmed, setSavedConfirmed] = useState(false);
  const [showDisableConfirm, setShowDisableConfirm] = useState(false);
  const [disablePassword, setDisablePassword] = useState('');
  const [disabling, setDisabling] = useState(false);
  const [showRegen, setShowRegen] = useState(false);
  const [regenPassword, setRegenPassword] = useState('');
  const [regenLoading, setRegenLoading] = useState(false);
  const [regenCodes, setRegenCodes] = useState<string[] | null>(null);
  const verifyInputRef = useRef<HTMLInputElement>(null);

  // ── Konami / ops mode ────────────────────────────────────────────
  const [opsMode, setOpsMode] = useState(false);
  const [opsLines, setOpsLines] = useState<{ t: string; cls: string }[]>([]);
  const [profiler, setProfiler] = useState(false);
  const [vimKeys, setVimKeys] = useState(false);
  const [density, setDensity] = useState<'comfy' | 'compact' | 'dense'>('comfy');

  const unlockOps = useCallback(() => {
    setOpsMode(true);
    setOpsLines([]);
    const lines: { t: string; cls: string }[] = [
      { t: '$ nano user --ops-mode --enable', cls: 'text-foreground/85' },
      { t: '› unlocking developer preferences', cls: 'text-muted-foreground' },
      { t: '› injecting query.profiler, kbd.vim, ui.density', cls: 'text-muted-foreground' },
      { t: 'ok, ops mode active. welcome back, operator.', cls: 'text-success' },
    ];
    let i = 0;
    const tick = () => {
      const ln = lines[i];
      if (!ln) return;
      setOpsLines((curr) => [...curr, ln]);
      i++;
      if (i < lines.length) setTimeout(tick, 220);
    };
    tick();
    setTimeout(() => {
      const el = document.getElementById('ops');
      el?.scrollIntoView({ behavior: 'smooth', block: 'end' });
    }, 80);
  }, []);
  const { hinted: opsHinted } = useKonamiCode(unlockOps);

  // ── Effects ──────────────────────────────────────────────────────
  const fetchMfaStatus = useCallback(() => {
    setMfaLoading(true);
    setMfaLoadError(null);
    api.auth
      .getMfaStatus()
      .then((res) => {
        setMfaStatus(res);
        setMfaLoadError(null);
      })
      .catch((err) => {
        setMfaStatus(null);
        setMfaLoadError(
          err instanceof Error ? err.message : 'Failed to load two-factor authentication status',
        );
      })
      .finally(() => setMfaLoading(false));
  }, []);

  useEffect(() => {
    fetchMfaStatus();
  }, [fetchMfaStatus]);

  useEffect(() => {
    if (mfaStep === 'verify' && verifyInputRef.current) {
      verifyInputRef.current.focus();
    }
  }, [mfaStep]);

  // ── Handlers ─────────────────────────────────────────────────────
  const startMfaSetup = useCallback(async () => {
    setMfaActionLoading(true);
    setMfaError(null);
    try {
      const data = await api.auth.setupMfa();
      setSetupData(data);
      setMfaStep('scan');
    } catch (err: unknown) {
      setMfaError(err instanceof Error ? err.message : 'Failed to start MFA setup');
    } finally {
      setMfaActionLoading(false);
    }
  }, []);

  const handleMfaVerify = useCallback(async () => {
    if (!verifyCode.trim()) return;
    setMfaActionLoading(true);
    setMfaError(null);
    try {
      const result = await api.auth.verifyMfaSetup(verifyCode);
      setBackupCodes(result.backup_codes);
      setMfaStep('backup');
    } catch (err: unknown) {
      setMfaError(err instanceof Error ? err.message : 'Invalid code');
      setVerifyCode('');
    } finally {
      setMfaActionLoading(false);
    }
  }, [verifyCode]);

  useEffect(() => {
    if (verifyCode.length === 6 && /^\d{6}$/.test(verifyCode) && mfaStep === 'verify') {
      handleMfaVerify();
    }
  }, [verifyCode, mfaStep, handleMfaVerify]);

  const completeMfaSetup = useCallback(() => {
    setMfaStatus((prev) => (prev ? { ...prev, mfa_enabled: true, mfa_setup_pending: false } : null));
    setMfaStep('idle');
    setSetupData(null);
    setVerifyCode('');
    setBackupCodes([]);
    setSavedConfirmed(false);
    setShowManualKey(false);
    toast({
      title: 'MFA enabled',
      description: 'Two-factor authentication is now active on your account.',
    });
  }, [toast]);

  const copyBackupCodes = async (codes: string[]) => {
    if (await copyText(codes.join('\n'))) {
      toast({ title: 'Copied', description: 'Backup codes copied to clipboard' });
    } else {
      toast({ title: 'Copy failed', description: 'Download the codes instead, or select and copy them by hand.', variant: 'destructive' });
    }
  };

  const downloadBackupCodes = (codes: string[]) => {
    const text = `nano Backup Codes\n${'='.repeat(30)}\n\nStore these codes in a safe place.\nEach code can only be used once.\n\n${codes
      .map((c, i) => `${i + 1}. ${c}`)
      .join('\n')}\n`;
    const blob = new Blob([text], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'nanosiem-backup-codes.txt';
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleQueryModeChange = async (mode: QueryMode) => {
    setSaving(true);
    setSaveState('saving');
    setSaveErrorText(null);
    try {
      await setQueryMode(mode);
      setSaveState('saved');
      toast({
        title: 'Preference saved',
        description:
          mode === 'standard' ? 'Query mode set to Standard (nPL)' : 'Query mode set to Advanced (SQL)',
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save preference';
      setSaveState('error');
      setSaveErrorText(msg);
      toast({
        title: 'Error',
        description: msg,
        variant: 'destructive',
      });
    } finally {
      setSaving(false);
    }
  };

  const handleLandingChange = async (v: LandingPage) => {
    setSaveState('saving');
    setSaveErrorText(null);
    try {
      await setLandingPage(v);
      setSaveState('saved');
      toast({ title: 'Preference saved', description: `Landing page set to ${landingPageLabels[v]}` });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save preference';
      setSaveState('error');
      setSaveErrorText(msg);
      toast({
        title: 'Error',
        description: msg,
        variant: 'destructive',
      });
    }
  };

  const handleTimeRangeChange = async (v: TimeRangePreset) => {
    setSaveState('saving');
    setSaveErrorText(null);
    try {
      await setDefaultTimeRange(v);
      setSaveState('saved');
      toast({
        title: 'Preference saved',
        description: `Default time range set to ${timeRangeLabels[v]}`,
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Failed to save preference';
      setSaveState('error');
      setSaveErrorText(msg);
      toast({
        title: 'Error',
        description: msg,
        variant: 'destructive',
      });
    }
  };

  if (isLoading) {
    return (
      <div className="flex items-center justify-center py-12">
        <LoadingIcon className="w-8 h-8 text-primary" />
      </div>
    );
  }

  const firstName = user?.name?.split(' ')[0] || 'You';

  return (
    <div className="w-full px-3 sm:px-6 pt-5 pb-6">
      {/* Page header */}
      <PageHeader
        className="mb-6"
        breadcrumb="User settings"
        title={firstName}
        badge={
          user?.email ? (
            <span className="font-mono text-[11px] text-muted-foreground truncate">
              {user.email}
            </span>
          ) : undefined
        }
        description={
          <>
            Personal defaults and account security.
            {canOpenWorkspaceSettings && (
              <>
                {' '}Workspace policy is in
                <RouterLink to="/settings" className="text-primary hover:underline ml-1">
                  Workspace settings
                </RouterLink>
                .
              </>
            )}
          </>
        }
        actions={
          <nav className="hidden lg:flex items-center gap-1 text-[12px] font-medium text-muted-foreground">
            {[
              ['general', 'General'],
              ['query', 'Query mode'],
              ['security', 'Account security'],
            ].map(([id, label]) => (
              <a
                key={id}
                href={`#${id}`}
                className="px-2 py-1 rounded hover:text-foreground hover:bg-foreground/5 transition-colors"
              >
                {label}
              </a>
            ))}
          </nav>
        }
      />

      {/* General + Query Mode */}
      <div className="grid grid-cols-1 lg:grid-cols-[1.05fr_1fr] gap-x-10 gap-y-7 items-start">
        {/* GENERAL */}
        <SectionCard>
          <CardHeader
            id="general"
            title="General"
            desc="Defaults for navigation and search."
          />

          <Row label="Landing page" desc="Page shown when you log in or navigate to /.">
            <Select value={landingPage} onValueChange={(v) => handleLandingChange(v as LandingPage)}>
              <SelectTrigger className="w-[170px] h-8 text-[12px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(landingPageLabels) as LandingPage[]).map((p) => (
                  <SelectItem key={p} value={p}>
                    {landingPageLabels[p]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Row>

          <Row
            label="Default time range"
            desc="Applied when opening Search without a time range in the URL."
          >
            <Select
              value={defaultTimeRange}
              onValueChange={(v) => handleTimeRangeChange(v as TimeRangePreset)}
            >
              <SelectTrigger className="w-[170px] h-8 text-[12px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(timeRangeLabels) as TimeRangePreset[]).map((p) => (
                  <SelectItem key={p} value={p}>
                    {timeRangeLabels[p]}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </Row>

          <Row
            label="Auto-collapse sidebar"
            desc="Collapse navigation when pivt is open."
          >
            <Switch
              checked={smartSidebar}
              onCheckedChange={(checked) => {
                setSmartSidebar(checked);
                localStorage.setItem('nanosiem-smart-sidebar', String(checked));
                window.dispatchEvent(new Event('nanosiem-smart-sidebar-changed'));
                toast({
                  title: 'Preference saved',
                  description: checked
                    ? 'Sidebar will auto-collapse when pivt opens'
                    : 'Sidebar will stay as-is when pivt opens',
                });
              }}
              className="h-4 w-7"
              aria-label="Auto-collapse sidebar"
            />
          </Row>

          <Row
            label="Auto-suggest in search"
            desc={
              <>
                Show completions as you type after pipe commands. When off, press{' '}
                <Kbd className="align-middle">
                  Tab
                </Kbd>{' '}
                to trigger.
              </>
            }
          >
            <Switch
              checked={autoAutocomplete}
              onCheckedChange={(checked) => {
                setAutoAutocomplete(checked);
                localStorage.setItem('nanosiem-auto-autocomplete', String(checked));
                toast({
                  title: 'Preference saved',
                  description: checked
                    ? 'Autocomplete will show as you type'
                    : 'Autocomplete will only show on Tab',
                });
              }}
              className="h-4 w-7"
              aria-label="Auto-suggest in search"
            />
          </Row>

          <Row label="Theme" desc="Choose a theme, or follow your system setting." last={!canRunSetup}>
            <div className="flex w-[200px] flex-col items-end gap-3">
            <Select
              value={theme || 'system'}
              onValueChange={(v) => {
                setTheme(v);
                const root = document.documentElement;
                // Clear EVERY theme class, not a hardcoded light/dark pair — a
                // stranded `matte` next to a newly added `light` leaves both
                // token blocks live, and the later one in index.css wins.
                root.classList.remove(...THEMES);
                if (v === 'system') {
                  const systemTheme = window.matchMedia('(prefers-color-scheme: dark)').matches
                    ? 'dark'
                    : 'light';
                  root.classList.add(systemTheme);
                } else {
                  root.classList.add(v);
                }
                toast({
                  title: 'Theme updated',
                  description: `Theme set to ${v === 'system' ? 'System' : (THEME_LABELS[v as Theme] ?? v)}`,
                });
              }}
            >
              <SelectTrigger className="w-[180px] h-8 text-[12px]" data-testid="user-theme-select">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {/* Driven off THEMES so a new theme appears here automatically —
                    this list having been hardcoded is why Matte Black shipped
                    invisible to the only picker the app actually renders. */}
                {THEMES.map((name) => {
                  const Icon = THEME_ICONS[name];
                  return (
                    <SelectItem key={name} value={name}>
                      <span className="flex items-center gap-2">
                        <Icon className="w-3 h-3" /> {THEME_LABELS[name]}
                      </span>
                    </SelectItem>
                  );
                })}
                <SelectItem value="system">
                  <span className="flex items-center gap-2">
                    <Monitor className="w-3 h-3" /> System
                  </span>
                </SelectItem>
              </SelectContent>
            </Select>
            {/* The swatch row lives here, outside any menu, where its buttons
                are reachable by Tab and arrow keys. The rail footer carries the
                same strip (components/layout/RailThemeSwitcher.tsx, NAN-5858). */}
            <ThemeSwatches />
            </div>
          </Row>

          {canRunSetup && (
            <Row
              label="Getting Started"
              desc="Reopen the setup wizard."
              last
            >
              <Button
                variant="outline"
                size="sm"
                onClick={handleReopenSetup}
                className="h-8 text-[12px] gap-1.5"
              >
                <RotateCcw className="w-3 h-3" />
                Reopen Getting Started
              </Button>
            </Row>
          )}
        </SectionCard>

        {/* QUERY MODE */}
        <SectionCard>
          <CardHeader
            id="query"
            title="Query mode"
            desc="Choose how queries are generated when using pivt."
          />

          <div className="pt-2 space-y-1">
            <QueryModeOption
              active={queryMode === 'standard'}
              onSelect={() => handleQueryModeChange('standard')}
              icon={<Terminal className="w-[14px] h-[14px]" />}
              title="Standard (nPL)"
              badge={
                <span className="text-[11px] text-muted-foreground">
                  Recommended
                </span>
              }
              desc="Readable pipe syntax. Queries can be saved as rules."
              chips={[
                { label: 'Full validation', tone: 'good' },
                { label: 'Detection-ready', tone: 'brand' },
                { label: 'Field suggestions', tone: 'brand' },
              ]}
            />
            <QueryModeOption
              active={queryMode === 'advanced'}
              onSelect={() => handleQueryModeChange('advanced')}
              disabled={!canSql}
              icon={<Database className="w-[14px] h-[14px]" />}
              title="Advanced (SQL)"
              badge={
                !canSql ? (
                  <span className="inline-flex items-center gap-1 text-[11px] text-muted-foreground">
                    <Lock className="w-[10px] h-[10px]" />
                    Locked
                  </span>
                ) : undefined
              }
              desc={
                canSql
                  ? 'Full analytical SQL over nano/spool.'
                  : 'Requires the search:sql permission. Contact your administrator.'
              }
              chips={[
                { label: 'Window functions', tone: 'brand' },
                { label: 'CTEs', tone: 'brand' },
                { label: 'Complex JOINs', tone: 'brand' },
                { label: 'Not for detectors', tone: 'warn' },
              ]}
            />

            {/* Sample query preview */}
            <div className="pt-3">
              <div className="flex items-center gap-2 mb-1.5">
                <SectionLabel as="div">Preview</SectionLabel>
                <span className="text-[11px] text-muted-foreground/70">
                  Same search, your syntax
                </span>
              </div>
              {queryMode === 'standard' ? (
                <code className="block font-mono text-[12px] text-foreground leading-relaxed">
                  <span className="text-muted-foreground">metadata.log_source</span>=
                  <span className="text-foreground">aws_cloudtrail</span> |{' '}
                  <span className="text-primary">stats</span> count(){' '}
                  <span className="text-muted-foreground">by</span> actor.user.name
                </code>
              ) : (
                <code className="block font-mono text-[12px] text-foreground leading-relaxed">
                  <span className="text-primary">SELECT</span> &quot;actor.user.name&quot;,{' '}
                  <span className="text-primary">COUNT(*)</span>{' '}
                  <span className="text-primary">FROM</span> ocsf_events{' '}
                  <span className="text-primary">WHERE</span> &quot;metadata.log_source&quot; ={' '}
                  <span className="text-foreground">&apos;aws_cloudtrail&apos;</span>{' '}
                  <span className="text-primary">GROUP BY</span> &quot;actor.user.name&quot;
                </code>
              )}
            </div>

            {saving && (
              <div className="flex items-center gap-2 text-[11.5px] text-muted-foreground">
                <LoadingIcon className="w-3.5 h-3.5" />
                Saving preference…
              </div>
            )}
          </div>
        </SectionCard>
      </div>

      {/* ACCOUNT SECURITY */}
      {!mfaLoading && (mfaStatus || mfaLoadError) && (
        <div id="security" className="mt-7">
          <SectionCard>
            <CardHeader
              title="Two-factor authentication"
              desc="Sign in with your password and a code from an app on your phone."
            />

            {mfaLoadError && !mfaStatus && (
              <Notice
                role="alert"
                tone="danger"
                className="my-4"
                actions={
                  <Button variant="outline" size="sm" className="h-8 text-[12px]" onClick={fetchMfaStatus}>
                    Retry
                  </Button>
                }
              >
                Could not load two-factor authentication status: {mfaLoadError}
              </Notice>
            )}

            {mfaError && (
              <Notice tone="danger" className="mt-4">
                {mfaError}
              </Notice>
            )}

            {/* Idle: enabled — management actions */}
            {mfaStatus && mfaStep === 'idle' && mfaStatus.mfa_enabled && (
              <div className="py-3">
                <div className="flex items-center gap-3">
                  <StatusText tone="success">Enabled</StatusText>
                  {mfaStatus.mfa_required_globally && (
                    <span className="text-[11px] text-warning">
                      Required by admin
                    </span>
                  )}
                  {!showRegen && !showDisableConfirm && !regenCodes && (
                    <>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px]"
                        onClick={() => setShowRegen(true)}
                      >
                        <KeyRound className="w-3 h-3" />
                        Regenerate backup codes
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px] text-destructive hover:text-destructive"
                        onClick={() => setShowDisableConfirm(true)}
                      >
                        <ShieldOff className="w-3 h-3" />
                        Disable MFA
                      </Button>
                    </>
                  )}
                </div>

                {showRegen && !regenCodes && (
                  <div className="mt-4 space-y-3 border-t border-border/60 pt-4">
                    <p className="text-[12px] text-foreground/85">
                      Enter your password to make new <Term id="backup-codes">backup codes</Term>. Your old codes stop working.
                    </p>
                    <Input
                      type="password"
                      placeholder="Current password"
                      value={regenPassword}
                      onChange={(e) => setRegenPassword(e.target.value)}
                      disabled={regenLoading}
                      className="h-8 max-w-[320px] text-[12px]"
                    />
                    <div className="flex gap-2">
                      <Button
                        size="sm"
                        className="h-8 text-[12px]"
                        disabled={regenLoading || !regenPassword}
                        onClick={async () => {
                          setRegenLoading(true);
                          try {
                            const result = await api.auth.regenerateBackupCodes(regenPassword);
                            setRegenCodes(result.backup_codes);
                            setShowRegen(false);
                            setRegenPassword('');
                          } catch (err) {
                            toast({
                              title: 'Error',
                              description: err instanceof Error ? err.message : 'Failed to regenerate backup codes',
                              variant: 'destructive',
                            });
                          } finally {
                            setRegenLoading(false);
                          }
                        }}
                      >
                        {regenLoading && <LoadingIcon className="w-3 h-3" />}
                        Generate new codes
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px]"
                        onClick={() => {
                          setShowRegen(false);
                          setRegenPassword('');
                        }}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                )}

                {regenCodes && (
                  <div className="mt-4 space-y-4 border-t border-border/60 pt-4">
                    <div className="flex items-start gap-3">
                      <KeyRound className="w-4 h-4 text-warning mt-0.5 shrink-0" />
                      <div>
                        <p className="text-[12.5px] font-medium text-foreground">
                          New backup codes
                        </p>
                        <p className="text-[11.5px] text-muted-foreground mt-1">
                          Your old codes are now invalid. Save these somewhere safe.
                        </p>
                      </div>
                    </div>
                    <div className="grid w-fit grid-cols-2 gap-x-10 gap-y-1.5">
                      {regenCodes.map((code, i) => (
                        <div
                          key={i}
                          className="font-mono text-[12px] text-foreground"
                        >
                          {code}
                        </div>
                      ))}
                    </div>
                    <div className="flex gap-2">
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px]"
                        onClick={() => copyBackupCodes(regenCodes)}
                      >
                        <Copy className="w-3 h-3" />
                        Copy
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px]"
                        onClick={() => downloadBackupCodes(regenCodes)}
                      >
                        <Download className="w-3 h-3" />
                        Download
                      </Button>
                      <Button
                        size="sm"
                        className="h-8 text-[12px]"
                        onClick={() => setRegenCodes(null)}
                      >
                        Done
                      </Button>
                    </div>
                  </div>
                )}

                {showDisableConfirm && (
                  <div className="mt-4 space-y-3 border-t border-border/60 pt-4">
                    <p className="text-[12px] text-foreground/85">
                      Enter your password to turn off <Term id="mfa">MFA</Term>.
                    </p>
                    <Input
                      type="password"
                      placeholder="Current password"
                      value={disablePassword}
                      onChange={(e) => setDisablePassword(e.target.value)}
                      disabled={disabling}
                      className="h-8 max-w-[320px] text-[12px]"
                    />
                    <div className="flex gap-2">
                      <Button
                        variant="destructive"
                        size="sm"
                        className="h-8 text-[12px]"
                        disabled={disabling || !disablePassword}
                        onClick={async () => {
                          setDisabling(true);
                          try {
                            await api.auth.disableMfa(disablePassword);
                            setMfaStatus((prev) => (prev ? { ...prev, mfa_enabled: false } : null));
                            setShowDisableConfirm(false);
                            setDisablePassword('');
                            toast({
                              title: 'MFA disabled',
                              description: 'Two-factor authentication has been removed.',
                            });
                          } catch (err) {
                            toast({
                              title: 'Error',
                              description: err instanceof Error ? err.message : 'Failed to disable MFA',
                              variant: 'destructive',
                            });
                          } finally {
                            setDisabling(false);
                          }
                        }}
                      >
                        {disabling && <LoadingIcon className="w-3 h-3" />}
                        Confirm disable
                      </Button>
                      <Button
                        variant="outline"
                        size="sm"
                        className="h-8 text-[12px]"
                        onClick={() => {
                          setShowDisableConfirm(false);
                          setDisablePassword('');
                        }}
                      >
                        Cancel
                      </Button>
                    </div>
                  </div>
                )}
              </div>
            )}

            {/* Idle: not enabled */}
            {mfaStatus && mfaStep === 'idle' && !mfaStatus.mfa_enabled && (
              <div className="py-3 flex flex-wrap items-center gap-3">
                <StatusText tone="neutral">Not enabled</StatusText>
                {mfaStatus.mfa_required_globally && (
                  <span className="text-[11px] text-warning">
                    Required by admin
                  </span>
                )}
                <Button
                  size="sm"
                  className="h-8 text-[12px]"
                  onClick={startMfaSetup}
                  disabled={mfaActionLoading}
                >
                  {mfaActionLoading ? (
                    <LoadingIcon className="w-3.5 h-3.5" />
                  ) : (
                    <ShieldCheck className="w-3.5 h-3.5" />
                  )}
                  Enable two-factor authentication
                </Button>
              </div>
            )}

            {/* Step 1: Scan QR */}
            {mfaStep === 'scan' && setupData && (
              <div className="py-4 space-y-4">
                <div className="flex flex-col items-start">
                  <div className="text-[12.5px] font-medium text-foreground">
                    Scan this QR code with your authenticator app
                  </div>
                  <div className="text-[11.5px] text-muted-foreground mt-0.5">
                    (Google Authenticator, Authy, 1Password, etc.)
                  </div>

                  {setupData.qr_code_base64 ? (
                    <div className="mt-5 p-4 rounded-md border border-border bg-white">
                      <img
                        src={`data:image/png;base64,${setupData.qr_code_base64}`}
                        alt="TOTP QR Code"
                        className="w-[180px] h-[180px]"
                      />
                    </div>
                  ) : (
                    <div role="status" className="mt-3 text-[12px] text-muted-foreground">
                      QR code image is unavailable. Enter the secret key below manually in your authenticator app.
                    </div>
                  )}

                  {setupData.qr_code_base64 && (
                    <button
                      type="button"
                      onClick={() => setShowManualKey((s) => !s)}
                      className="mt-4 inline-flex items-center gap-1.5 text-[12px] text-foreground/85 hover:text-foreground"
                    >
                      <ChevronRight
                        className={cn(
                          'w-3 h-3 transition-transform',
                          showManualKey && 'rotate-90',
                        )}
                      />
                      Can't scan? Enter key manually
                    </button>
                  )}

                  {(showManualKey || !setupData.qr_code_base64) && (
                    <div className="mt-3 w-full max-w-[420px] rounded-md border border-border px-3 py-2 flex items-center gap-2">
                      <SectionLabel as="div">Secret</SectionLabel>
                      <code className="font-mono text-[12px] text-foreground flex-1 truncate select-all" data-testid="mfa-secret">
                        {setupData.secret}
                      </code>
                    </div>
                  )}
                </div>

                <div className="flex gap-3">
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-8 text-[12px]"
                    onClick={() => {
                      setMfaStep('idle');
                      setSetupData(null);
                      setShowManualKey(false);
                    }}
                  >
                    Cancel
                  </Button>
                  <Button
                    size="sm"
                    className="h-8 text-[12px]"
                    onClick={() => setMfaStep('verify')}
                  >
                    Continue
                    <ArrowRight className="w-3.5 h-3.5 ml-2" />
                  </Button>
                </div>
              </div>
            )}

            {/* Step 2: Verify */}
            {mfaStep === 'verify' && (
              <div className="py-4 space-y-4">
                <p className="text-[12px] text-foreground/85">
                  Enter the 6-digit code from your authenticator app to verify setup.
                </p>
                <div className="relative max-w-[240px]">
                  <KeyRound className="absolute left-3 top-1/2 -translate-y-1/2 w-3.5 h-3.5 text-muted-foreground" />
                  <Input
                    ref={verifyInputRef}
                    type="text"
                    inputMode="numeric"
                    autoComplete="one-time-code"
                    placeholder="000000"
                    value={verifyCode}
                    onChange={(e) => setVerifyCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                    disabled={mfaActionLoading}
                    className="pl-9 h-8 text-[13px] font-mono"
                    maxLength={6}
                  />
                </div>
                <div className="flex gap-3">
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-8 text-[12px]"
                    onClick={() => setMfaStep('scan')}
                  >
                    <ArrowLeft className="w-3.5 h-3.5" />
                    Back
                  </Button>
                  <Button
                    size="sm"
                    className="h-8 text-[12px]"
                    onClick={handleMfaVerify}
                    disabled={mfaActionLoading || verifyCode.length < 6}
                  >
                    {mfaActionLoading ? (
                      <LoadingIcon className="w-3.5 h-3.5" />
                    ) : (
                      <ShieldCheck className="w-3.5 h-3.5" />
                    )}
                    Verify
                  </Button>
                </div>
              </div>
            )}

            {/* Step 3: Backup */}
            {mfaStep === 'backup' && (
              <div className="py-4 space-y-4">
                <div className="flex items-start gap-3">
                  <KeyRound className="w-4 h-4 text-warning mt-0.5 shrink-0" />
                  <div>
                    <p className="text-[12.5px] font-medium text-foreground">
                      Save your backup codes
                    </p>
                    <p className="text-[11.5px] text-muted-foreground mt-1">
                      One-time codes to sign in if you lose your authenticator app.
                    </p>
                  </div>
                </div>
                <div className="grid w-fit grid-cols-2 gap-x-10 gap-y-1.5">
                  {backupCodes.map((code, i) => (
                    <div
                      key={i}
                      className="font-mono text-[12px] text-foreground"
                    >
                      {code}
                    </div>
                  ))}
                </div>
                <div className="flex gap-2">
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-8 text-[12px]"
                    onClick={() => copyBackupCodes(backupCodes)}
                  >
                    <Copy className="w-3 h-3" />
                    Copy
                  </Button>
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-8 text-[12px]"
                    onClick={() => downloadBackupCodes(backupCodes)}
                  >
                    <Download className="w-3 h-3" />
                    Download
                  </Button>
                </div>
                <label className="flex items-start gap-3 cursor-pointer">
                  <Checkbox
                    checked={savedConfirmed}
                    onCheckedChange={(checked) => setSavedConfirmed(checked === true)}
                    className="mt-1 h-3.5 w-3.5"
                  />
                  <span className="text-[12px] text-foreground/85">
                    I have saved these backup codes in a secure location
                  </span>
                </label>
                <Button
                  size="sm"
                  className="h-8 text-[12px]"
                  onClick={completeMfaSetup}
                  disabled={!savedConfirmed}
                >
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  Done
                </Button>
              </div>
            )}
          </SectionCard>
        </div>
      )}

      {/* OPS MODE (easter egg) */}
      {opsMode && (
        <div id="ops" className="mt-7">
          <SectionCard>
            <div className="pb-2 border-b border-border flex items-center gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <h2 className="text-[12.5px] font-semibold text-foreground">
                    Developer preferences
                  </h2>
                  <span className="font-mono text-[11px] text-muted-foreground">
                    ↑↑↓↓←→←→ba
                  </span>
                </div>
                <div className="text-[12px] text-foreground/85 mt-0.5">
                  Ops mode unlocked. You found it. These knobs aren't shipped. They're just for the curious.
                </div>
              </div>
              <span className="flex-1" />
              <button
                onClick={() => {
                  setOpsMode(false);
                  setOpsLines([]);
                }}
                className="h-7 px-2.5 rounded-md text-[11.5px] text-muted-foreground hover:text-foreground hover:bg-foreground/5 inline-flex items-center gap-1.5"
              >
                <X className="w-3 h-3" />
                Hide
              </button>
            </div>

            <div className="mt-4 rounded-md border border-border px-3 py-2.5 font-mono text-[11.5px] leading-[1.7] min-h-[88px]">
              {opsLines.map((l, i) => (
                <div key={i} className={l.cls}>
                  {l.t}
                </div>
              ))}
              <span className="inline-block w-[7px] h-[12px] bg-primary align-[-1px] ml-px" />
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-x-10 gap-y-4 mt-4">
              <div>
                <div className="font-mono text-[12px] text-foreground">query.profiler</div>
                <div className="flex items-center justify-between mt-2 gap-2">
                  <div className="text-[12px] text-foreground/85 leading-snug">
                    Show row-scan, time, and bloom hits inline next to each query.
                  </div>
                  <Switch
                    checked={profiler}
                    onCheckedChange={setProfiler}
                    className="h-4 w-7"
                    aria-label="Profiler"
                  />
                </div>
              </div>
              <div>
                <div className="font-mono text-[12px] text-foreground">kbd.vim</div>
                <div className="flex items-center justify-between mt-2 gap-2">
                  <div className="text-[12px] text-foreground/85 leading-snug">
                    Vim keybindings in the query editor and code views.
                  </div>
                  <Switch
                    checked={vimKeys}
                    onCheckedChange={setVimKeys}
                    className="h-4 w-7"
                    aria-label="Vim mode"
                  />
                </div>
              </div>
              <div>
                <div className="font-mono text-[12px] text-foreground">ui.density</div>
                <div className="flex items-center justify-between mt-2 gap-2">
                  <div className="text-[12px] text-foreground/85 leading-snug">
                    Row height across tables.
                  </div>
                  <Select value={density} onValueChange={(v) => setDensity(v as typeof density)}>
                    <SelectTrigger className="w-[120px] h-8 text-[12px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectItem value="comfy">
                        Comfy
                      </SelectItem>
                      <SelectItem value="compact">
                        Compact
                      </SelectItem>
                      <SelectItem value="dense">
                        Dense
                      </SelectItem>
                    </SelectContent>
                  </Select>
                </div>
              </div>
            </div>
          </SectionCard>
        </div>
      )}

      {/* Footer save bar */}
      <div className="mt-6 flex items-center gap-3 text-[11px] text-muted-foreground">
        <StatusText
          tone={saveState === 'error' ? 'danger' : saveState === 'saving' ? 'info' : 'success'}
          className="font-normal text-muted-foreground"
        >
          {saveState === 'saving'
            ? 'Saving changes…'
            : saveState === 'error'
              ? `Save failed${saveErrorText ? `: ${saveErrorText}` : ''}`
              : saveState === 'saved'
                ? 'Changes saved'
                : 'Autosave on'}
        </StatusText>
        <span className="flex-1" />
        {opsHinted && !opsMode && (
          <span className="text-muted-foreground/60 italic">try ↑↑↓↓…</span>
        )}
        {canOpenWorkspaceSettings && (
          <RouterLink
            to="/settings"
            className="text-muted-foreground hover:text-foreground inline-flex items-center gap-1"
          >
            Workspace settings →
          </RouterLink>
        )}
      </div>

    </div>
  );
}
