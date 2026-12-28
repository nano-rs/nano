// SPDX-License-Identifier: AGPL-3.0-or-later

// AssociateCaseButton — opt-in "Add to case" affordance for one or more alerts.
//
// Cases is an enterprise capability — the component self-gates on
// `capabilities.cases` and renders nothing on open builds. It also requires
// `cases:edit` and `alerts:view` so analysts without permission never hit a 403.

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Search as SearchIcon } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { api, type CaseSummary } from '@/lib/api';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { InputGroup } from '@/components/ui/input-group';

interface AssociateCaseButtonProps {
  /** Single alert ID to attach (backwards-compatible with existing callers). */
  alertId?: string;
  /** Multiple alert IDs to attach in one pick (bulk selection bar). */
  alertIds?: string[];
  /** Visual style for the trigger button. */
  variant?: 'default' | 'outline' | 'link';
  /** Custom button label (defaults to "Add to case"). */
  label?: string;
  className?: string;
  disabled?: boolean;
  /** Called after a successful association so the page can refetch. */
  onAssociated?: (caseInfo?: { id: string; caseNumber: number }) => void;
}

const SEV_TONE: Record<CaseSummary['severity'], string> = {
  critical: 'text-destructive',
  high: 'text-warning',
  medium: 'text-muted-foreground',
  low: 'text-muted-foreground',
  informational: 'text-muted-foreground',
};

/** Cases an alert can be attached to: not yet closed or resolved. */
const ATTACHABLE_STATUSES: CaseSummary['status'][] = ['open', 'in_progress', 'pending'];
const CASE_PICKER_LIMIT = 100;

export function AssociateCaseButton({
  alertId,
  alertIds,
  variant = 'outline',
  label = 'Add to case',
  className,
  disabled = false,
  onAssociated,
}: AssociateCaseButtonProps) {
  const { capabilities } = useCapabilities();
  const { hasPermission } = useAuth();
  const { toast } = useToast();
  const allowed = capabilities.cases && hasPermission('cases:edit') && hasPermission('alerts:view');

  const targetIds = useMemo(() => {
    if (alertIds && alertIds.length > 0) return alertIds;
    return alertId ? [alertId] : [];
  }, [alertId, alertIds]);

  const [open, setOpen] = useState(false);
  const [cases, setCases] = useState<CaseSummary[] | null>(null);
  const [loading, setLoading] = useState(false);
  const [query, setQuery] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);

  // Drops a slow response for a superseded search.
  const loadSeq = useRef(0);
  const loadCases = useCallback(
    async (search: string) => {
      const seq = ++loadSeq.current;
      setLoading(true);
      try {
        const res = await api.listCases({
          status: ATTACHABLE_STATUSES,
          search: search || undefined,
          sort: 'newest',
          limit: CASE_PICKER_LIMIT,
        });
        if (seq !== loadSeq.current) return;
        setCases(
          (res?.cases ?? []).map((c) => ({
            id: c.id,
            case_number: c.case_number,
            title: c.title,
            severity: c.severity,
            status: c.status,
            alert_count: c.alert_count,
            created_at: c.created_at,
          })),
        );
      } catch {
        if (seq !== loadSeq.current) return;
        setCases([]);
        toast({ title: 'Could not load cases', variant: 'destructive' });
      } finally {
        if (seq === loadSeq.current) setLoading(false);
      }
    },
    [toast],
  );

  useEffect(() => {
    if (!open) return;
    const t = setTimeout(() => void loadCases(query.trim()), query ? 300 : 0);
    return () => clearTimeout(t);
  }, [open, query, loadCases]);

  const onOpenChange = (next: boolean) => {
    setOpen(next);
    if (!next) setQuery('');
  };

  const associate = useCallback(
    async (c: CaseSummary) => {
      if (targetIds.length === 0) return;
      setBusyId(c.id);
      let ok = 0;
      let failed = 0;
      for (const id of targetIds) {
        try {
          await api.addAlertToCase(c.id, { alert_id: id });
          ok += 1;
        } catch {
          failed += 1;
        }
      }
      if (failed > 0 && ok === 0) {
        toast({ title: 'Could not add to case', variant: 'destructive' });
      } else if (failed > 0) {
        toast({
          title: `Added ${ok} of ${targetIds.length} alerts to CASE-${c.case_number}`,
          description: `${failed} could not be linked.`,
          variant: 'destructive',
        });
        setOpen(false);
        onAssociated?.({ id: c.id, caseNumber: c.case_number });
      } else {
        toast({
          title:
            targetIds.length === 1
              ? `Added to CASE-${c.case_number}`
              : `Added ${ok} alerts to CASE-${c.case_number}`,
        });
        setOpen(false);
        onAssociated?.({ id: c.id, caseNumber: c.case_number });
      }
      setBusyId(null);
    },
    [targetIds, onAssociated, toast],
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    const list = cases ?? [];
    if (!q) return list;
    return list.filter(
      (c) =>
        c.title.toLowerCase().includes(q) ||
        String(c.case_number).includes(q) ||
        `case-${c.case_number}`.includes(q),
    );
  }, [cases, query]);

  if (!allowed || targetIds.length === 0) return null;

  const triggerClass =
    variant === 'default'
      ? 'h-8 px-3 rounded-md bg-primary text-primary-foreground text-[13px] font-medium hover:bg-primary/90 inline-flex items-center justify-center disabled:opacity-50'
      : variant === 'link'
        ? 'min-h-7 p-0 border-0 bg-transparent text-[12.5px] text-primary hover:underline inline-flex items-center disabled:opacity-50'
        : 'h-8 px-3 rounded-md border border-border bg-transparent text-[13px] text-foreground hover:bg-accent inline-flex items-center justify-center disabled:opacity-50';

  return (
    <>
      <button
        type="button"
        data-testid="add-to-case"
        disabled={disabled}
        onClick={() => onOpenChange(true)}
        className={cn(triggerClass, className)}
      >
        {label}
      </button>

      <Dialog open={open} onOpenChange={onOpenChange}>
        <DialogContent className="sm:max-w-[460px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">
              {targetIds.length === 1
                ? 'Add alert to case'
                : `Add ${targetIds.length} alerts to case`}
            </DialogTitle>
            <DialogDescription className="text-[12px]">
              Links the selected alert{targetIds.length === 1 ? '' : 's'} to an existing case without running auto-investigation.
            </DialogDescription>
          </DialogHeader>

          <InputGroup icon={SearchIcon} className="mt-1">
            <input
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              placeholder="Search cases..."
              className="h-8 w-full pr-3 rounded-md border border-border bg-transparent text-[12px] text-foreground placeholder:text-muted-foreground focus:outline-none focus:border-primary/60"
            />
          </InputGroup>

          <div className="mt-2 max-h-[320px] overflow-y-auto rounded-md border border-border divide-y divide-border/60">
            {loading ? (
              <div className="py-8 flex items-center justify-center">
                <LoadingIcon variant="join" className="w-4 h-4 text-muted-foreground" />
              </div>
            ) : filtered.length === 0 ? (
              <div className="py-8 text-center text-[12px] text-muted-foreground">
                {(cases ?? []).length === 0 ? 'No open cases.' : 'No cases match your search.'}
              </div>
            ) : (
              filtered.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  data-testid="add-to-case-row"
                  data-case-id={c.id}
                  disabled={busyId != null}
                  onClick={() => associate(c)}
                  className="w-full text-left px-3 py-2 flex items-center gap-2.5 hover:bg-muted/50 disabled:opacity-50"
                >
                  <span className="font-mono text-[11px] text-muted-foreground tabular-nums shrink-0">
                    CASE-{c.case_number}
                  </span>
                  <span className="text-[12px] text-foreground truncate flex-1">{c.title}</span>
                  <span className={cn('text-[11px] capitalize shrink-0', SEV_TONE[c.severity])}>
                    {c.severity}
                  </span>
                  {busyId === c.id && (
                    <LoadingIcon variant="join" className="w-3.5 h-3.5 text-muted-foreground shrink-0" />
                  )}
                </button>
              ))
            )}
          </div>

          <div className="mt-1 flex justify-end">
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setOpen(false)}
              className="h-8 text-[12px]"
            >
              Cancel
            </Button>
          </div>
        </DialogContent>
      </Dialog>
    </>
  );
}

export default AssociateCaseButton;
