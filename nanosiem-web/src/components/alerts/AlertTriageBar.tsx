// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-967: Alert detail page (`/alerts/:id`) had no triage CTAs — analysts
// had to bounce back to the /alerts list to act on an alert they were
// already looking at. This component bundles the Acknowledge / Assign /
// Close button row + their dialogs into a self-contained surface that
// AlertDetail.tsx can drop in beneath AlertHero. Mirrors the per-row
// pattern from /alerts (Alerts.tsx).
//
// NAN-1066: open-core surface only — enterprise tenants triage via Cases,
// so the whole bar is hidden when `capabilities.cases` is true.
//
// Escalate-to-case is intentionally NOT included — the backend endpoint
// `/api/alerts/{id}/escalate-to-case` doesn't exist yet. Tracked
// separately as a follow-up.

import { useCallback, useState } from 'react';
import { Check, CircleCheck, UserPlus } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';

import { api } from '@/lib/api';
import { useAlertAssignees } from '@/hooks/use-alert-assignees';
import { assigneePickerPlaceholder, pickableAssignee } from '@/lib/alert-assignee';
import { useAuth } from '@/contexts/AuthContext';
import { useCapabilities } from '@/hooks/use-capabilities';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { Label } from '@/components/ui/label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '@/components/ui/dialog';
import { Term } from '@/components/ui/term';

type Disposition = 'true_positive' | 'false_positive' | 'benign';

interface AlertTriageBarProps {
  alertId: string;
  ruleName?: string;
  status: 'new' | 'open' | 'acknowledged' | 'closed';
  /** Optional: pre-fill the assignee picker (e.g. with the current owner). */
  currentAssignee?: string | null;
  /** Called after a successful mutation so the page can refetch + reflect. */
  onActionComplete?: () => void;
  /**
   * NAN-1547: bypass the NAN-1066 Cases-suppression. Observability monitor
   * alerts (metric_monitor/slo/synthetic) never enter the Cases workflow, so
   * their ack/close/assign lifecycle must stay available even on cases-enabled
   * tenants. Detection alerts leave this false (Cases is their triage path).
   */
  bypassCasesSuppression?: boolean;
}

export function AlertTriageBar({
  alertId,
  ruleName,
  status,
  currentAssignee,
  onActionComplete,
  bypassCasesSuppression = false,
}: AlertTriageBarProps) {
  const { hasPermission } = useAuth();
  const { capabilities } = useCapabilities();
  const { toast } = useToast();

  const canAck = hasPermission('alerts:acknowledge');
  const canClose = hasPermission('alerts:close');
  const canAssign = hasPermission('alerts:assign');

  const [busy, setBusy] = useState(false);
  const [closeOpen, setCloseOpen] = useState(false);
  const [closeDisposition, setCloseDisposition] = useState<Disposition>('true_positive');
  const [assignOpen, setAssignOpen] = useState(false);
  const [assignTo, setAssignTo] = useState<string>('');
  // The picker's users come from /api/alerts/assignees (alerts:assign is
  // enough; /api/users needs users:view and left the picker stuck on
  // "Loading users…" for analysts without it).
  const assignees = useAlertAssignees(assignOpen);
  const users = assignees.users;
  const picked = pickableAssignee(users, assignTo);

  const isOpen = status === 'open' || status === 'new';
  const isClosed = status === 'closed';

  const acknowledge = useCallback(async () => {
    setBusy(true);
    try {
      await api.acknowledgeAlert(alertId);
      toast({ title: 'Acknowledged' });
      onActionComplete?.();
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error('Failed to acknowledge alert', err);
      toast({
        title: 'Could not acknowledge',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setBusy(false);
    }
  }, [alertId, onActionComplete, toast]);

  const submitClose = useCallback(async () => {
    setBusy(true);
    setCloseOpen(false);
    try {
      await api.closeAlert(alertId, { disposition: closeDisposition });
      toast({ title: 'Closed' });
      onActionComplete?.();
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error('Failed to close alert', err);
      toast({
        title: 'Could not close',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setBusy(false);
    }
  }, [alertId, closeDisposition, onActionComplete, toast]);

  const submitAssign = useCallback(async () => {
    if (!picked) {
      setAssignOpen(false);
      return;
    }
    const assignee = users.find((u) => u.id === picked);
    const displayName = assignee?.display_name ?? 'the analyst';
    setBusy(true);
    setAssignOpen(false);
    try {
      await api.assignAlert(alertId, picked);
      toast({ title: `Assigned to ${displayName}` });
      onActionComplete?.();
    } catch (err) {
      // eslint-disable-next-line no-console
      console.error('Failed to assign alert', err);
      toast({
        title: 'Could not assign',
        description: err instanceof Error ? err.message : 'Unknown error',
        variant: 'destructive',
      });
    } finally {
      setBusy(false);
    }
  }, [alertId, picked, onActionComplete, toast, users]);

  // NAN-1066: enterprise tenants have Cases; the single-alert lifecycle
  // (ack/close/assign) is the open-core triage workflow only — EXCEPT for
  // observability monitor alerts (NAN-1547), which never enter Cases and so
  // keep their direct lifecycle regardless of the cases capability.
  if (capabilities.cases && !bypassCasesSuppression) {
    return null;
  }

  // If everything is gated off / alert closed, render nothing — keeps
  // the page tidy when an analyst is just reviewing a closed alert.
  if (isClosed || (!canAck && !canClose && !canAssign)) {
    return null;
  }

  return (
    <>
      <div className="flex items-center gap-2 mt-2">
        {isOpen && canAck && (
          <button
            type="button"
            onClick={acknowledge}
            disabled={busy}
            className="h-7 px-2.5 rounded-md border border-border bg-card text-[11.5px] text-foreground hover:bg-foreground/5 inline-flex items-center gap-1.5 disabled:opacity-50"
            title="Acknowledge alert"
          >
            {busy ? <LoadingIcon className="h-3 w-3" /> : <Check className="h-3 w-3" />}
            Acknowledge
          </button>
        )}
        {canAssign && (
          <button
            type="button"
            onClick={() => {
              setAssignTo('');
              setAssignOpen(true);
            }}
            disabled={busy}
            className="h-7 px-2.5 rounded-md border border-border bg-card text-[11.5px] text-foreground hover:bg-foreground/5 inline-flex items-center gap-1.5 disabled:opacity-50"
            title="Assign to an analyst"
          >
            <UserPlus className="h-3 w-3" />
            Assign{currentAssignee ? `: ${currentAssignee}` : '…'}
          </button>
        )}
        {canClose && (
          <button
            type="button"
            onClick={() => setCloseOpen(true)}
            disabled={busy}
            className="h-7 px-2.5 rounded-md border border-border bg-card text-[11.5px] text-foreground hover:bg-foreground/5 inline-flex items-center gap-1.5 disabled:opacity-50"
            title="Close with a disposition"
          >
            <CircleCheck className="h-3 w-3" />
            Close…
          </button>
        )}
      </div>

      {/* Close dialog — mirrors the dialog in /alerts (Alerts.tsx). */}
      <Dialog open={closeOpen} onOpenChange={setCloseOpen}>
        <DialogContent className="sm:max-w-[420px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">Close alert</DialogTitle>
            <DialogDescription className="text-[11.5px]">
              {ruleName ? (
                <span className="font-mono">{ruleName}</span>
              ) : (
                'Pick a disposition. The alert lifecycle records who closed it and how.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="alert-close-disposition" className="text-[11.5px]">
              <Term id="disposition">Disposition</Term>
            </Label>
            <Select
              value={closeDisposition}
              onValueChange={(v) => setCloseDisposition(v as Disposition)}
            >
              <SelectTrigger id="alert-close-disposition" className="h-8 text-[11.5px]">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="true_positive" className="text-[11.5px]">True positive</SelectItem>
                <SelectItem value="false_positive" className="text-[11.5px]">False positive</SelectItem>
                <SelectItem value="benign" className="text-[11.5px]">Benign</SelectItem>
              </SelectContent>
            </Select>
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setCloseOpen(false)}
              className="h-8 text-[11.5px]"
            >
              Cancel
            </Button>
            <Button
              size="sm"
              onClick={submitClose}
              className="h-8 text-[11.5px]"
              disabled={busy}
            >
              Close alert
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Assign dialog — picks from active users. */}
      <Dialog open={assignOpen} onOpenChange={setAssignOpen}>
        <DialogContent className="sm:max-w-[400px]">
          <DialogHeader>
            <DialogTitle className="text-[14px]">Assign alert</DialogTitle>
            <DialogDescription className="text-[11.5px]">
              {ruleName ? (
                <span className="font-mono">{ruleName}</span>
              ) : (
                'Pick the analyst who owns this alert.'
              )}
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2 py-2">
            <Label htmlFor="alert-assign-to" className="text-[11.5px]">
              Assignee
            </Label>
            <Select
              value={picked}
              onValueChange={setAssignTo}
              disabled={assignees.loading || users.length === 0}
            >
              <SelectTrigger id="alert-assign-to" className="h-8 text-[11.5px]">
                <SelectValue
                  placeholder={assigneePickerPlaceholder({
                    loading: assignees.loading,
                    error: assignees.error != null,
                    count: users.length,
                  })}
                />
              </SelectTrigger>
              <SelectContent>
                {users.map((u) => (
                  <SelectItem key={u.id} value={u.id} className="text-[11.5px]">
                    {u.display_name}
                    <span className="ml-2 text-muted-foreground font-mono text-[10.5px]">
                      {u.username}
                    </span>
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            {assignees.error && (
              <div
                role="alert"
                data-testid="assign-users-error"
                className="flex items-center gap-2 text-[11px] text-destructive"
              >
                <span>Could not load users: {assignees.error}</span>
                <button
                  type="button"
                  onClick={assignees.retry}
                  className="font-mono text-[10.5px] underline underline-offset-2 hover:text-foreground"
                >
                  Retry
                </button>
              </div>
            )}
          </div>
          <DialogFooter>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setAssignOpen(false)}
              className="h-8 text-[11.5px]"
            >
              Cancel
            </Button>
            <Button
              size="sm"
              onClick={submitAssign}
              className="h-8 text-[11.5px]"
              disabled={busy || !picked}
            >
              Assign
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
