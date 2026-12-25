// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-6112: "In progress" on Log Sources. Add Feed setups the user left
 * before a draft source existed (a draft shows in the table itself, with
 * "Finish setup"). Admins (log_sources:delete) also see everyone else's
 * unfinished setups and can discard them; they cannot open or read them.
 */
import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { Button } from '@/components/ui/button';
import { ConfirmDialog } from '@/components/ui/confirm-dialog';
import { SectionLabel } from '@/components/ui/section-label';
import { useAuth } from '@/contexts/AuthContext';
import { useToast } from '@/hooks/use-toast';
import { STAGE_LABEL, isResumable } from '@/lib/add-feed-session';
import { ADD_FEED_SESSIONS_QUERY_KEY, type AddFeedSessionSummary } from '@/lib/api/add-feed-sessions';
import { formatRelativeCompact } from '@/lib/date-utils';
import { addFeedSessionsApi } from './use-add-feed-autosave';
import { addFeedSessionAbilities, resumeHref, useMyAddFeedSessions } from './add-feed-session-links';

export function InProgressSetups() {
  const { hasPermission, user } = useAuth();
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const sessions = addFeedSessionsApi();
  const mine = useMyAddFeedSessions();
  const canManageAll = !!mine.data?.can_manage_all && hasPermission('log_sources:delete');
  const everyone = useQuery({
    queryKey: [...ADD_FEED_SESSIONS_QUERY_KEY, 'all'],
    queryFn: () => sessions!.list({ scope: 'all' }),
    enabled: !!sessions && canManageAll,
    staleTime: 30_000,
    retry: 1,
  });
  const { canFinishEarly, canDiscardOwn } = addFeedSessionAbilities(hasPermission);
  const [toDiscard, setToDiscard] = useState<AddFeedSessionSummary | null>(null);
  const [discarding, setDiscarding] = useState(false);

  const own = (mine.data?.sessions ?? []).filter((s) => !s.log_source_id);
  const others = canManageAll
    ? (everyone.data?.sessions ?? []).filter((s) => s.user_id !== user?.id && isResumable(s))
    : [];
  if (!sessions || (own.length === 0 && others.length === 0)) return null;

  const discard = async () => {
    const target = toDiscard;
    if (!target) return;
    setDiscarding(true);
    try {
      await sessions.discard(target.id);
      toast({ title: 'Setup discarded' });
    } catch (err) {
      toast({ title: 'Could not discard the setup', description: err instanceof Error ? err.message : 'Try again.', variant: 'destructive' });
    } finally {
      setDiscarding(false);
      setToDiscard(null);
      void queryClient.invalidateQueries({ queryKey: ADD_FEED_SESSIONS_QUERY_KEY });
    }
  };

  return (
    <div className="border-b border-border px-4 py-3" data-testid="in-progress-setups">
      <SectionLabel as="div" className="mb-1.5">In progress</SectionLabel>
      <ul className="divide-y divide-border rounded-md border border-border">
        {own.map((s) => (
          <li key={s.id} className="flex items-center gap-3 px-3 h-7 text-[12px]" data-testid="in-progress-own">
            <span className="font-mono text-foreground truncate min-w-0 flex-1">{s.title || 'Untitled source'}</span>
            <span className="text-[10.5px] text-muted-foreground whitespace-nowrap">Stopped on {STAGE_LABEL[s.step] ?? s.step}</span>
            <span className="text-[10.5px] font-mono text-muted-foreground whitespace-nowrap">{formatRelativeCompact(s.updated_at)}</span>
            {canFinishEarly && (
              <Link to={resumeHref(s)} className="text-[11.5px] text-primary hover:underline whitespace-nowrap">
                Finish setup →
              </Link>
            )}
            {canDiscardOwn && (
              <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setToDiscard(s)}>
                Discard
              </Button>
            )}
          </li>
        ))}
        {others.map((s) => (
          <li key={s.id} className="flex items-center gap-3 px-3 h-7 text-[12px]" data-testid="in-progress-other">
            <span className="font-mono text-foreground truncate min-w-0 flex-1">{s.log_source_name || s.title || 'Untitled source'}</span>
            <span className="text-[10.5px] text-muted-foreground whitespace-nowrap">{s.user_name ?? 'Another user'}</span>
            <span className="text-[10.5px] text-muted-foreground whitespace-nowrap">Stopped on {STAGE_LABEL[s.step] ?? s.step}</span>
            <span className="text-[10.5px] font-mono text-muted-foreground whitespace-nowrap">{formatRelativeCompact(s.updated_at)}</span>
            <Button variant="ghost" size="sm" className="h-6 px-2 text-[11px]" onClick={() => setToDiscard(s)}>
              Discard
            </Button>
          </li>
        ))}
      </ul>
      <ConfirmDialog
        open={toDiscard !== null}
        onOpenChange={(open) => {
          if (!open && !discarding) setToDiscard(null);
        }}
        title="Discard this setup?"
        description={
          toDiscard && toDiscard.user_id !== user?.id
            ? `This deletes the progress ${toDiscard.user_name ?? 'another user'} saved. Any draft source they made stays in Log Sources.`
            : 'This deletes the progress you saved. Any draft source stays in Log Sources.'
        }
        confirmLabel="Discard"
        variant="warning"
        loading={discarding}
        onConfirm={() => void discard()}
      />
    </div>
  );
}
