// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Search Jobs modal (NAN-373 Phase 3)
 *
 * Compact modal to monitor running + recent async search jobs, replacing
 * the Jobs tab from the old Search Hub. Opened from the "…" overflow in
 * the QueryBlock footer. Polls every 3s while there's an active job, 15s
 * otherwise.
 */
import { useRef, type SVGProps } from 'react';
import { useQuery } from '@tanstack/react-query';
import { X, CircleCheck, XCircle, Clock, Play } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api } from '@/lib/api';
import type { SearchJobSummary } from '@/lib/api';
import { Button } from '@/components/ui/button';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog';
import { useReturnFocus } from '@/hooks/use-return-focus';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';
import { Kbd } from '@/components/ui/kbd';

interface SearchJobsModalProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onLoadJob?: (jobId: string) => void;
  onCancelJob?: (jobId: string) => void;
}

function TailLoadingIcon(props: SVGProps<SVGSVGElement>) {
  return <LoadingIcon variant="tail" {...props} />;
}

const STATUS_META: Record<
  string,
  { label: string; icon: React.ComponentType<SVGProps<SVGSVGElement>>; color: string }
> = {
  queued: { label: 'Queued', icon: Clock, color: 'text-warning' },
  running: { label: 'Running', icon: TailLoadingIcon, color: 'text-primary' },
  completed: { label: 'Done', icon: CircleCheck, color: 'text-success' },
  failed: { label: 'Failed', icon: XCircle, color: 'text-destructive' },
  cancelled: { label: 'Cancelled', icon: X, color: 'text-muted-foreground' },
};

function formatElapsed(ms: number): string {
  if (ms < 1000) return `${ms}ms`;
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return `${seconds}s`;
  const mins = Math.floor(seconds / 60);
  return `${mins}m ${seconds % 60}s`;
}

function JobRow({
  job,
  onLoadJob,
  onCancelJob,
}: {
  job: SearchJobSummary;
  onLoadJob?: (jobId: string) => void;
  onCancelJob?: (jobId: string) => void;
}) {
  const meta = STATUS_META[job.status] ?? STATUS_META.queued;
  const Icon = meta.icon;
  const isActive = job.status === 'queued' || job.status === 'running';

  return (
    <div className="group px-3 py-2 rounded-sm border border-transparent hover:border-border hover:bg-foreground/[0.03] transition-colors">
      <div className="flex items-center gap-2 mb-1">
        <Icon className={cn('w-[12px] h-[12px] shrink-0', meta.color)} />
        <span className={cn('font-mono text-[10.5px] uppercase tracking-[0.1em] font-semibold', meta.color)}>
          {meta.label}
        </span>
        {job.queue_position !== undefined && job.status === 'queued' && (
          <span className="font-mono text-[10px] text-muted-foreground">
            position {job.queue_position}
          </span>
        )}
        {/* NAN-4915: durable background job detail */}
        {job.durable && (
          <span className="font-mono text-[10px] text-muted-foreground tabular-nums">
            {job.durable.origin === 'escalated' ? 'handed off' : 'background'}
            {job.durable.attempt > 1 && <> · attempt {job.durable.attempt}</>}
            {job.durable.row_count != null && <> · {job.durable.row_count.toLocaleString()} rows{job.durable.result_truncated ? '+' : ''}</>}
          </span>
        )}
        <span className="ml-auto font-mono text-[10px] text-muted-foreground tabular-nums">
          {formatElapsed(job.elapsed_ms)}
        </span>
      </div>
      <div className="font-mono text-[11px] text-foreground/80 truncate mb-1">{job.query}</div>
      <div className="flex items-center gap-1">
        <span className="font-mono text-[9.5px] text-muted-foreground/70 tabular-nums flex-1 truncate">
          {job.job_id}
        </span>
        <div className="flex items-center gap-0.5 opacity-0 transition-opacity focus-within:opacity-100 group-hover:opacity-100">
          {onLoadJob && (job.status === 'completed' || (job.durable && isActive)) && (
            <Button
              type="button"
              onClick={() => onLoadJob(job.job_id)}
              variant="ghost"
              size="icon-xs"
              className="text-muted-foreground hover:text-foreground"
              title={job.status === 'completed' ? 'Load results' : 'Attach to running search'}
              aria-label={job.status === 'completed' ? 'Load job results' : 'Attach to running search'}
            >
              <Play className="w-[11px] h-[11px]" />
            </Button>
          )}
          {onCancelJob && isActive && (
            <Button
              type="button"
              onClick={() => onCancelJob(job.job_id)}
              variant="ghost"
              size="icon-xs"
              className="text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
              title="Cancel job"
              aria-label="Cancel job"
            >
              <X className="w-[11px] h-[11px]" />
            </Button>
          )}
        </div>
      </div>
    </div>
  );
}

export function SearchJobsModal({ open, onOpenChange, onLoadJob, onCancelJob }: SearchJobsModalProps) {
  const { data: jobs = [] } = useQuery({
    queryKey: ['search-jobs'],
    queryFn: () => api.listSearchJobs(),
    refetchInterval: (query) => {
      const data = query.state.data as SearchJobSummary[] | undefined;
      if (!data || !open) return 15_000;
      const hasActive = data.some(j => j.status === 'queued' || j.status === 'running');
      return hasActive ? 3_000 : 15_000;
    },
  });

  // Not the glossary term in the title: focusing it opens its tooltip, which
  // then takes the first Escape.
  const closeRef = useRef<HTMLButtonElement>(null);
  const returnFocus = useReturnFocus(() => closeRef.current);

  const active = jobs.filter(j => j.status === 'queued' || j.status === 'running');
  const recent = jobs.filter(j => j.status !== 'queued' && j.status !== 'running').slice(0, 10);

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        data-testid="search-jobs-dialog"
        hideClose
        className="flex max-h-[70vh] max-w-[520px] flex-col gap-0 overflow-hidden p-0"
        {...returnFocus}
      >
        {/* Header */}
        <div className="px-4 py-3 border-b border-border flex items-center gap-2">
          <DialogTitle className="font-mono text-[10px] font-semibold uppercase leading-normal tracking-[0.16em] text-muted-foreground">
            <Term id="search-job">Search jobs</Term>
          </DialogTitle>
          <DialogDescription className="sr-only">Searches running now and the last few that finished.</DialogDescription>
          {active.length > 0 && (
            <span className="rounded-sm bg-primary/15 text-primary text-[9.5px] px-1 font-semibold tabular-nums">
              {active.length} active
            </span>
          )}
          <Button
            ref={closeRef}
            type="button"
            onClick={() => onOpenChange(false)}
            variant="ghost"
            size="icon-xs"
            className="ml-auto text-muted-foreground hover:text-foreground"
            aria-label="Close"
          >
            <X className="w-3.5 h-3.5" />
          </Button>
        </div>

        {/* Body */}
        <div className="flex-1 overflow-y-auto scrollbar-thin p-2 space-y-0.5">
          {jobs.length === 0 ? (
            <div className="flex flex-col items-center justify-center gap-2 py-12 text-muted-foreground">
              <Clock className="w-5 h-5 opacity-40" />
              <div className="text-[12px] font-medium text-foreground/70">No recent jobs</div>
            </div>
          ) : (
            <>
              {active.length > 0 && (
                <>
                  <div className="px-2 pt-2 pb-1 font-mono text-[9.5px] tracking-[0.14em] uppercase text-muted-foreground/60 font-semibold">
                    Active
                  </div>
                  {active.map(job => (
                    <JobRow key={job.job_id} job={job} onLoadJob={onLoadJob} onCancelJob={onCancelJob} />
                  ))}
                </>
              )}
              {recent.length > 0 && (
                <>
                  <div className="px-2 pt-3 pb-1 font-mono text-[9.5px] tracking-[0.14em] uppercase text-muted-foreground/60 font-semibold">
                    Recent
                  </div>
                  {recent.map(job => (
                    <JobRow key={job.job_id} job={job} onLoadJob={onLoadJob} onCancelJob={onCancelJob} />
                  ))}
                </>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className="border-t border-border px-3 py-2 flex items-center justify-between font-mono text-[10px] text-muted-foreground">
          <span>Polls every 3s while active · 15s idle</span>
          <span className="inline-flex items-center gap-1">
            <Kbd>esc</Kbd> close
          </span>
        </div>
      </DialogContent>
    </Dialog>
  );
}
