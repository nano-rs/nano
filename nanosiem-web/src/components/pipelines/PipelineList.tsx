// SPDX-License-Identifier: AGPL-3.0-or-later

import { useState } from 'react';
import { Plus, RefreshCw, Search } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { FilterTabs } from '@/components/ui/filter-tabs';
import { Input } from '@/components/ui/input';
import { formatUTC, formatUTCShort } from '@/lib/date-utils';
import { PipelineLoading, PipelineNotice, PipelinePageHeader, PipelineStateBadge } from './PipelineCommon';
import type { PipelineListProps } from './types';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';
import { InputGroup } from '@/components/ui/input-group';
import { Empty } from '@/components/ui/empty';

type Filter = 'all' | 'drafts' | 'steps' | 'vrl';
const FILTER_LABELS: Record<Filter, string> = { all: 'All', drafts: 'Unpublished drafts', steps: 'Step plans', vrl: 'Plain VRL' };

function matchesFilter(pipeline: PipelineListProps['pipelines'][number], filter: Filter): boolean {
  if (filter === 'drafts') return !!pipeline.hasDraft;
  if (filter === 'steps') return !!pipeline.stepPlan;
  if (filter === 'vrl') return !pipeline.stepPlan;
  return true;
}

export function PipelineList({ pipelines, loading, error, canCreate, onCreate, onOpen, onRetry }: PipelineListProps) {
  const [query, setQuery] = useState('');
  const [filter, setFilter] = useState<Filter>('all');
  const rows = pipelines.filter((pipeline) => {
    if (!matchesFilter(pipeline, filter)) return false;
    return `${pipeline.name} ${pipeline.description} ${pipeline.sourceType} ${pipeline.id}`.toLowerCase().includes(query.toLowerCase());
  });
  return (
    <section className="flex w-full flex-col gap-5 text-foreground">
      <PipelinePageHeader
        title={<Term id="pipeline">Pipelines</Term>}
        description="Build, preview, and deploy OCSF transformation pipelines for each log source."
        actions={
          <Button onClick={onCreate} disabled={!canCreate}>
            <Plus className="h-3.5 w-3.5" strokeWidth={1.5} />
            Add source
          </Button>
        }
      />
      <div className="flex shrink-0 flex-wrap items-center gap-x-4 gap-y-2">
        <InputGroup icon={Search}>
          <Input
            aria-label="Search pipelines"
            className="h-8 w-[300px] max-w-full text-[12px]"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search name, source type, id…"
          />
        </InputGroup>
        <FilterTabs
          aria-label="Pipeline filters"
          value={filter}
          onValueChange={setFilter}
          options={(Object.keys(FILTER_LABELS) as Filter[]).map((value) => ({
            value,
            label: FILTER_LABELS[value],
            count: loading || error ? undefined : pipelines.filter((pipeline) => matchesFilter(pipeline, value)).length,
          }))}
        />
        <Button className="h-8 w-8" variant="outline" size="icon" aria-label="Refresh pipelines" onClick={onRetry} disabled={loading}>
          <RefreshCw className={cn('h-3.5 w-3.5', loading && 'animate-spin')} strokeWidth={1.5} />
        </Button>
      </div>
      {error ? (
        <div>
          <PipelineNotice title="Pipelines could not be loaded" tone="error">{error}</PipelineNotice>
          <Button variant="outline" className="mt-3" onClick={onRetry}>Retry</Button>
        </div>
      ) : loading ? (
        <PipelineLoading />
      ) : pipelines.length === 0 ? (
        <Empty className="py-16" title="No log sources yet" description="Each log source gets a pipeline.">
          {canCreate && <Button onClick={onCreate}>Add source</Button>}
        </Empty>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] table-fixed text-left text-[12px]">
            <thead>
              <tr className="h-8 border-b border-border text-[11.5px] text-muted-foreground">
                <th className="w-[30%] pr-2 font-medium">Source</th>
                <th className="w-[14%] px-2 font-medium">Type</th>
                <th className="w-[13%] px-2 font-medium">Processing</th>
                <th className="w-[12%] px-2 font-medium">State</th>
                <th className="w-[10%] px-2 font-medium"><Term id="source-draft">Draft</Term></th>
                <th className="w-[15%] px-2 font-medium">Last deployed</th>
                <th className="w-[6%]"><span className="sr-only">Open</span></th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {rows.map((pipeline, index) => (
                <tr
                  key={pipeline.id}
                  tabIndex={0}
                  onClick={() => onOpen(pipeline.id)}
                  onKeyDown={(event) => {
                    if (event.target !== event.currentTarget) return;
                    if (event.key === 'Enter') onOpen(pipeline.id);
                    if (event.key === 'ArrowDown' || event.key === 'ArrowUp') {
                      event.preventDefault();
                      const next = event.currentTarget.parentElement?.children[index + (event.key === 'ArrowDown' ? 1 : -1)] as HTMLElement | undefined;
                      next?.focus();
                    }
                  }}
                  className="h-8 cursor-pointer outline-none hover:bg-card/50 focus-visible:bg-primary/5 focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-ring"
                >
                  <td className="py-1 pr-2">
                    <span className="block truncate text-[12.5px] font-medium" title={pipeline.description ? `${pipeline.description} (${pipeline.id})` : pipeline.id}>{pipeline.name}</span>
                  </td>
                  <td className="truncate px-2 font-mono text-[11.5px]">{pipeline.sourceType}</td>
                  <td className="px-2 text-[11.5px]">
                    {pipeline.stepPlan ? <span>{pipeline.stepCount} step{pipeline.stepCount === 1 ? '' : 's'}</span> : <span className="text-muted-foreground">plain <Term id="vrl">VRL</Term></span>}
                  </td>
                  <td className="px-2">
                    <PipelineStateBadge state={!pipeline.enabled ? 'disabled' : pipeline.deployed ? 'live' : 'not_deployed'} />
                  </td>
                  <td className="px-2 text-[11.5px] text-muted-foreground">
                    {pipeline.hasDraft ? <span className="text-foreground">edit {pipeline.draftRevision}</span> : 'none'}
                  </td>
                  <td className="px-2 font-mono text-[11px] text-muted-foreground">
                    {pipeline.deployedAt ? <time dateTime={pipeline.deployedAt} title={formatUTC(pipeline.deployedAt)}>{formatUTCShort(pipeline.deployedAt)}</time> : '-'}
                  </td>
                  <td className="pr-2">
                    <Button
                      variant="ghost"
                      className="h-6 px-1.5 text-[11px]"
                      aria-label={`Open ${pipeline.name}`}
                      onClick={(event) => { event.stopPropagation(); onOpen(pipeline.id); }}
                    >
                      Open
                    </Button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
          {rows.length === 0 && (
            <div className="p-10 text-center text-[11.5px] text-muted-foreground">
              No pipelines match this search and filter.
              <Button variant="link" className="ml-1 h-6 text-[11.5px]" onClick={() => { setQuery(''); setFilter('all'); }}>Clear filters</Button>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
