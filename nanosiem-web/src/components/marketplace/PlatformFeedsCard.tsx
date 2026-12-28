// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-4759 / NAN-4948 — Platform feeds.
 *
 * IPinfo Lite geo/ASN, ThreatFox and the Tor exit list are stamped at ingest
 * from ONE signed feed bundle nano publishes. This card shows which feeds are
 * installed, their revision and age, when each hard-expires and whether it
 * stamps new events, plus the latest check. Past the hard expiry a feed stops
 * stamping NEW events; values already stamped stay searchable as written.
 *
 * On the ClickHouse product the jobs leader checks for a new bundle on a
 * schedule; `onCheck` runs a check now, `onImport` installs a `.nanfeed` file
 * for air-gapped installs. Both are optional (omit for a read-only card).
 *
 * NAN-5087 — dense layout: provenance in a mono meta row, explanations behind
 * `?` tooltips, and each feed's third-party attribution behind a license chip
 * (popover with the exact NOTICE text and links). The full bundle NOTICE stays
 * one click away from the header: it is a redistribution requirement.
 *
 * Renders nothing where the status is unavailable: the page works without it.
 */

import { Fragment, useRef, type ReactNode } from 'react';
import { RefreshCw, TriangleAlert, Upload } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '@/components/ui/table';
import { InfoTip } from '@/components/ui/info-tip';
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip';
import { CopyButton } from '@/components/add-data/CopyButton';
import { formatNumber, formatRelativeCompact, formatUntil, formatUTCCompact } from '@/lib/date-utils';
import type { PlatformFeedState, PlatformFeedStatus, PlatformFeedsStatus } from '@/lib/api/enrichment';
import { parseFeedNotice, type FeedNotice } from '@/lib/platform-feed-notice';
import { StatusText, type StatusTone } from '@/components/ui/status-text';
import { cn } from '@/lib/utils';
import { Term } from '@/components/ui/term';

const FEED_STATE: Record<PlatformFeedState | 'not_installed', { label: string; tone: StatusTone }> = {
  fresh:         { label: 'fresh',         tone: 'success' },
  stale:         { label: 'stale',         tone: 'warning' },
  expired:       { label: 'expired',       tone: 'danger' },
  not_installed: { label: 'not installed', tone: 'neutral' },
};

const CHANNEL_LABEL: Record<string, string> = {
  open: 'nano open feed',
  sovereign: 'nano licensed feed',
  mirror: 'mirror',
  file: 'file import',
};

const HEAD = 'h-8 px-2 text-[11.5px] font-medium text-muted-foreground whitespace-nowrap';
const CELL = 'px-2 py-1 font-mono text-[11px] whitespace-nowrap';

/** Attribution text with its URLs as links (the text itself is unchanged). */
function Linkified({ text }: { text: string }) {
  const parts = text.split(/(https?:\/\/[^\s),]+[^\s),.])/g);
  return <>{parts.map((part, i) => i % 2 === 1
    ? <a key={i} href={part} target="_blank" rel="noopener noreferrer" className="text-primary underline underline-offset-2 break-all">{part}</a>
    : <Fragment key={i}>{part}</Fragment>)}</>;
}

function FeedState({ state, children, testId }: { state: keyof typeof FEED_STATE; children?: ReactNode; testId?: string }) {
  return (
    <span className="whitespace-nowrap text-[11.5px]" data-testid={testId}>
      <StatusText tone={FEED_STATE[state].tone}>
        <span className="inline-block first-letter:uppercase">{FEED_STATE[state].label}{children}</span>
      </StatusText>
    </span>
  );
}

/** Support metadata (sequence number and SHA-256) tucked behind a subtle popover (UI-031). */
function BundleDetailsPopover({ sequence, sha256 }: { sequence?: number | null; sha256?: string | null }) {
  if (sequence == null && !sha256) return null;
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          data-testid="platform-feeds-details-trigger"
          aria-label="Bundle details"
          className="text-[11px] text-muted-foreground underline underline-offset-2 hover:text-foreground"
        >
          Details
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-[340px] p-0" data-testid="platform-feeds-details">
        <div className="px-3 py-2 border-b border-border text-[11px] font-medium text-muted-foreground">
          Bundle details
        </div>
        <div className="px-3 py-2.5 space-y-2 text-[11px]">
          {sequence != null && (
            <div className="flex items-center justify-between gap-2">
              <span className="text-muted-foreground">Sequence</span>
              <span className="font-mono text-foreground tabular-nums" data-testid="platform-feeds-sequence">
                {sequence}
              </span>
            </div>
          )}
          {sha256 && (
            <div className="space-y-1">
              <div className="flex items-center justify-between gap-2">
                <span className="text-muted-foreground">SHA-256</span>
                <CopyButton text={sha256} />
              </div>
              <div
                data-testid="platform-feeds-hash"
                className="font-mono text-[11px] break-all text-foreground/90"
              >
                {sha256}
              </div>
            </div>
          )}
        </div>
      </PopoverContent>
    </Popover>
  );
}

function LicenceChip({ feed, notice }: { feed: PlatformFeedStatus; notice: FeedNotice | undefined }) {
  const licenseId = feed.license_id ?? notice?.licenseId ?? null;
  if (!licenseId && !notice) return <span className="text-muted-foreground">-</span>;
  const label = (licenseId ?? 'notice').replace(/^LicenseRef-/, '');
  return (
    <Popover>
      <PopoverTrigger asChild>
        <button
          type="button"
          data-testid={`platform-feed-licence-${feed.feed_id}`}
          aria-label={`License and attribution for ${feed.name}`}
          title={licenseId ?? undefined}
          className="inline-flex max-w-[180px] items-center font-mono text-[11px] text-muted-foreground underline decoration-dotted underline-offset-2 hover:text-foreground"
        >
          <span className="truncate">{label}</span>
        </button>
      </PopoverTrigger>
      <PopoverContent align="start" className="w-[360px] p-0" data-testid={`platform-feed-notice-${feed.feed_id}`}>
        <div className="px-3 py-2 border-b border-border text-[11px] font-medium text-muted-foreground">
          {feed.name} license
        </div>
        <div className="px-3 py-2.5 space-y-1.5">
          <div className="font-mono text-[11px] text-foreground break-all">{licenseId ?? '-'}</div>
          {notice
            ? <p className="text-[11.5px] leading-relaxed text-popover-foreground"><Linkified text={notice.text} /></p>
            : <p className="text-[11px] text-muted-foreground">No attribution in the bundle NOTICE for this feed.</p>}
          {feed.terms_revision && <div className="text-[11px] text-muted-foreground">Terms rev {feed.terms_revision}</div>}
        </div>
      </PopoverContent>
    </Popover>
  );
}

function NoticeButton({ notice }: { notice: string }) {
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button size="sm" variant="ghost" className="h-8 px-2 text-[12px] text-muted-foreground" data-testid="platform-feeds-notice-open">
          NOTICE
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-[440px] p-0">
        <div className="flex items-center px-3 py-2 border-b border-border">
          <span className="text-[11px] font-medium text-muted-foreground">Bundle NOTICE</span>
          <CopyButton text={notice} className="ml-auto" />
        </div>
        <div className="max-h-[320px] overflow-auto px-3 py-2.5 text-[11.5px] leading-relaxed whitespace-pre-line text-popover-foreground" data-testid="platform-feeds-notice">
          <Linkified text={notice} />
        </div>
      </PopoverContent>
    </Popover>
  );
}

interface PlatformFeedsCardProps {
  status: PlatformFeedsStatus | null | undefined;
  /** Run an online check now (omit to hide the action). */
  onCheck?: () => void;
  /** Install a bundle file (omit to hide the action). */
  onImport?: (file: File) => void;
  /** A check or import is in flight. */
  busy?: boolean;
}

export function PlatformFeedsCard({ status, onCheck, onImport, busy }: PlatformFeedsCardProps) {
  const fileInput = useRef<HTMLInputElement>(null);
  if (!status?.available) return null;
  const worst: PlatformFeedState = status.feeds.some(f => f.state === 'expired' || f.active === false)
    ? 'expired'
    : status.feeds.some(f => f.state === 'stale') ? 'stale' : 'fresh';
  const checking = busy || status.last_check_status === 'checking';
  const canCheck = Boolean(onCheck) && status.auto_update !== false;
  const failed = status.last_check_status === 'refused' || status.last_check_status === 'failed';
  const notices = parseFeedNotice(status.notice).feeds;
  return (
    <TooltipProvider delayDuration={250}>
      <section
        aria-label="Platform feeds"
        className="border-t border-border pt-4"
        data-testid="platform-feeds-card"
      >
        <header className="flex items-start gap-3 pb-2">
          <div className="min-w-0 flex-1">
            <div className="flex items-center gap-2">
              <h2 className="text-[12.5px] font-semibold text-foreground"><Term id="platform-feeds">Platform feeds</Term></h2>
              <FeedState state={status.installed ? worst : 'not_installed'} testId="platform-feeds-state" />
            </div>
            <div className="mt-0.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] text-muted-foreground" data-testid="platform-feeds-meta">
              {status.installed ? (
                <>
                  {status.channel && <span className="text-foreground/80">{CHANNEL_LABEL[status.channel] ?? status.channel}</span>}
                  {status.installed_at && <span title={status.installed_at}>Installed <span className="font-mono">{formatUTCCompact(status.installed_at)}</span></span>}
                </>
              ) : (
                <span className="inline-flex items-center gap-1">
                  No <Term id="feed-bundle">feed bundle</Term> installed
                  <InfoTip label="What happens without a bundle">Until a bundle is installed, new events get no location (Geo/ASN), ThreatFox or Tor data.</InfoTip>
                </span>
              )}
              {status.last_check_at && (
                <>
                  <span title={status.last_check_at}>
                    {checking ? 'Checking…' : `Checked ${formatRelativeCompact(status.last_check_at)}`}
                    {status.last_check_status && !checking && <> ({status.last_check_status})</>}
                  </span>
                  {status.next_check_at && !checking && (
                    <span data-testid="platform-feeds-next-check" title={status.next_check_at}>Next {formatUntil(status.next_check_at)}</span>
                  )}
                </>
              )}
              {status.installed && (status.sequence != null || status.bundle_sha256) && (
                <>
                  <BundleDetailsPopover sequence={status.sequence} sha256={status.bundle_sha256} />
                </>
              )}
              {status.auto_update === false && (
                <>
                  <span className="inline-flex items-center gap-1" data-testid="platform-feeds-manual">
                    Online updates off
                    <InfoTip label="Online updates are off">This install can't download updates, so import a bundle file instead.</InfoTip>
                  </span>
                </>
              )}
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {status.notice && <NoticeButton notice={status.notice} />}
            {canCheck && (
              <Button size="sm" variant="outline" className="h-8 text-[12px]" onClick={onCheck} disabled={checking} data-testid="platform-feeds-check">
                <RefreshCw className={cn('w-3 h-3', checking && 'animate-spin')} strokeWidth={1.5} /> Check now
              </Button>
            )}
            {onImport && (
              <>
                <Button size="sm" variant="outline" className="h-8 text-[12px]" onClick={() => fileInput.current?.click()} disabled={checking} data-testid="platform-feeds-import">
                  <Upload className="w-3 h-3" strokeWidth={1.5} /> Import file
                </Button>
                <input
                  ref={fileInput}
                  type="file"
                  accept=".nanfeed"
                  className="hidden"
                  data-testid="platform-feeds-file"
                  onChange={e => {
                    const file = e.target.files?.[0];
                    if (file) onImport(file);
                    e.target.value = '';
                  }}
                />
              </>
            )}
          </div>
        </header>
        {failed && status.last_error && (
          <div className="flex items-center gap-2 pb-2 text-[11.5px] text-foreground" data-testid="platform-feeds-error">
            <TriangleAlert className="w-3 h-3 shrink-0 text-destructive" strokeWidth={1.5} />
            <span className="font-medium text-destructive"><span className="inline-block first-letter:uppercase">{status.last_check_status}</span></span>
            <span className="min-w-0">
              {status.last_error}
              {status.installed && <span className="text-muted-foreground"> The installed bundle is still in use.</span>}
            </span>
          </div>
        )}
        {status.feeds.length > 0 && (
          <Table className="text-[12px]">
            <TableHeader>
              <TableRow className="border-border/60 hover:bg-transparent">
                <TableHead className={cn(HEAD, 'pl-0')}>Feed</TableHead>
                <TableHead className={HEAD}>License</TableHead>
                <TableHead className={HEAD}>
                  <span className="inline-flex items-center gap-1">
                    State
                    <InfoTip label="About feed state">
                      A feed turns stale when its data is more than {status.stale_after_days} days old. It keeps working until its hard expiry, but you should update the bundle.
                    </InfoTip>
                  </span>
                </TableHead>
                <TableHead className={HEAD}>Revision</TableHead>
                <TableHead className={HEAD}>Produced</TableHead>
                <TableHead className={HEAD}>
                  <Term id="feed-hard-expiry">Hard expiry</Term>
                </TableHead>
                <TableHead className={cn(HEAD, 'pr-4 text-right')}>Records</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {status.feeds.map(feed => {
                const inactive = feed.active === false;
                const rows = feed.loaded ?? feed.records;
                const pill = (
                  <FeedState state={feed.state} testId={`platform-feed-state-${feed.feed_id}`}>
                    {inactive && feed.state !== 'expired' && ', not stamping'}
                  </FeedState>
                );
                return (
                  <TableRow key={feed.feed_id} className="h-7 border-border/60 hover:bg-card/50" data-testid={`platform-feed-${feed.feed_id}`}>
                    <TableCell className="pl-0 pr-2 py-1 whitespace-nowrap">
                      <span className="text-[12px] text-foreground">{feed.name}</span>
                      <span className="ml-1.5 font-mono text-[11px] text-muted-foreground">{feed.feed_id}</span>
                    </TableCell>
                    <TableCell className="px-2 py-1">
                      <LicenceChip feed={feed} notice={notices.get(feed.feed_id)} />
                    </TableCell>
                    <TableCell className="px-2 py-1">
                      {inactive && feed.detail ? (
                        <Tooltip>
                          <TooltipTrigger asChild>
                            <button type="button" className="cursor-help" aria-label={`${feed.name}: ${feed.detail}`} data-testid={`platform-feed-detail-${feed.feed_id}`}>{pill}</button>
                          </TooltipTrigger>
                          <TooltipContent className="max-w-[300px] px-2.5 py-1.5 text-[11px] leading-relaxed">{feed.detail}</TooltipContent>
                        </Tooltip>
                      ) : pill}
                    </TableCell>
                    <TableCell className={cn(CELL, 'tabular-nums')}>{feed.revision}</TableCell>
                    <TableCell className={CELL} title={feed.produced_at ?? undefined}>
                      {feed.produced_at ? formatRelativeCompact(feed.produced_at) : '-'}
                    </TableCell>
                    <TableCell className={cn(CELL, feed.state === 'expired' && 'text-destructive')} title={feed.hard_expiry}>
                      {formatUTCCompact(feed.hard_expiry)}
                    </TableCell>
                    <TableCell
                      className={cn(CELL, 'pr-4 tabular-nums text-right')}
                      title={feed.loaded != null && feed.records != null && feed.loaded !== feed.records
                        ? `${formatNumber(feed.loaded)} loaded, ${formatNumber(feed.records)} in the signed descriptor`
                        : undefined}
                    >
                      {rows != null ? formatNumber(rows) : '-'}
                    </TableCell>
                  </TableRow>
                );
              })}
            </TableBody>
          </Table>
        )}
      </section>
    </TooltipProvider>
  );
}
