// SPDX-License-Identifier: AGPL-3.0-or-later

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { useVirtualizer } from '@tanstack/react-virtual';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { TooltipProvider } from '@/components/ui/tooltip';
import { useScrollContainer } from '@/contexts/ScrollContainerContext';
import { useStableCallback } from '@/hooks/use-stable-callback';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { api } from '@/lib/api';
import { keyChipSpecs } from './key-chips';
import { EMPTY_HIGHLIGHT_TERMS, type HighlightTerms } from './keyword-highlight';
import { RawEventRow, type RawEvent } from './RawEventRow';

/** `set` with `id` added if absent, removed if present. */
function toggled(set: ReadonlySet<string>, id: string): ReadonlySet<string> {
  const next = new Set(set);
  if (!next.delete(id)) next.add(id);
  return next;
}

/** Raw events, one row each, virtualized inside the page's scroll container. */
export function RawEventsView({
  results,
  onAddToQuery,
  onSetQuery,
  query,
  highlightTerms = EMPTY_HIGHLIGHT_TERMS,
  notebookActive,
  onAddToNotebook,
  totalCount,
  isSearching,
  onLoadMore,
  selectedEventId,
  onSelectEvent,
  fullLogData,
  loadingLogs,
  onPrefetchLog,
  detailViewMode,
}: {
  results: RawEvent[];
  onAddToQuery: (field: string, value: string, exclude: boolean, eventTimestamp?: Date) => void;
  onSetQuery?: (query: string) => void;
  query?: string;
  highlightTerms?: HighlightTerms;
  notebookActive?: boolean;
  onAddToNotebook?: (entityType: string, value: string) => void;
  totalCount?: number;
  isSearching?: boolean;
  onLoadMore?: () => void;
  /** Currently selected event ID (for inspector panel highlighting) */
  selectedEventId?: string;
  /** Callback when an event row is clicked to open inspector */
  onSelectEvent?: (event: RawEvent, index: number) => void;
  /** Shared full log data cache (lifted to RawEvents for inspector access) */
  fullLogData?: Map<string, Record<string, unknown>>;
  /** Shared loading state for full log fetches */
  loadingLogs?: Set<string>;
  /** Shared prefetch function (lifted to RawEvents) */
  onPrefetchLog?: (id: string, logId?: string, timestamp?: Date, sourceType?: string) => void;
  /** Detail view mode - panel (side drawer) or inline (expand in place) */
  detailViewMode?: 'inline' | 'panel';
}) {
  // Per-event view state lives here, not in the row, so it survives the row
  // scrolling out of the virtualized window.
  const [expandedMessages, setExpandedMessages] = useState<ReadonlySet<string>>(new Set());
  // Inline expand state (only used when detailViewMode === 'inline')
  const [expandedFields, setExpandedFields] = useState<ReadonlySet<string>>(new Set());
  const [expandedDetailValues, setExpandedDetailValues] = useState<ReadonlySet<string>>(new Set());
  const [showRawJsonIds, setShowRawJsonIds] = useState<ReadonlySet<string>>(new Set());
  // Per-event field filter inside the inline expanded Field | Value table
  const [inlineFieldFilters, setInlineFieldFilters] = useState<Record<string, string>>({});
  const isInlineMode = detailViewMode === 'inline';

  // Active schema profile drives the per-event "key fields" summary chips
  // (OCSF Phase 7, NAN-1241; NAN-4903 profile-aware field map). `label` is the
  // chip's display tag; `apiField` is the real column key the value came from,
  // used to filter on click (FieldValueMenu).
  const { data: schemaFields } = useQuery({
    queryKey: ['schema-fields'],
    queryFn: () => api.getSchemaFields(),
    staleTime: Infinity,
    gcTime: Infinity,
  });
  const isOcsf = schemaFields?.schema === 'ocsf';
  const knownSchemaFields = useMemo(
    () => new Set((schemaFields?.fields ?? []).map((f) => f.name)),
    [schemaFields],
  );
  const keyChipSchemaMap = useSchemaFieldMap();
  const chipSpecs = useMemo(() => keyChipSpecs(keyChipSchemaMap), [keyChipSchemaMap]);

  // Rows are memoized (see RawEventRow). They get these fixed-identity
  // functions, which always reach the current query and callbacks.
  const getQuery = useStableCallback(() => query);
  const addToQuery = useStableCallback(onAddToQuery);
  const setQuery = useStableCallback((next: string) => onSetQuery?.(next));
  const addToNotebook = useStableCallback((entityType: string, value: string) => onAddToNotebook?.(entityType, value));

  const toggleMessage = useCallback((id: string) => setExpandedMessages((prev) => toggled(prev, id)), []);
  const toggleShowRawJson = useCallback((id: string) => setShowRawJsonIds((prev) => toggled(prev, id)), []);
  const expandValue = useCallback((key: string) => setExpandedDetailValues((prev) => new Set(prev).add(key)), []);
  const setFieldFilter = useCallback(
    (id: string, text: string) => setInlineFieldFilters((prev) => ({ ...prev, [id]: text })),
    [],
  );

  // Fetch every column of the event through the shared parent handler.
  // sourceType (NAN-1032) lets the backend use the (source_type, timestamp, ...) PK
  // for a tight range read on S3-backed historical partitions.
  const prefetch = useStableCallback((result: RawEvent) => {
    onPrefetchLog?.(
      result.id,
      result.fields?.id as string,
      result.timestamp,
      result.fields?.source_type as string | undefined,
    );
  });

  // Hover prefetch with debounce + scroll suppression to avoid firing during scroll
  const hoverTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const isScrollingRef = useRef(false);
  const scrollTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const handleRowMouseEnter = useStableCallback((result: RawEvent) => {
    if (fullLogData?.has(result.id) || loadingLogs?.has(result.id) || isScrollingRef.current) return;
    hoverTimerRef.current = setTimeout(() => {
      if (!isScrollingRef.current) prefetch(result);
    }, 400);
  });

  const handleRowMouseLeave = useCallback(() => {
    if (hoverTimerRef.current) {
      clearTimeout(hoverTimerRef.current);
      hoverTimerRef.current = null;
    }
  }, []);

  // Row click: open the event in the inspector, or expand it in place.
  const activateRow = useStableCallback((result: RawEvent) => {
    if (isInlineMode) {
      if (!expandedFields.has(result.id)) prefetch(result);
      setExpandedFields((prev) => toggled(prev, result.id));
    } else if (onSelectEvent) {
      onSelectEvent(result, results.indexOf(result));
      prefetch(result);
    }
  });

  // Virtualization setup - uses AppLayout's scroll container for free page scrolling
  const scrollContainerRef = useScrollContainer();
  const listRef = useRef<HTMLDivElement>(null);
  const [scrollMargin, setScrollMargin] = useState(0);

  // Track scroll activity to suppress prefetch during scrolling
  useEffect(() => {
    const el = scrollContainerRef?.current;
    if (!el) return;
    const onScroll = () => {
      isScrollingRef.current = true;
      if (hoverTimerRef.current) {
        clearTimeout(hoverTimerRef.current);
        hoverTimerRef.current = null;
      }
      if (scrollTimerRef.current) clearTimeout(scrollTimerRef.current);
      scrollTimerRef.current = setTimeout(() => { isScrollingRef.current = false; }, 200);
    };
    el.addEventListener('scroll', onScroll, { passive: true });
    return () => {
      el.removeEventListener('scroll', onScroll);
      if (scrollTimerRef.current) clearTimeout(scrollTimerRef.current);
    };
  }, [scrollContainerRef]);

  // Calculate offset from scroll container to the list
  useEffect(() => {
    const updateScrollMargin = () => {
      if (listRef.current && scrollContainerRef?.current) {
        const listRect = listRef.current.getBoundingClientRect();
        const containerRect = scrollContainerRef.current.getBoundingClientRect();
        setScrollMargin(listRect.top - containerRect.top + scrollContainerRef.current.scrollTop);
      }
    };
    updateScrollMargin();
    window.addEventListener('resize', updateScrollMargin);
    return () => window.removeEventListener('resize', updateScrollMargin);
  }, [scrollContainerRef, results.length]);

  const virtualizer = useVirtualizer({
    count: results.length,
    getScrollElement: () => scrollContainerRef?.current ?? null,
    estimateSize: () => 120, // Estimate collapsed row height
    overscan: 5, // Render 5 extra items above/below viewport
    scrollMargin,
  });

  const virtualItems = virtualizer.getVirtualItems();

  // Infinite scroll - load more when near bottom
  const hasMore = totalCount !== undefined && results.length < totalCount;
  useEffect(() => {
    if (!hasMore || isSearching || !onLoadMore) return;

    const scrollElement = scrollContainerRef?.current;
    if (!scrollElement) return;

    const handleScroll = () => {
      const { scrollTop, scrollHeight, clientHeight } = scrollElement;
      // Load more when within 300px of bottom
      if (scrollHeight - scrollTop - clientHeight < 300) {
        onLoadMore();
      }
    };

    scrollElement.addEventListener('scroll', handleScroll);
    return () => scrollElement.removeEventListener('scroll', handleScroll);
  }, [hasMore, isSearching, onLoadMore, scrollContainerRef]);

  return (
    <TooltipProvider>
      <div
        ref={listRef}
      >
        {isInlineMode && results.length > 0 && (
          <div className="hidden sm:grid sm:grid-cols-[28px_142px_minmax(0,1fr)] text-[11px] font-medium text-muted-foreground bg-card-2/80 border-b border-border select-none">
            <div className="px-2 py-1.5 text-center">i</div>
            <div className="px-2 py-1.5">Time</div>
            <div className="px-2.5 py-1.5">Event</div>
          </div>
        )}
        <div
          style={{
            height: `${virtualizer.getTotalSize()}px`,
            width: '100%',
            position: 'relative',
          }}
        >
          {virtualItems.map((virtualRow) => {
            const result = results[virtualRow.index];
            return (
              <div
                key={virtualRow.key}
                data-index={virtualRow.index}
                ref={virtualizer.measureElement}
                style={{
                  position: 'absolute',
                  top: 0,
                  left: 0,
                  width: '100%',
                  transform: `translateY(${virtualRow.start - scrollMargin}px)`,
                }}
              >
                <RawEventRow
                  result={result}
                  fullData={fullLogData?.get(result.id)}
                  isLoadingFullData={loadingLogs?.has(result.id) ?? false}
                  isInlineMode={isInlineMode}
                  isExpanded={expandedFields.has(result.id)}
                  isSelected={selectedEventId === result.id}
                  isMessageExpanded={expandedMessages.has(result.id)}
                  showRaw={showRawJsonIds.has(result.id)}
                  fieldFilterText={inlineFieldFilters[result.id] ?? ''}
                  expandedDetailValues={expandedDetailValues}
                  isOcsf={isOcsf}
                  knownSchemaFields={knownSchemaFields}
                  chipSpecs={chipSpecs}
                  highlightTerms={highlightTerms}
                  notebookActive={notebookActive}
                  getQuery={getQuery}
                  onAddToQuery={addToQuery}
                  onSetQuery={onSetQuery && setQuery}
                  onAddToNotebook={onAddToNotebook && addToNotebook}
                  onActivate={activateRow}
                  onHoverStart={handleRowMouseEnter}
                  onHoverEnd={handleRowMouseLeave}
                  onToggleMessage={toggleMessage}
                  onToggleRaw={toggleShowRawJson}
                  onFieldFilterChange={setFieldFilter}
                  onExpandValue={expandValue}
                />
              </div>
            );
          })}
        </div>
        {/* Infinite scroll loading indicator */}
        {hasMore && (
          <div data-testid="results-load-more" className="flex items-center justify-center py-4 text-sm text-muted-foreground">
            {isSearching ? (
              <>
                <LoadingIcon variant="tail" className="w-4 h-4 mr-2" />
                Loading more...
              </>
            ) : (
              <span>Scroll for more ({results.length} of {totalCount})</span>
            )}
          </div>
        )}
        {!hasMore && results.length > 0 && totalCount !== undefined && (
          <div data-testid="results-all-loaded" className="flex items-center justify-center py-4 text-sm text-muted-foreground">
            All {totalCount} results loaded
          </div>
        )}
      </div>
    </TooltipProvider>
  );
}
