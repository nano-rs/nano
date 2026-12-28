// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useMemo, useRef, useState, type RefObject } from 'react';
import { useNavigate } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Check, ChevronDown, Plus, Search as SearchIcon } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Collapsible, CollapsibleContent, CollapsibleTrigger } from '@/components/ui/collapsible';
import { Input } from '@/components/ui/input';
import { SectionLabel } from '@/components/ui/section-label';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { StatusText } from '@/components/ui/status-text';
import { Term } from '@/components/ui/term';
import { CopyButton } from '@/components/add-data/CopyButton';
import type { LogSource } from '@/lib/api';
import { parserSlug, systemSource, useSourceCatalog } from '@/lib/source-catalog';
import { cn } from '@/lib/utils';
import {
  CATEGORIES,
  FieldHint,
  FieldLabel,
  NamespaceCombobox,
  type NamespacePrefixId,
} from './add-feed-types';

export interface AddFeedSourcePickerProps {
  headingRef: RefObject<HTMLHeadingElement | null>;
  onContinue: () => void;
  catalogType: string;
  chooseCatalog: (id: string) => void;
  tenantSources: LogSource[];
  name: string;
  setName: (v: string) => void;
  feedId: string;
}

export function AddFeedSourcePicker({
  headingRef,
  onContinue,
  catalogType,
  chooseCatalog,
  tenantSources,
  name,
  setName,
  feedId,
}: AddFeedSourcePickerProps) {
  const catalog = useSourceCatalog();
  const navigate = useNavigate();
  const [customView, setCustomView] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedCategory, setSelectedCategory] = useState<string>('all');
  const customInputRef = useRef<HTMLInputElement>(null);
  const ok = Boolean(name && feedId);

  const yourSources = useMemo(
    () =>
      tenantSources.filter(
        (source) =>
          source.lifecycle_status !== 'draft' &&
          (source.match_values ?? [source.source_type]).some((slug) => !systemSource(slug)),
      ),
    [tenantSources],
  );

  const catalogItems = useMemo(() => catalog.data ?? [], [catalog.data]);
  const picked = catalogType === 'custom' ? null : catalogItems.find((p) => p.id === catalogType);

  const availableCategories = useMemo(() => {
    const set = new Set<string>();
    for (const p of catalogItems) {
      if (p.category) set.add(p.category.toLowerCase());
    }
    return Array.from(set).sort();
  }, [catalogItems]);

  const normalizedQuery = searchQuery.trim().toLowerCase();

  const filteredYourSources = useMemo(() => {
    if (!normalizedQuery) return yourSources;
    return yourSources.filter((s) =>
      `${s.name} ${(s.match_values ?? []).join(' ')}`.toLowerCase().includes(normalizedQuery),
    );
  }, [normalizedQuery, yourSources]);

  const filteredCatalog = useMemo(() => {
    return catalogItems.filter((parser) => {
      if (selectedCategory !== 'all' && (parser.category ?? '').toLowerCase() !== selectedCategory) {
        return false;
      }
      if (!normalizedQuery) return true;
      const hay = [
        parser.display_name,
        parser.name,
        parser.vendor,
        parser.product,
        parser.category,
        parser.repository_name,
        parser.match_value,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      return hay.includes(normalizedQuery);
    });
  }, [catalogItems, normalizedQuery, selectedCategory]);

  const groupedByRepo = useMemo(() => {
    const groups = new Map<string, { repoName: string; items: typeof filteredCatalog }>();
    for (const parser of filteredCatalog) {
      const existing = groups.get(parser.repository_id);
      if (existing) {
        existing.items.push(parser);
      } else {
        groups.set(parser.repository_id, {
          repoName: parser.repository_name,
          items: [parser],
        });
      }
    }
    return Array.from(groups.entries());
  }, [filteredCatalog]);

  useEffect(() => {
    if (catalogType === 'custom' && name) {
      setCustomView(true);
    }
  }, [catalogType, name]);

  useEffect(() => {
    if (customView) {
      customInputRef.current?.focus();
    }
  }, [customView]);

  return (
    <section
      className="w-full px-4 sm:px-6 lg:px-8 pt-5 pb-8"
      data-testid="wizard-step-source"
    >
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[22px] font-semibold tracking-tight leading-[28px] text-foreground text-balance focus:outline-none"
      >
        {customView ? 'Name your custom log source' : 'Which log source are you adding?'}
      </h1>
      <p className="mt-1 mb-5 text-[13px] text-muted-foreground">
        {customView
          ? 'Give this feed a recognizable name. We will derive its route key automatically.'
          : 'Pick a parser from your repositories, add a credential to an existing source, or create a custom feed.'}
      </p>

      {customView ? (
        <form
          onSubmit={(event) => {
            event.preventDefault();
            if (ok) onContinue();
          }}
          className="max-w-[600px] rounded-md border border-border bg-card p-5 space-y-4"
          data-testid="custom-source-panel"
        >
          <div className="flex items-center gap-2.5 pb-3 border-b border-border/70">
            <button
              type="button"
              data-testid="custom-source-back"
              onClick={() => setCustomView(false)}
              className="inline-flex items-center gap-1 h-7 px-2.5 rounded-md border border-border bg-background text-[11.5px] text-muted-foreground hover:text-foreground hover:bg-muted/40 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            >
              <ArrowLeft className="w-3 h-3" strokeWidth={1.5} aria-hidden="true" />
              All sources
            </button>
            <StatusText tone="info" dot={false}>
              Custom source
            </StatusText>
            <span className="text-[11.5px] text-muted-foreground truncate">
              Any proprietary app, syslog format, or custom JSON feed
            </span>
          </div>

          <div>
            <FieldLabel htmlFor="add-source-name" required>
              Source name
            </FieldLabel>
            <input
              ref={customInputRef}
              id="add-source-name"
              name="source_name"
              aria-label="Source name"
              value={name}
              onChange={(event) => setName(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === 'Enter' && !event.nativeEvent.isComposing && ok) {
                  event.preventDefault();
                  onContinue();
                }
              }}
              enterKeyHint="next"
              autoCorrect="off"
              spellCheck={false}
              placeholder="e.g. Palo Alto PAN-OS, Vercel, or CrowdStrike Falcon"
              className="h-10 w-full rounded-md border border-input bg-background px-3.5 text-[13px] text-foreground placeholder:text-muted-foreground/60 focus:border-primary focus:outline-none"
            />
            {feedId && (
              <div className="mt-2 font-mono text-[11px] text-muted-foreground">
                Route key: <span className="text-foreground/90">metadata.log_source={feedId}</span>
              </div>
            )}
          </div>
        </form>
      ) : (
        <div className="space-y-6">
          <div data-testid="source-catalog" className="space-y-6">
            {/* Search and category filter bar */}
            <div role="search" className="flex flex-col sm:flex-row sm:items-center gap-3">
              <div className="relative flex-1 max-w-[420px]">
                <SearchIcon
                  className="w-4 h-4 text-muted-foreground absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
                <Input
                  type="search"
                  aria-label="Search supported sources"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search log sources, vendors, or repositories..."
                  autoCorrect="off"
                  autoCapitalize="none"
                  spellCheck={false}
                  className="h-10 pl-9 text-[13px] bg-card"
                />
              </div>

              {availableCategories.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter by category">
                  <button
                    type="button"
                    aria-pressed={selectedCategory === 'all'}
                    onClick={() => setSelectedCategory('all')}
                    className={cn(
                      'h-8 px-3 rounded-md border text-[12px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                      selectedCategory === 'all'
                        ? 'border-primary bg-primary/10 text-primary'
                        : 'border-border bg-card text-muted-foreground hover:text-foreground hover:bg-muted/40',
                    )}
                  >
                    All
                  </button>
                  {availableCategories.map((cat) => (
                    <button
                      key={cat}
                      type="button"
                      aria-pressed={selectedCategory === cat}
                      onClick={() => setSelectedCategory(cat)}
                      className={cn(
                        'h-8 px-3 rounded-md border text-[12px] font-medium capitalize transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                        selectedCategory === cat
                          ? 'border-primary bg-primary/10 text-primary'
                          : 'border-border bg-card text-muted-foreground hover:text-foreground hover:bg-muted/40',
                      )}
                    >
                      {cat}
                    </button>
                  ))}
                </div>
              )}
            </div>

            {/* Custom source action card */}
            <div>
              <button
                type="button"
                data-testid="choose-custom-source"
                onClick={() => {
                  chooseCatalog('custom');
                  setCustomView(true);
                }}
                className="group w-full sm:max-w-[420px] min-h-[76px] rounded-md border border-border bg-card px-4 py-3.5 flex items-center justify-between gap-3.5 text-left transition-colors hover:bg-muted/40 hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="flex items-center gap-3 min-w-0">
                  <span className="w-9 h-9 rounded-md border border-primary/30 bg-primary/10 text-primary flex items-center justify-center shrink-0">
                    <Plus className="w-4 h-4" strokeWidth={1.5} aria-hidden="true" />
                  </span>
                  <span className="flex flex-col gap-0.5 min-w-0">
                    <span className="text-[14px] font-medium text-foreground">Custom source</span>
                    <span className="text-[12px] text-muted-foreground truncate">
                      Any proprietary app, syslog stream, or custom JSON feed
                    </span>
                  </span>
                </span>
                <ArrowRight
                  className="w-4 h-4 shrink-0 text-muted-foreground transition-transform duration-150 group-hover:translate-x-1 group-hover:text-primary"
                  strokeWidth={1.5}
                  aria-hidden="true"
                />
              </button>
            </div>

            {/* Existing connected sources */}
            {filteredYourSources.length > 0 && (
              <div className="space-y-2.5">
                <SectionLabel as="h2">Your sources</SectionLabel>
                <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 2xl:grid-cols-5 gap-3">
                  {filteredYourSources.map((source) => (
                    <button
                      key={source.id}
                      type="button"
                      onClick={() =>
                        navigate(`/ingestion/log-sources/${source.id}?action=add-credential#source-credentials`)
                      }
                      className="group min-h-[72px] rounded-md border border-border bg-card px-4 py-3 flex items-center justify-between gap-3 text-left transition-colors hover:bg-muted/40 hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                    >
                      <span className="flex flex-col gap-0.5 min-w-0">
                        <span className="text-[13.5px] font-medium text-foreground truncate">{source.name}</span>
                        <span className="font-mono text-[11px] text-muted-foreground truncate">Add credential</span>
                      </span>
                      <ArrowRight
                        className="w-4 h-4 shrink-0 text-muted-foreground transition-transform duration-150 group-hover:translate-x-1 group-hover:text-primary"
                        strokeWidth={1.5}
                        aria-hidden="true"
                      />
                    </button>
                  ))}
                </div>
              </div>
            )}

            {/* Repository parsers */}
            {catalog.isLoading && (
              <div className="text-[12.5px] text-muted-foreground py-4" role="status">
                Loading supported sources…
              </div>
            )}

            {catalog.isError && (
              <div className="rounded-md border border-border bg-card px-4 py-3 flex items-center justify-between gap-3 text-[12.5px] text-muted-foreground">
                <span>Could not load supported sources.</span>
                <Button type="button" size="sm" variant="outline" onClick={() => void catalog.refetch()}>
                  Retry
                </Button>
              </div>
            )}

            {!catalog.isLoading && !catalog.isError && groupedByRepo.length > 0 && (
              <div className="space-y-5">
                {groupedByRepo.map(([repoId, group]) => (
                  <div key={repoId} className="space-y-2.5">
                    <SectionLabel as="h2">{group.repoName}</SectionLabel>
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-4 2xl:grid-cols-5 gap-3">
                      {group.items.map((parser) => {
                        const keys = [parser.match_value, parserSlug(parser)];
                        const existing = tenantSources.find((source) =>
                          (source.match_values ?? []).some((value) => keys.includes(value)),
                        );
                        const displayName = parser.display_name ?? parser.name ?? parser.match_value;
                        const subtitleParts = [
                          parser.vendor && parser.vendor.toLowerCase() !== displayName.toLowerCase()
                            ? parser.vendor
                            : null,
                          parser.product,
                        ].filter(Boolean);
                        const subtitle = subtitleParts.join(' / ') || parser.category || parser.match_value;
                        const isSelected = catalogType === parser.id;

                        return (
                          <button
                            key={parser.id}
                            type="button"
                            onClick={() => {
                              if (existing) {
                                navigate(
                                  `/ingestion/log-sources/${existing.id}?action=add-credential#source-credentials`,
                                );
                              } else {
                                chooseCatalog(parser.id);
                              }
                            }}
                            className={cn(
                              'group min-h-[76px] rounded-md border bg-card px-4 py-3 flex items-center justify-between gap-3 text-left transition-colors hover:bg-muted/40 hover:border-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                              isSelected ? 'border-primary bg-primary/[0.04]' : 'border-border',
                            )}
                          >
                            <span className="flex flex-col gap-0.5 min-w-0">
                              <span className="text-[14px] font-medium leading-snug text-foreground truncate">
                                {displayName}
                              </span>
                              <span className="text-[12px] text-muted-foreground truncate">{subtitle}</span>
                            </span>
                            <span className="flex items-center gap-2 shrink-0">
                              {existing?.deployed && <Badge variant="secondary">Installed</Badge>}
                              {isSelected ? (
                                <Check className="w-4 h-4 text-primary" strokeWidth={1.5} aria-hidden="true" />
                              ) : (
                                <ArrowRight
                                  className="w-4 h-4 text-muted-foreground transition-transform duration-150 group-hover:translate-x-1 group-hover:text-primary"
                                  strokeWidth={1.5}
                                  aria-hidden="true"
                                />
                              )}
                            </span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                ))}
              </div>
            )}

            {!catalog.isLoading &&
              !catalog.isError &&
              groupedByRepo.length === 0 &&
              (normalizedQuery || selectedCategory !== 'all') && (
                <div className="rounded-md border border-border bg-card/40 px-4 py-6 text-center text-[13px] text-muted-foreground">
                  No matching sources. Choose Custom source above.
                </div>
              )}
          </div>

          {picked && (
            <form
              onSubmit={(event) => {
                event.preventDefault();
                if (ok) onContinue();
              }}
              className="max-w-[520px] rounded-md border border-primary/40 bg-card p-4 space-y-2"
            >
              <FieldLabel htmlFor="add-source-name">Source name</FieldLabel>
              <input
                id="add-source-name"
                name="source_name"
                value={name}
                onChange={(event) => setName(event.target.value)}
                placeholder="e.g. Okta"
                className="h-9 w-full rounded-md border border-input bg-background px-3 text-[13px] text-foreground focus:border-primary focus:outline-none"
              />
              {feedId && (
                <div className="font-mono text-[10.5px] text-muted-foreground">
                  Route key: <span className="text-foreground/85">metadata.log_source={feedId}</span>
                </div>
              )}
            </form>
          )}
        </div>
      )}
    </section>
  );
}

export interface AddFeedDetailsStageProps {
  headingRef: RefObject<HTMLHeadingElement | null>;
  onContinue: () => void;
  searchSourceField: string;
  feedId: string;
  setFeedId: (v: string) => void;
  name: string;
  vendor: string;
  setVendor: (v: string) => void;
  product: string;
  setProduct: (v: string) => void;
  category: string;
  setCategory: (v: string) => void;
  description: string;
  setDescription: (v: string) => void;
  nsPrefix: NamespacePrefixId;
  setNsPrefix: (v: NamespacePrefixId) => void;
  nsSuffix: string;
  setNsSuffix: (v: string) => void;
  existingDraft: boolean;
}

export function AddFeedDetailsStage({
  headingRef,
  onContinue,
  searchSourceField,
  feedId,
  setFeedId,
  name,
  vendor,
  setVendor,
  product,
  setProduct,
  category,
  setCategory,
  description,
  setDescription,
  nsPrefix,
  setNsPrefix,
  nsSuffix,
  setNsSuffix,
  existingDraft,
}: AddFeedDetailsStageProps) {
  const ok = Boolean(feedId && name && !systemSource(feedId));
  return (
    <section
      className="w-full px-4 sm:px-6 lg:px-8 pt-5 pb-8"
      data-testid="wizard-step-details"
    >
      <div className="text-[11.5px] font-mono text-muted-foreground mb-1">
        {name || 'Source'} / Details
      </div>
      <h1
        ref={headingRef}
        tabIndex={-1}
        className="text-[22px] font-semibold tracking-tight leading-[28px] text-foreground focus:outline-none"
      >
        Confirm source details
      </h1>
      <p className="mt-1 mb-5 text-[13px] text-muted-foreground">
        Check the route key used in Search and add optional vendor metadata.
      </p>

      <form
        onSubmit={(event) => {
          event.preventDefault();
          if (ok) onContinue();
        }}
        className="max-w-[920px] rounded-md border border-border bg-card p-5 space-y-5"
        data-testid="source-details"
      >
        <div>
          <FieldLabel htmlFor="feed-identifier" required>
            Feed identifier
          </FieldLabel>
          <div className="flex items-center rounded-md border border-input bg-background focus-within:border-primary">
            <span className="shrink-0 pl-3 text-[12px] font-mono text-muted-foreground/60 select-none">
              {searchSourceField} =
            </span>
            <input
              id="feed-identifier"
              name="feed_identifier"
              aria-label="Feed identifier"
              aria-describedby="feed-identifier-hint"
              aria-invalid={Boolean(feedId && systemSource(feedId))}
              data-testid="feed-identifier"
              value={feedId}
              disabled={existingDraft}
              autoCorrect="off"
              autoCapitalize="none"
              spellCheck={false}
              onChange={(event) => setFeedId(event.target.value)}
              placeholder="aws_cloudtrail"
              className="h-10 min-w-0 w-full bg-transparent pl-2 pr-3 font-mono text-[13px] text-foreground placeholder:text-muted-foreground/60 focus:outline-none disabled:opacity-70"
            />
          </div>
          <FieldHint id="feed-identifier-hint">
            Lowercase letters, numbers, <span className="font-mono">_</span> and <span className="font-mono">-</span>.
            Also the parser name.
          </FieldHint>
          {feedId && (
            <div className="mt-3 flex items-center gap-2 text-[11px] text-muted-foreground">
              <span>
                Find these events with{' '}
                <span className="font-mono text-foreground/80">
                  {searchSourceField}={feedId}
                </span>
              </span>
              <CopyButton text={`${searchSourceField}=${feedId}`} aria-label="Copy search query" />
            </div>
          )}
        </div>

        <div className="grid grid-cols-12 gap-3.5">
          <div className="col-span-12 md:col-span-4">
            <FieldLabel htmlFor="add-source-vendor">Vendor</FieldLabel>
            <input
              id="add-source-vendor"
              name="vendor"
              aria-label="Vendor"
              value={vendor}
              onChange={(e) => setVendor(e.target.value)}
              placeholder="Amazon"
              className="h-9 w-full rounded-md border border-input bg-background px-3 text-[13px] text-foreground focus:border-primary focus:outline-none"
            />
          </div>
          <div className="col-span-12 md:col-span-4">
            <FieldLabel htmlFor="add-source-product">Product</FieldLabel>
            <input
              id="add-source-product"
              name="product"
              aria-label="Product"
              value={product}
              onChange={(e) => setProduct(e.target.value)}
              placeholder="CloudTrail"
              className="h-9 w-full rounded-md border border-input bg-background px-3 text-[13px] text-foreground focus:border-primary focus:outline-none"
            />
          </div>
          <div className="col-span-12 md:col-span-4">
            <FieldLabel>Category</FieldLabel>
            <Select
              value={category || '__none__'}
              onValueChange={(val) => setCategory(val === '__none__' ? '' : val)}
            >
              <SelectTrigger
                aria-label="Category"
                data-testid="details-category-select"
                className="h-9 bg-background border-input text-[13px] capitalize focus:ring-0 focus:border-primary"
              >
                <SelectValue placeholder="None" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="__none__">None</SelectItem>
                {CATEGORIES.map((c) => (
                  <SelectItem key={c} value={c} className="capitalize">
                    {c}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
        </div>

        <Collapsible>
          <CollapsibleTrigger asChild>
            <Button type="button" variant="ghost" size="sm" className="h-7 gap-1 text-[11.5px] px-2 -ml-2">
              Advanced configuration <ChevronDown className="w-3 h-3" strokeWidth={1.5} />
            </Button>
          </CollapsibleTrigger>
          <CollapsibleContent className="space-y-4 mt-3 pt-3 border-t border-border/70">
            <div>
              <FieldLabel>
                <Term id="network-namespace">Network namespace</Term>
              </FieldLabel>
              <NamespaceCombobox
                prefix={nsPrefix}
                setPrefix={setNsPrefix}
                suffix={nsSuffix}
                setSuffix={setNsSuffix}
              />
              <FieldHint>
                Keeps the same private IPs (10.x, 192.168.x) at different sites from being mixed up.
              </FieldHint>
            </div>
            <div>
              <FieldLabel htmlFor="add-source-description">Description</FieldLabel>
              <textarea
                id="add-source-description"
                name="description"
                aria-label="Description"
                value={description}
                onChange={(event) => setDescription(event.target.value)}
                rows={2}
                className="w-full rounded-md border border-input bg-background px-3 py-2 text-[12.5px] text-foreground focus:border-primary focus:outline-none resize-none"
              />
            </div>
          </CollapsibleContent>
        </Collapsible>
      </form>
    </section>
  );
}
