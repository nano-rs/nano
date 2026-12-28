// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import { ADD_DATA_PATH } from '@/lib/add-data-sources';
import { cn } from '@/lib/utils';
import {
  CONNECT_CATEGORIES,
  filterConnectCatalog,
  pickRecommendedNextSteps,
  type ConnectCatalogItem,
  type ConnectCategory,
} from './catalog';

export interface ProductPickerStepProps {
  items: ConnectCatalogItem[];
  existingSourceTypes: Set<string>;
  onSelect: (item: ConnectCatalogItem) => void;
}

export function ProductPickerStep({
  items,
  existingSourceTypes,
  onSelect,
}: ProductPickerStepProps) {
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState<ConnectCategory>('all');

  const filtered = useMemo(
    () => filterConnectCatalog(items, query, category),
    [items, query, category],
  );

  const recommended = useMemo(
    () => pickRecommendedNextSteps(items, existingSourceTypes),
    [items, existingSourceTypes],
  );

  const showRecommended = query.trim() === '' && category === 'all' && recommended.length > 0;

  return (
    <div className="space-y-7" data-testid="connect-step-pick">
      {/* Full-width max-w-xl hero search input matching Screen 2 */}
      <div className="max-w-xl">
        <Input
          type="search"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Search a product, like Okta, Falcon or CloudTrail"
          aria-label="Search products"
          autoFocus
          className="h-11 bg-background border-border px-3.5 text-[14px]"
          data-testid="connect-product-search"
        />
      </div>

      {/* Good next steps for you (3-column spacious card grid) */}
      {showRecommended && (
        <section
          aria-labelledby="connect-recommended-heading"
          className="space-y-3"
          data-testid="connect-recommended-section"
        >
          <h2
            id="connect-recommended-heading"
            className="text-[14px] font-semibold text-foreground"
          >
            Good next steps for you
          </h2>
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            {recommended.map((item) => (
              <button
                key={`rec-${item.id}`}
                type="button"
                onClick={() => onSelect(item)}
                data-testid={`connect-recommended-${item.id}`}
                className="group flex flex-col justify-between gap-3 rounded-md border border-border bg-card/70 p-5 text-left transition-colors hover:border-muted-foreground/50 hover:bg-card focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <div className="space-y-1.5 min-w-0">
                  <div className="text-[14px] font-semibold text-foreground leading-snug">
                    {item.name}
                  </div>
                  <p className="text-[13px] leading-relaxed text-muted-foreground">
                    {item.recommendedReason ?? item.description}
                  </p>
                </div>
                <span className="pt-1 text-[13px] font-medium text-primary group-hover:underline">
                  {item.recommendedCta ?? `Connect ${item.name}`}
                </span>
              </button>
            ))}
          </div>
        </section>
      )}

      {/* Everything you can connect + inline category filter pills on ONE row */}
      <section aria-labelledby="connect-catalog-heading" className="space-y-3.5">
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2">
          <h2 id="connect-catalog-heading" className="text-[14px] font-semibold text-foreground">
            {query.trim()
              ? `Matching sources (${filtered.length})`
              : 'Everything you can connect'}
          </h2>
          <div
            className="flex flex-wrap items-center gap-1"
            role="group"
            aria-label="Filter products by category"
          >
            {CONNECT_CATEGORIES.map((cat) => {
              const active = category === cat.id;
              return (
                <button
                  key={cat.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setCategory(cat.id)}
                  data-testid={`connect-category-${cat.id}`}
                  className={cn(
                    'h-8 rounded-md px-3 text-[12.5px] font-medium transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    active
                      ? 'bg-muted text-foreground'
                      : 'text-muted-foreground hover:bg-muted/40 hover:text-foreground',
                  )}
                >
                  {cat.label}
                </button>
              );
            })}
          </div>
        </div>

        {filtered.length === 0 ? (
          <div
            data-testid="connect-no-matches"
            className="rounded-md border border-border bg-card/70 p-6 space-y-3"
          >
            <div className="space-y-1">
              <h3 className="text-[14px] font-semibold text-foreground">
                No connector for that yet
              </h3>
              <p className="text-[13px] text-muted-foreground">
                Send it over HTTP, or paste a few lines and nano drafts the parser.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-2.5 pt-1">
              <Button asChild size="sm" className="h-9 px-4 text-[13px]">
                <Link to={ADD_DATA_PATH} data-testid="connect-fallback-wizard-link">
                  Open Add Feed wizard
                </Link>
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                className="h-9 px-3.5 text-[13px]"
                onClick={() => {
                  setQuery('');
                  setCategory('all');
                }}
              >
                Show everything
              </Button>
            </div>
          </div>
        ) : (
          <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
            {filtered.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelect(item)}
                data-testid={`connect-catalog-${item.id}`}
                className="group flex flex-col gap-1 rounded-md border border-border bg-card/40 p-4 text-left transition-colors hover:border-muted-foreground/50 hover:bg-card/80 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <span className="text-[13.5px] font-semibold leading-snug text-foreground group-hover:text-primary transition-colors">
                  {item.name}
                </span>
                <span className="text-[12.5px] leading-snug text-muted-foreground">
                  {item.shortDelivery}
                </span>
                <span className="text-[12.5px] leading-snug text-muted-foreground">
                  Needs: {item.shortNeeds}
                </span>
              </button>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
