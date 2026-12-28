// SPDX-License-Identifier: AGPL-3.0-or-later
import type { ReactNode } from 'react';
import { inventoryAction, inventoryReason, inventorySandboxLabel, type InventoryItem } from '@/lib/api/marketplace-inventory';
import { AirgapBadge } from './IntegrationCard';
import { MonoSwatch } from './MonoSwatch';
import { executionStageLabel, humanizeEnum, inventoryHealthLabel } from '@/lib/marketplace-labels';
import { Term } from '@/components/ui/term';

export interface CatalogCardProps {
  /** Stable id, exposed as `data-mp-slug`. */
  id: string;
  name: string;
  /** Meta facts under the name, one element each; the row spaces them. */
  meta: ReactNode;
  /** Two-line body text. */
  body: ReactNode;
  /** Footer label on the left (execution stage / delivery path). */
  footerLabel: ReactNode;
  /** Footer action/state on the right. */
  footerAction: ReactNode;
  footerActionDisabled?: boolean;
  /** Top-right slot (e.g. the air-gap badge). */
  trailing?: ReactNode;
  disabled?: boolean;
  onOpen: () => void;
}

/** The one Marketplace integration card. Every catalog entry renders through it. */
export function CatalogCard({ id, name, meta, body, footerLabel, footerAction, footerActionDisabled, trailing, disabled, onOpen }: CatalogCardProps) {
  return <button type="button" onClick={onOpen} data-mp-card data-mp-slug={id} disabled={disabled}
    className="flex flex-col rounded-md border border-border p-3.5 text-left hover:bg-card/50 transition-colors group relative disabled:cursor-not-allowed disabled:hover:bg-transparent">
    <div className="flex items-start gap-3">
      <MonoSwatch ch={(name.trim()[0] || '?').toUpperCase()} tone="var(--primary)" size={30} />
      <div className="flex-1 min-w-0">
        <div className="text-[12.5px] font-semibold text-foreground leading-tight truncate">{name}</div>
        <p className="mt-1 flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-muted-foreground">{meta}</p>
      </div>
      {trailing}
    </div>
    <p className="text-[11.5px] text-muted-foreground mt-3 line-clamp-2 leading-[1.5]">{body}</p>
    <div className="mt-auto flex w-full items-center justify-between gap-3 pt-3 text-[11.5px]">
      <span className="text-muted-foreground">{footerLabel}</span>
      <span className="shrink-0" aria-disabled={footerActionDisabled ? true : undefined}>{footerAction}</span>
    </div>
  </button>;
}

/** One plain fact in the card meta line (`pull`). */
export function MetaBadge({ children }: { children: ReactNode }) {
  return <span className="text-[11px] text-muted-foreground">{children}</span>;
}

export function InventoryCard({ item, onOpen, airGap = false }: { item: InventoryItem; onOpen: () => void; airGap?: boolean }) {
  // A browsing card describes the integration; once it needs attention the
  // reason takes over the body.
  const body = item.reason && item.reason !== 'not_installed' ? inventoryReason(item) : item.description || inventoryReason(item);
  const isBulkFeed = item.entry?.execution_backend === 'bulk_feed';
  return <CatalogCard id={item.id} name={item.name} onOpen={onOpen}
    meta={<>
      {item.provided_by_bundle && <MetaBadge>nano <Term nested id="feed-bundle">feed bundle</Term></MetaBadge>}
      {item.provided_by_bundle && item.provided_by_bundle.revision !== null && <span data-testid="inventory-card-bundle-rev">rev {item.provided_by_bundle.revision}</span>}
      {isBulkFeed && <MetaBadge><span data-testid="bulk-feed-badge">Declarative Bulk Feed</span></MetaBadge>}
      <span>{humanizeEnum(item.kind)}</span>
      <span>{humanizeEnum(item.category)}</span>
      <span>{inventoryHealthLabel(item.effective_health)}</span>
      <SandboxBadge item={item} />
    </>}
    body={body}
    footerLabel={executionStageLabel(item.execution_stage)}
    footerAction={<span className={item.requirement || item.provided_by_bundle ? 'text-muted-foreground' : 'text-primary'}>{inventoryAction(item)}</span>}
    trailing={airGap && <AirgapBadge requiresNetwork={item.requires_network} />} />;
}

/** NAN-5097: which sandbox runs a custom enrichment; amber when it cannot move to wasm yet. */
export function SandboxBadge({ item }: { item: InventoryItem }) {
  const label = inventorySandboxLabel(item);
  if (!label) return null;
  const attention = item.sandbox?.compile_status === 'needs_attention';
  return <span data-testid="inventory-sandbox-badge"
    title={attention ? item.sandbox?.reason ?? 'Open the enrichment to see why it cannot run on the wasm sandbox.' : 'Compiles for the wasm sandbox and runs there.'}
    className={`text-[11px] ${attention ? 'text-warning' : 'text-muted-foreground'}`}>{label}</span>;
}
