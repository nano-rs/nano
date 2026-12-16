// SPDX-License-Identifier: AGPL-3.0-or-later

import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';
import { cn } from '@/lib/utils';
import { formatVendorField } from '@/lib/vendor-fields';

export interface FieldNameProps {
  /** Raw field key (e.g. `unmapped.gcp_resource_type`, `unmapped.user`, `src_endpoint.ip`). */
  name: string;
  /** Optional display override (e.g. relative leaf inside a collapsed freeform prefix group). */
  displayOverride?: string;
  /** Active schema's known promoted column set (optional dynamic collision guard). */
  knownSchemaFields?: ReadonlySet<string>;
  /** Whether the active schema is OCSF (default `true`). */
  isOcsf?: boolean;
  /** Explicitly flag a bare field as belonging to the vendor spill bucket. */
  isVendorHint?: boolean;
  /** Optional trailing punctuation rendered directly after the field text (e.g. `":"`). */
  suffix?: string;
  /** Dim dotted namespace prefix (`a.b.` muted, `c` full contrast). */
  splitNamespace?: boolean;
  /** Class applied to the dimmed namespace span when `splitNamespace` is true. */
  namespaceClassName?: string;
  /** Single-line ellipsis truncation (sidebars/table headers) vs wrapped text (event drawers). */
  truncate?: boolean;
  /** Extra class for the outer inline-flex container. */
  className?: string;
  /** Extra class for the field text span. */
  nameClassName?: string;
  /** Suppress the inline `raw` badge while keeping bare display + tooltip title. */
  hideBadge?: boolean;
}

function splitForDisplay(label: string): { namespace: string; leaf: string } {
  const idx = label.lastIndexOf('.');
  if (idx === -1) return { namespace: '', leaf: label };
  return { namespace: label.slice(0, idx + 1), leaf: label.slice(idx + 1) };
}

/**
 * Renders a mono field label across Search, Detection Matches, Alerts, Cases,
 * and AssetStream.
 *
 * For vendor (`unmapped.*` / `ext.*`) fields:
 * - Strips the noisy `unmapped.` storage prefix when non-colliding; keeps
 *   `unmapped.<name>` explicit when colliding with a standard OCSF/UDM/RBA field.
 * - Appends a compact clinical `raw` badge with a Radix tooltip showing the
 *   canonical storage path and query guidance.
 */
export function FieldName({
  name,
  displayOverride,
  knownSchemaFields,
  isOcsf = true,
  isVendorHint = false,
  suffix = '',
  splitNamespace = false,
  namespaceClassName = 'opacity-50',
  truncate = false,
  className,
  nameClassName,
  hideBadge = false,
}: FieldNameProps) {
  const info = formatVendorField(name, { knownSchemaFields, isOcsf, isVendorHint });
  const text = displayOverride ?? info.displayName;
  const fullText = `${text}${suffix}`;

  const renderedText = splitNamespace
    ? (() => {
        const { namespace, leaf } = splitForDisplay(text);
        return namespace ? (
          <>
            <span className={namespaceClassName}>{namespace}</span>
            <span>{leaf}{suffix}</span>
          </>
        ) : (
          <>{leaf}{suffix}</>
        );
      })()
    : fullText;

  if (!info.isVendorField) {
    return (
      <span
        className={cn(
          truncate ? 'truncate' : '[overflow-wrap:anywhere]',
          className,
          nameClassName,
        )}
        title={name}
      >
        {renderedText}
      </span>
    );
  }

  return (
    <span
      className={cn(
        'inline-flex items-center gap-1 min-w-0 max-w-full',
        truncate && 'overflow-hidden',
        className,
      )}
      data-field-canonical={info.canonicalPath}
      data-field-query={info.queryName}
    >
      <span
        className={cn(
          truncate ? 'truncate' : '[overflow-wrap:anywhere]',
          nameClassName,
        )}
        title={info.tooltip ?? info.canonicalPath}
      >
        {renderedText}
      </span>
      {!hideBadge && (
        <Tooltip>
          <TooltipTrigger asChild>
            <span
              data-testid="vendor-field-badge"
              data-collides={info.collides ? 'true' : 'false'}
              aria-label={info.tooltip ?? undefined}
              className="inline-flex shrink-0 items-center rounded border border-border/70 bg-muted/40 px-1 py-0 font-mono text-[9.5px] font-normal leading-tight normal-case tracking-normal text-muted-foreground select-none"
            >
              raw
            </span>
          </TooltipTrigger>
          <TooltipContent side="top" className="max-w-[300px] font-sans text-[11px] leading-snug normal-case tracking-normal">
            {info.tooltip}
          </TooltipContent>
        </Tooltip>
      )}
    </span>
  );
}

export { FieldName as VendorFieldLabel };
