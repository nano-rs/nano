// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Reusable coding-agent handoff drawer (NAN-3209 `DetailSheet`, size="lg").
 *
 * Lets Open-Core / no-AI users copy a secret-redacted Markdown prompt bundle
 * containing OCSF 1.10.0 contract rules, up to 10 sanitized samples, current
 * deterministic YAML/VRL draft, 5-Gate metrics & errors, and validate/promote
 * API + CLI instructions.
 */

import { useMemo } from 'react';
import { Code, ShieldCheck, Terminal } from 'lucide-react';
import { CopyButton } from '@/components/add-data/CopyButton';
import { Button } from '@/components/ui/button';
import { DetailSheet } from '@/components/ui/detail-sheet';
import { Term } from '@/components/ui/term';
import type { ForgeVerificationReport } from '@/lib/api/parsers-forge';
import { getServiceUrl } from '@/lib/api/utils';
import { buildForgeAgentBundle } from '@/lib/forge-agent-bundle';

export interface ForgeAgentBundleSheetProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  logSourceSlug: string;
  sourceName?: string | null;
  logSourceId?: string | null;
  fingerprint?: string | null;
  ocsfVersion?: string | null;
  samples: string[];
  parserYaml?: string | null;
  parserVrl?: string | null;
  verification?: ForgeVerificationReport | null;
  rejectionReason?: string | null;
  /** Optional button to jump straight into the VRL editor workbench. */
  onOpenInVrlEditor?: () => void;
}

export function ForgeAgentBundleSheet(props: ForgeAgentBundleSheetProps) {
  if (!props.open) return null;
  return <ForgeAgentBundleSheetContent {...props} />;
}

function ForgeAgentBundleSheetContent({
  open,
  onOpenChange,
  logSourceSlug,
  sourceName,
  logSourceId,
  fingerprint,
  ocsfVersion = '1.10.0',
  samples,
  parserYaml,
  parserVrl,
  verification,
  rejectionReason,
  onOpenInVrlEditor,
}: ForgeAgentBundleSheetProps) {
  const origin =
    typeof window !== 'undefined' && window.location?.origin
      ? window.location.origin
      : undefined;
  const serviceBase = getServiceUrl('/api/parsers/forge/validate').replace(/\/+$/, '');
  const apiBaseUrl = /^https?:\/\//i.test(serviceBase)
    ? serviceBase
    : origin
      ? `${origin.replace(/\/+$/, '')}${serviceBase}`
      : serviceBase || undefined;

  const bundle = useMemo(
    () =>
      buildForgeAgentBundle({
        logSourceSlug,
        sourceName,
        logSourceId,
        fingerprint,
        ocsfVersion,
        samples,
        parserYaml,
        parserVrl,
        verification,
        rejectionReason,
        apiBaseUrl,
      }),
    [
      apiBaseUrl,
      fingerprint,
      logSourceId,
      logSourceSlug,
      ocsfVersion,
      parserVrl,
      parserYaml,
      rejectionReason,
      samples,
      sourceName,
      verification,
    ],
  );

  const slugDisplay = logSourceSlug.trim() || 'custom_source';
  const lineCount = useMemo(() => bundle.markdown.split('\n').length, [bundle.markdown]);

  return (
    <DetailSheet
      open={open}
      onOpenChange={onOpenChange}
      size="lg"
      breadcrumb={['etch', 'Agent handoff']}
      title="Finish parser with a coding agent"
      icon={<Terminal className="w-4 h-4 text-primary" strokeWidth={1.5} />}
      description="Copy a secret-redacted Markdown handoff bundle with samples, draft parser, and 5-Gate diagnostics."
      meta={
        <>
          <span>metadata.log_source={slugDisplay}</span>
          <span>
            <Term id="ocsf">OCSF</Term> {ocsfVersion || '1.10.0'}
          </span>
          <span className="tabular-nums">
            {bundle.sampleCountIncluded}/{bundle.sampleCountTotal} samples
          </span>
          <span className="inline-flex items-center gap-1 text-emerald-500">
            <ShieldCheck className="w-3 h-3 shrink-0" strokeWidth={1.5} />
            {bundle.redactedCount > 0
              ? `${bundle.redactedCount} secret${bundle.redactedCount === 1 ? '' : 's'} redacted`
              : 'secrets redacted'}
          </span>
        </>
      }
      actions={
        <CopyButton
          text={bundle.markdown}
          label="Copy bundle"
          className="h-6 text-[10.5px]"
        />
      }
      footer={
        <>
          {onOpenInVrlEditor && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-7 gap-1.5 text-[11.5px]"
              data-testid="agent-bundle-open-vrl"
              onClick={() => {
                onOpenChange(false);
                onOpenInVrlEditor();
              }}
            >
              <Code className="w-3.5 h-3.5" strokeWidth={1.5} />
              Open in VRL editor
            </Button>
          )}
          <CopyButton
            text={bundle.markdown}
            label="Copy bundle"
            className="h-7 px-2.5 text-[11.5px]"
          />
        </>
      }
      data-testid="forge-agent-bundle-sheet"
    >
      <div className="space-y-3">
        <ol
          className="rounded-md border border-border bg-background/60 px-3 py-2 space-y-1"
          data-testid="forge-agent-bundle-steps"
        >
          <li className="grid grid-cols-[18px_minmax(0,1fr)] items-center gap-2 min-h-6 text-[11.5px]">
            <span className="w-4 h-4 rounded-sm border border-border bg-card inline-flex items-center justify-center font-mono text-[10px] text-muted-foreground tabular-nums">
              1
            </span>
            <span className="text-foreground">Copy the sanitized Markdown bundle below.</span>
          </li>
          <li className="grid grid-cols-[18px_minmax(0,1fr)] items-center gap-2 min-h-6 text-[11.5px]">
            <span className="w-4 h-4 rounded-sm border border-border bg-card inline-flex items-center justify-center font-mono text-[10px] text-muted-foreground tabular-nums">
              2
            </span>
            <span className="text-foreground">
              Paste it into your coding agent or run{' '}
              <span className="font-mono text-[11px]">ocsf-forge</span> locally to pass all 5 Gates.
            </span>
          </li>
          <li className="grid grid-cols-[18px_minmax(0,1fr)] items-center gap-2 min-h-6 text-[11.5px]">
            <span className="w-4 h-4 rounded-sm border border-border bg-card inline-flex items-center justify-center font-mono text-[10px] text-muted-foreground tabular-nums">
              3
            </span>
            <span className="text-foreground">
              Paste refined YAML/<Term id="vrl">VRL</Term> back into the editor, or call{' '}
              <span className="font-mono text-[10.5px]">POST /api/parsers/forge/validate</span> &amp;{' '}
              <span className="font-mono text-[10.5px]">/promote</span>.
            </span>
          </li>
        </ol>

        <div className="rounded-md border border-border bg-background overflow-hidden">
          <div className="flex items-center gap-2 px-3 h-7 border-b border-border bg-card/40">
            <span className="font-mono text-[10.5px] uppercase tracking-[0.1em] text-muted-foreground">
              Sanitized Markdown bundle
            </span>
            <span className="font-mono text-[10.5px] text-muted-foreground/70 tabular-nums">
              {lineCount} lines · {bundle.markdown.length.toLocaleString()} chars
            </span>
            <span className="flex-1" />
            <CopyButton
              text={bundle.markdown}
              label="Copy"
              aria-label="Copy sanitized Markdown bundle"
            />
          </div>
          <pre
            className="p-3 font-mono text-[11px] leading-[1.55] text-foreground/90 whitespace-pre-wrap break-words overflow-auto max-h-[54vh] scrollbar-thin"
            data-testid="forge-agent-bundle-preview"
          >
            {bundle.markdown}
          </pre>
        </div>
      </div>
    </DetailSheet>
  );
}
