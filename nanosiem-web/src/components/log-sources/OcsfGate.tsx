// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5079: OCSF sample gate UI for Log Sources.
 *
 * On an OCSF deployment a changed parser goes live (publish, or a source's
 * first deploy) only after one representative raw event passes VRL execution
 * and OCSF validation, or when an earlier passing test of the same stored
 * generation left a receipt. A first go-live may skip the sample on an
 * explicit, audited acknowledgement.
 */

import { Button } from '@/components/ui/button';
import { Textarea } from '@/components/ui/textarea';
import { Checkbox } from '@/components/ui/checkbox';
import { StatusText } from '@/components/ui/status-text';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import type { OcsfAttestationStatus, OcsfGateRequest, OcsfValidationResult } from '@/lib/api/types';
import { Term } from '@/components/ui/term';

export interface OcsfGateDraft {
  sample: string;
  acknowledgeUnattested: boolean;
}

export const EMPTY_OCSF_GATE: OcsfGateDraft = { sample: '', acknowledgeUnattested: false };

/** Whether the gate asks for input: OCSF deployment, no current receipt. */
export function ocsfGateNeeded(attestation: OcsfAttestationStatus | undefined): boolean {
  return !!attestation && attestation.status !== 'current';
}

/**
 * Whether the gate has enough input to submit Publish/Deploy: at least one
 * non-blank sample event, or (on a source's first go-live only) an explicit
 * unattested acknowledgement (NAN-6201).
 */
export function ocsfGateCanSubmit(draft: OcsfGateDraft, firstGoLive: boolean): boolean {
  return draft.sample.trim().length > 0 || (firstGoLive && draft.acknowledgeUnattested);
}

/** Each non-blank line of the sample box is one raw event. */
export function ocsfGateRequest(draft: OcsfGateDraft, firstGoLive: boolean): OcsfGateRequest {
  const ocsfSampleLogs = draft.sample
    .split('\n')
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
  return {
    ocsfSampleLogs,
    acknowledgeUnattested: firstGoLive && ocsfSampleLogs.length === 0 && draft.acknowledgeUnattested,
  };
}

export function OcsfGateFields({
  draft,
  onChange,
  firstGoLive,
  onLoadRecentSample,
  loadingRecentSample = false,
  recentSampleError,
}: {
  draft: OcsfGateDraft;
  onChange: (draft: OcsfGateDraft) => void;
  firstGoLive: boolean;
  onLoadRecentSample?: () => void;
  loadingRecentSample?: boolean;
  recentSampleError?: string | null;
}) {
  const hasSample = draft.sample.trim().length > 0;
  return (
    <div className="space-y-2">
      <div className="flex items-start justify-between gap-2">
        <div className="text-[11px] text-muted-foreground leading-relaxed">
          {firstGoLive ? (
            <>
              No passing <Term id="ocsf-sample-check">sample check</Term>. Paste at least one raw event (one per line)
              to enable going live, or acknowledge an unattested first deploy below. Each event must fit{' '}
              <Term id="ocsf">OCSF</Term>.
            </>
          ) : (
            <>
              No passing <Term id="ocsf-sample-check">sample check</Term>. Paste at least one raw event (one per line)
              to enable Publish, or test a sample in the Parser tab first. Each event must fit{' '}
              <Term id="ocsf">OCSF</Term> before the parser can go live.
            </>
          )}
        </div>
        {onLoadRecentSample && (
          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-7 shrink-0 px-2 text-[11px]"
            disabled={loadingRecentSample}
            onClick={onLoadRecentSample}
            data-testid="ocsf-gate-load-recent-btn"
          >
            {loadingRecentSample && <LoadingIcon className="w-3 h-3 mr-1" />}
            {loadingRecentSample ? 'Loading…' : 'Load recent sample'}
          </Button>
        )}
      </div>
      <Textarea
        value={draft.sample}
        onChange={(e) => onChange({ ...draft, sample: e.target.value })}
        placeholder="Raw event"
        className="font-mono text-[11px] min-h-[72px]"
        spellCheck={false}
      />
      {recentSampleError && (
        <div className="text-[11px] text-warning leading-snug" data-testid="ocsf-gate-recent-error">
          {recentSampleError}
        </div>
      )}
      {firstGoLive && (
        <label className="flex items-start gap-2 text-[11px] text-muted-foreground cursor-pointer">
          <Checkbox
            checked={draft.acknowledgeUnattested}
            disabled={hasSample}
            onCheckedChange={(v) => onChange({ ...draft, acknowledgeUnattested: v === true })}
            className="mt-0.5"
          />
          <span>
            Go live without a sample (first logs first). This is audited, and the next parser change needs a passing
            sample.
          </span>
        </label>
      )}
    </div>
  );
}

export function OcsfAttestationBadge({ attestation }: { attestation: OcsfAttestationStatus | undefined }) {
  if (!attestation) return null;
  if (attestation.status === 'current') {
    const count = attestation.sample_count ?? 0;
    return (
      <span
        title={`OCSF ${attestation.schema_version ?? ''} validated on ${count} sample${count === 1 ? '' : 's'}${
          attestation.validated_at ? ` at ${attestation.validated_at}` : ''
        }`}
      >
        OCSF {attestation.schema_version} checked on {count} sample{count === 1 ? '' : 's'}
      </span>
    );
  }
  if (attestation.status === 'stale') {
    return (
      <StatusText
        tone="warning"
        title="The parser changed after its last passing sample check. Test a sample again before you publish."
      >
        OCSF stale
      </StatusText>
    );
  }
  return <span title="This parser has never passed an OCSF sample check.">OCSF unattested</span>;
}

/** Path-exact OCSF findings for one test result. */
export function OcsfValidationErrors({ validation }: { validation: OcsfValidationResult | undefined }) {
  if (!validation || validation.valid || validation.errors.length === 0) return null;
  const shown = validation.errors.slice(0, 20);
  return (
    <div className="px-3 py-2 border-t border-border/40">
      <div className="text-[11px] font-medium text-destructive mb-1">
        OCSF {validation.schema_version}: {validation.errors.length} error{validation.errors.length === 1 ? '' : 's'}
      </div>
      <ul className="space-y-0.5">
        {shown.map((e, i) => (
          <li key={`${e.attribute_path}-${e.code}-${i}`} className="text-[11px] leading-snug">
            <span className="font-mono text-foreground">{e.attribute_path || '(event)'}</span>
            <span className="font-mono text-muted-foreground"> {e.code}</span>
            <span className="text-muted-foreground">: {e.message}</span>
          </li>
        ))}
      </ul>
      {validation.errors.length > shown.length && (
        <div className="text-[11px] font-mono text-muted-foreground mt-1">
          +{validation.errors.length - shown.length} more
        </div>
      )}
    </div>
  );
}
