// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { TooltipProvider } from '@/components/ui/tooltip';
import {
  EMPTY_OCSF_GATE,
  OcsfGateFields,
  ocsfGateCanSubmit,
  ocsfGateNeeded,
  type OcsfGateDraft,
} from './OcsfGate';

afterEach(cleanup);

function renderGate(props: React.ComponentProps<typeof OcsfGateFields>) {
  return render(
    <TooltipProvider>
      <OcsfGateFields {...props} />
    </TooltipProvider>,
  );
}

describe('OcsfGate (NAN-6201)', () => {
  it('ocsfGateCanSubmit blocks empty samples on updates and requires sample or ack on first go-live', () => {
    expect(ocsfGateCanSubmit(EMPTY_OCSF_GATE, false)).toBe(false);
    expect(ocsfGateCanSubmit({ sample: '   \n\t  ', acknowledgeUnattested: true }, false)).toBe(false);
    expect(ocsfGateCanSubmit({ sample: '{"msg":"hi"}', acknowledgeUnattested: false }, false)).toBe(true);

    expect(ocsfGateCanSubmit(EMPTY_OCSF_GATE, true)).toBe(false);
    expect(ocsfGateCanSubmit({ sample: '', acknowledgeUnattested: true }, true)).toBe(true);
    expect(ocsfGateCanSubmit({ sample: 'raw line', acknowledgeUnattested: false }, true)).toBe(true);
  });

  it('ocsfGateNeeded requires gate only when attestation is present and not current', () => {
    expect(ocsfGateNeeded(undefined)).toBe(false);
    expect(ocsfGateNeeded({ status: 'current' })).toBe(false);
    expect(ocsfGateNeeded({ status: 'none' })).toBe(true);
    expect(ocsfGateNeeded({ status: 'stale' })).toBe(true);
  });

  it('renders Load recent sample button, wires clicks, and displays errors cleanly', () => {
    const onChange = vi.fn();
    const onLoadRecent = vi.fn();
    const draft: OcsfGateDraft = { sample: '', acknowledgeUnattested: false };

    const { rerender } = renderGate({
      draft,
      onChange,
      firstGoLive: false,
      onLoadRecentSample: onLoadRecent,
    });

    const loadBtn = screen.getByTestId('ocsf-gate-load-recent-btn') as HTMLButtonElement;
    expect(loadBtn.disabled).toBe(false);
    expect(loadBtn.textContent).toContain('Load recent sample');
    fireEvent.click(loadBtn);
    expect(onLoadRecent).toHaveBeenCalledTimes(1);

    rerender(
      <TooltipProvider>
        <OcsfGateFields
          draft={draft}
          onChange={onChange}
          firstGoLive={false}
          onLoadRecentSample={onLoadRecent}
          loadingRecentSample
          recentSampleError="No recent raw events found in the last 24 hours."
        />
      </TooltipProvider>,
    );

    expect((screen.getByTestId('ocsf-gate-load-recent-btn') as HTMLButtonElement).disabled).toBe(true);
    expect(screen.getByTestId('ocsf-gate-recent-error').textContent).toContain(
      'No recent raw events found in the last 24 hours.',
    );
  });
});
