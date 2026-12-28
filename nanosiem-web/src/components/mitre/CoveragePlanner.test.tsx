// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { CoveragePlanner } from './CoveragePlanner';
import type { PlannerFeedInput } from './coverage-planner-model';

afterEach(cleanup);

const SAMPLE_FEEDS: PlannerFeedInput[] = [
  { id: 'ls-okta', name: 'Prod Okta', sourceType: 'okta', origin: 'onboarded' },
  {
    id: 'ob-sysmon',
    name: 'Windows Sysmon',
    sourceType: 'windows_sysmon',
    origin: 'onboarding',
  },
];

describe('CoveragePlanner', () => {
  it('renders a calm empty state with zero generic feed recommendations when no feeds are onboarded', () => {
    render(
      <MemoryRouter>
        <CoveragePlanner feeds={[]} canOnboard />
      </MemoryRouter>,
    );

    expect(screen.getByTestId('planner-visible-headline').textContent).toBe(
      '0 of 697 techniques visible',
    );
    const emptyBox = screen.getByTestId('planner-empty-feeds');
    expect(emptyBox.textContent).toContain('No log sources onboarded yet');
    expect(screen.getByTestId('planner-empty-onboard-link').getAttribute('href')).toBe(
      '/ingestion/log-sources/new',
    );

    // Must never recommend un-onboarded generic feeds.
    expect(document.body.textContent).not.toContain('Start with:');
    expect(document.body.textContent).not.toContain('Next best:');
    expect(screen.queryByTestId('planner-add-next-btn')).toBeNull();
  });

  it('lists only actual onboarded and onboarding feeds, toggles live coverage, highlights on hover, and connects onboarding feeds', () => {
    const onConnectFeed = vi.fn();
    render(
      <MemoryRouter>
        <CoveragePlanner
          feeds={SAMPLE_FEEDS}
          coveredTechniqueIds={new Set(['T1059.001'])}
          ruleBreakdownLabel="1 from migrated rules"
          canOnboard
          onConnectFeed={onConnectFeed}
        />
      </MemoryRouter>,
    );

    // Onboarded Okta starts checked; onboarding Windows Sysmon starts unchecked.
    const oktaRow = screen.getByTestId('planner-feed-ls-okta');
    const sysmonRow = screen.getByTestId('planner-feed-ob-sysmon');
    expect(oktaRow.getAttribute('data-origin')).toBe('onboarded');
    expect(oktaRow.getAttribute('data-checked')).toBe('true');
    expect(oktaRow.textContent).toContain('Onboarded');
    expect(sysmonRow.getAttribute('data-origin')).toBe('onboarding');
    expect(sysmonRow.getAttribute('data-checked')).toBe('false');
    expect(sysmonRow.textContent).toContain('Onboarding');

    const initialHeadline = screen.getByTestId('planner-visible-headline').textContent ?? '';
    expect(screen.getByTestId('planner-covered-summary').textContent).toContain(
      '1 covered by detections',
    );
    expect(screen.getByTestId('planner-covered-summary').textContent).toContain(
      '1 from migrated rules',
    );

    // T1059.001 square is marked covered.
    const execCol = screen.getByTestId('planner-tactic-TA0002');
    expect(
      execCol.querySelector('[data-technique="T1059.001"]')?.getAttribute('data-status'),
    ).toBe('covered');

    // Hovering Windows Sysmon highlights newly unlocked squares (e.g. T1047 WMI) as hovered.
    const sysmonCheckbox = within(sysmonRow).getByRole('checkbox');
    fireEvent.mouseEnter(sysmonCheckbox);
    expect(execCol.querySelector('[data-technique="T1047"]')?.getAttribute('data-status')).toBe(
      'hovered',
    );
    fireEvent.mouseLeave(sysmonCheckbox);

    // Toggling Windows Sysmon increases visible technique count immediately, and Reset restores default.
    fireEvent.click(sysmonCheckbox);
    expect(sysmonRow.getAttribute('data-checked')).toBe('true');
    expect(screen.getByTestId('planner-visible-headline').textContent).not.toBe(initialHeadline);

    fireEvent.click(screen.getByTestId('planner-reset-btn'));
    expect(sysmonRow.getAttribute('data-checked')).toBe('false');
    expect(screen.getByTestId('planner-visible-headline').textContent).toBe(initialHeadline);

    // Clicking Connect on the onboarding feed invokes onConnectFeed.
    fireEvent.click(screen.getByTestId('planner-connect-windows_sysmon'));
    expect(onConnectFeed).toHaveBeenCalledWith(
      expect.objectContaining({
        id: 'ob-sysmon',
        sourceType: 'windows_sysmon',
        onboardingSourceKey: 'windows_sysmon',
      }),
    );
  });
});
