// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { WizardFooterBar, WizardShell, type WizardStepItem } from './wizard-shell';

afterEach(cleanup);

const STEPS: WizardStepItem[] = [
  { id: 'source', label: 'Source', answeredLabel: 'Okta', completed: true },
  { id: 'connect', label: 'Connect', answeredLabel: 'Connected', completed: true },
  { id: 'parse', label: 'Parse' },
  { id: 'review', label: 'Review' },
];

describe('WizardShell', () => {
  it('renders answered labels for completed steps, marks active step with aria-current, and disables future steps', () => {
    const onStepSelect = vi.fn();
    render(
      <WizardShell
        title="Add log source"
        steps={STEPS}
        activeStepId="parse"
        onStepSelect={onStepSelect}
        dataTestId="test-wizard"
      >
        <div>Parse content</div>
      </WizardShell>,
    );

    const sourceBtn = screen.getByTestId('wizard-step-btn-source') as HTMLButtonElement;
    const connectBtn = screen.getByTestId('wizard-step-btn-connect') as HTMLButtonElement;
    const parseBtn = screen.getByTestId('wizard-step-btn-parse') as HTMLButtonElement;
    const reviewBtn = screen.getByTestId('wizard-step-btn-review') as HTMLButtonElement;

    expect(sourceBtn.textContent).toContain('Okta');
    expect(sourceBtn.disabled).toBe(false);
    expect(sourceBtn.getAttribute('aria-current')).toBeNull();

    expect(connectBtn.textContent).toContain('Connected');
    expect(connectBtn.disabled).toBe(false);

    expect(parseBtn.textContent).toContain('Parse');
    expect(parseBtn.getAttribute('aria-current')).toBe('step');
    expect(parseBtn.disabled).toBe(true);

    expect(reviewBtn.textContent).toContain('Review');
    expect(reviewBtn.disabled).toBe(true);

    fireEvent.click(sourceBtn);
    expect(onStepSelect).toHaveBeenCalledWith('source');

    fireEvent.click(reviewBtn);
    expect(onStepSelect).toHaveBeenCalledTimes(1);
  });

  it('supports keyboard arrow navigation between enabled completed steps', () => {
    const onStepSelect = vi.fn();
    render(
      <WizardShell
        title="Add log source"
        steps={STEPS}
        activeStepId="parse"
        onStepSelect={onStepSelect}
      >
        <div>Body</div>
      </WizardShell>,
    );

    const sourceBtn = screen.getByTestId('wizard-step-btn-source');
    const connectBtn = screen.getByTestId('wizard-step-btn-connect');
    const list = sourceBtn.closest('ol') as HTMLOListElement;

    sourceBtn.focus();
    expect(document.activeElement).toBe(sourceBtn);

    fireEvent.keyDown(list, { key: 'ArrowRight' });
    expect(document.activeElement).toBe(connectBtn);

    fireEvent.keyDown(list, { key: 'ArrowLeft' });
    expect(document.activeElement).toBe(sourceBtn);

    fireEvent.keyDown(list, { key: 'End' });
    expect(document.activeElement).toBe(connectBtn);

    fireEvent.keyDown(list, { key: 'Home' });
    expect(document.activeElement).toBe(sourceBtn);
  });

  it('renders a pinned flush footer bar with Back, note, extraRight, and Next form/action support', () => {
    const onBack = vi.fn();
    const onNext = vi.fn();
    render(
      <WizardShell
        title="Add log source"
        steps={STEPS}
        activeStepId="parse"
        motionDirection="fwd"
        footer={
          <WizardFooterBar
            backLabel="Back"
            onBack={onBack}
            note="2 of 2 samples pass"
            extraRight={<button type="button">Save draft</button>}
            nextLabel="Continue to review"
            onNext={onNext}
          />
        }
      >
        <div>Parse body</div>
      </WizardShell>,
    );

    const footer = screen.getByTestId('wizard-sticky-footer');
    expect(footer.className).toContain('shrink-0');
    expect(footer.className).not.toContain('sticky');

    expect(screen.getByTestId('wizard-footer-note').textContent).toBe('2 of 2 samples pass');
    expect(screen.getByRole('button', { name: 'Save draft' })).toBeTruthy();

    fireEvent.click(screen.getByTestId('wizard-back-btn'));
    expect(onBack).toHaveBeenCalledTimes(1);

    fireEvent.click(screen.getByTestId('wizard-next-btn'));
    expect(onNext).toHaveBeenCalledTimes(1);
  });

  it('omits footer when not provided and applies directional slide class on motionDirection', () => {
    const { rerender } = render(
      <WizardShell title="Setup" steps={STEPS} activeStepId="source" motionDirection="fwd">
        <div>Step 1</div>
      </WizardShell>,
    );

    expect(screen.queryByTestId('wizard-sticky-footer')).toBeNull();
    const content = screen.getByTestId('wizard-shell-content');
    expect(content.firstElementChild?.className).toContain('wizard-step-fwd');

    rerender(
      <WizardShell title="Setup" steps={STEPS} activeStepId="source" motionDirection="bak">
        <div>Step 1</div>
      </WizardShell>,
    );
    expect(content.firstElementChild?.className).toContain('wizard-step-bak');
  });

  it('supports submit-type next button wired to an external form id', () => {
    render(
      <WizardShell
        title="Setup"
        steps={STEPS}
        activeStepId="connect"
        footer={
          <WizardFooterBar
            nextLabel="Connect"
            nextType="submit"
            nextForm="wizard-connect-form"
          />
        }
      >
        <form id="wizard-connect-form" />
      </WizardShell>,
    );

    const nextBtn = screen.getByTestId('wizard-next-btn') as HTMLButtonElement;
    expect(nextBtn.type).toBe('submit');
    expect(nextBtn.getAttribute('form')).toBe('wizard-connect-form');
  });

  it('supports hideSteps, headerRight, and scrolls content back to top when motionKey changes', () => {
    const { rerender } = render(
      <WizardShell
        title="Add log source"
        steps={STEPS}
        activeStepId="source"
        motionKey="step-1"
        hideSteps
        headerRight={<button type="button">Exit setup</button>}
      >
        <div>Quick view</div>
      </WizardShell>,
    );

    expect(screen.queryByRole('navigation')).toBeNull();
    expect(screen.getByRole('button', { name: 'Exit setup' })).toBeTruthy();

    const scroller = screen.getByTestId('wizard-shell-content');
    scroller.scrollTop = 240;

    rerender(
      <WizardShell
        title="Add log source"
        steps={STEPS}
        activeStepId="connect"
        motionKey="step-2"
        headerRight={<button type="button">Exit setup</button>}
      >
        <div>Connect view</div>
      </WizardShell>,
    );

    expect(screen.getByRole('navigation', { name: 'Add log source steps' })).toBeTruthy();
    expect(scroller.scrollTop).toBe(0);
  });
});
