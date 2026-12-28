// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Step, Steps } from './trace';

afterEach(cleanup);

describe('Steps', () => {
  it('is a list, and each step says its status in words', () => {
    render(
      <Steps>
        <Step title="Looked up sign-ins" detail="12 events" status="done" />
        <Step title="Read the VPN logs" status="error" />
        <Step title="Checked reach" status="warning" statusLabel="Not finished" />
      </Steps>,
    );
    const items = screen.getAllByRole('listitem').map((li) => li.textContent);
    expect(items).toEqual(['Looked up sign-ins, Done12 events', 'Read the VPN logs, Failed', 'Checked reach, Not finished']);
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('opens and closes a step that has content', () => {
    render(
      <Steps>
        <Step title="Looked up sign-ins">
          <p>class_uid=3002</p>
        </Step>
      </Steps>,
    );
    const trigger = screen.getByRole('button', { name: 'Looked up sign-ins' });
    expect(trigger.getAttribute('aria-expanded')).toBe('false');
    expect(screen.queryByText('class_uid=3002')).toBeNull();
    fireEvent.click(trigger);
    expect(trigger.getAttribute('aria-expanded')).toBe('true');
    expect(screen.getByText('class_uid=3002')).toBeTruthy();
    fireEvent.click(trigger);
    expect(screen.queryByText('class_uid=3002')).toBeNull();
  });

  it('is a plain line when its content is empty', () => {
    render(<Step title="Nothing more">{false}</Step>);
    expect(screen.queryByRole('button')).toBeNull();
  });

  it('can be controlled', () => {
    const onOpenChange = vi.fn();
    render(
      <Step title="Work" open={false} onOpenChange={onOpenChange}>
        body
      </Step>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Work' }));
    expect(onOpenChange).toHaveBeenCalledWith(true);
    expect(screen.queryByText('body')).toBeNull();
  });
});
