// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { CopyInlineButton, CopyTextActionButton } from './CopyInlineButton';

describe('CopyInlineButton & CopyTextActionButton', () => {
  const writeText = vi.fn();
  const originalExecCommand = document.execCommand;

  beforeEach(() => {
    writeText.mockReset();
    Object.assign(navigator, { clipboard: { writeText } });
  });

  afterEach(() => {
    cleanup();
    document.execCommand = originalExecCommand;
  });

  it('copies text and announces success in the external live region', async () => {
    writeText.mockResolvedValue(undefined);
    render(<CopyInlineButton value="10.10.1.20" label="Src IP" alwaysVisible />);

    const btn = screen.getByRole('button', { name: 'Copy Src IP' });
    fireEvent.click(btn);

    await waitFor(() => {
      expect(writeText).toHaveBeenCalledWith('10.10.1.20');
      expect(btn.hasAttribute('data-copied')).toBe(true);
      expect(screen.getByRole('status').textContent).toContain('Src IP copied');
    });
  });

  it('surfaces failure state and status announcement when clipboard APIs fail', async () => {
    writeText.mockRejectedValue(new Error('Permission denied'));
    document.execCommand = vi.fn().mockReturnValue(false);

    render(
      <div>
        <CopyInlineButton value="10.10.1.20" label="Src IP" alwaysVisible />
        <CopyTextActionButton
          getValue={() => '{"ok":true}'}
          label="Copy JSON"
          data-testid="lazy-copy"
        />
      </div>,
    );

    const inlineBtn = screen.getByRole('button', { name: 'Copy Src IP' });
    fireEvent.click(inlineBtn);

    await waitFor(() => {
      expect(inlineBtn.hasAttribute('data-failed')).toBe(true);
      expect(inlineBtn.getAttribute('title')).toBe('Copy failed');
    });

    const lazyBtn = screen.getByTestId('lazy-copy');
    fireEvent.click(lazyBtn);

    await waitFor(() => {
      expect(lazyBtn.hasAttribute('data-failed')).toBe(true);
      expect(lazyBtn.textContent).toContain('Copy failed');
    });

    const liveRegions = screen.getAllByRole('status');
    expect(liveRegions.some((r) => r.textContent?.includes('Failed to copy Src IP'))).toBe(true);
    expect(liveRegions.some((r) => r.textContent?.includes('Copy failed'))).toBe(true);
  });

  it('evaluates getValue lazily only when CopyTextActionButton is clicked', async () => {
    writeText.mockResolvedValue(undefined);
    const getValue = vi.fn(() => '[{"id":"ev_1"}]');

    render(
      <CopyTextActionButton
        getValue={getValue}
        label="Copy all events (JSON)"
        copiedLabel="Copied JSON"
        data-testid="lazy-btn"
      />,
    );

    expect(getValue).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('lazy-btn'));

    await waitFor(() => {
      expect(getValue).toHaveBeenCalledTimes(1);
      expect(writeText).toHaveBeenCalledWith('[{"id":"ev_1"}]');
      expect(screen.getByTestId('lazy-btn').textContent).toContain('Copied JSON');
    });
  });
});
