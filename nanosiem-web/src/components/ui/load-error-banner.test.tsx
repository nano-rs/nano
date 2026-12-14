// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { LoadErrorBanner } from './load-error-banner';

describe('LoadErrorBanner', () => {
  afterEach(cleanup);

  it('shows the error and retries', () => {
    const onRetry = vi.fn();
    render(<LoadErrorBanner what="dashboards" error={{ status: 500, message: 'boom' }} onRetry={onRetry} />);
    expect(screen.getByRole('alert').textContent).toContain('Could not load dashboards');
    expect(screen.getByText('boom')).toBeTruthy();
    fireEvent.click(screen.getByRole('button', { name: /retry/i }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it('says a 403 is a permission problem and offers no retry', () => {
    render(<LoadErrorBanner what="log sources" error={{ status: 403, message: 'Forbidden' }} onRetry={() => {}} />);
    expect(screen.getByText(/does not have permission/)).toBeTruthy();
    expect(screen.queryByRole('button', { name: /retry/i })).toBeNull();
  });
});
