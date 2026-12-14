// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { describe, it, expect, vi, beforeAll, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, fireEvent, waitFor } from '@testing-library/react';
import { DebugSettings } from './DebugSettings';

beforeAll(() => {
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addListener: vi.fn(),
        removeListener: vi.fn(),
        addEventListener: vi.fn(),
        removeEventListener: vi.fn(),
        dispatchEvent: vi.fn(),
      }),
    });
  }
});

const mockGetAiFailures = vi.fn();
const mockToast = vi.fn();

vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mockToast }) }));
vi.mock('@/lib/api', () => ({
  api: {
    getAiFailures: (...args: unknown[]) => mockGetAiFailures(...args),
  },
}));

describe('DebugSettings', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  afterEach(() => {
    cleanup();
  });

  it('surfaces load errors with a Retry button instead of claiming no failures recorded', async () => {
    mockGetAiFailures.mockRejectedValueOnce(new Error('500 internal error'));
    render(<DebugSettings />);

    const banner = await screen.findByTestId('debug-failures-error');
    expect(banner.textContent).toContain('500 internal error');
    expect(screen.queryByText(/No AI failures recorded/i)).toBeNull();

    mockGetAiFailures.mockResolvedValueOnce({
      failures: [],
      stats: [],
      total_count: 0,
    });
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

    await waitFor(() => {
      expect(screen.getByText(/No AI failures recorded/i)).toBeTruthy();
    });
  });

  it('attaches a formatted UTC tooltip on failure timestamps', async () => {
    mockGetAiFailures.mockResolvedValueOnce({
      failures: [
        {
          id: 'fail-1',
          agent_type: 'query',
          user_request: 'show failed logins',
          generated_query: 'class_uid=3002',
          error_message: 'syntax error',
          error_type: 'parse',
          retry_count: 1,
          was_resolved: false,
          created_at: '2026-12-05T14:30:00Z',
        },
      ],
      stats: [
        {
          agent_type: 'query',
          total_failures: 1,
          resolved_count: 0,
          avg_retries: 1,
        },
      ],
      total_count: 1,
    });

    render(<DebugSettings />);
    await screen.findByText('show failed logins');
    const timeCell = screen.getByTitle(/UTC/);
    expect(timeCell.getAttribute('title')).toContain('2026');
    expect(timeCell.getAttribute('title')).toContain('UTC');
  });
});
