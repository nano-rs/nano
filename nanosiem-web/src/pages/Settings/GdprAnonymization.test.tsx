// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { cleanup, render, screen, fireEvent, waitFor, act } from '@testing-library/react';
import { GdprAnonymizationPage } from './GdprAnonymization';

const mockRefetch = vi.fn();
const mockToast = vi.fn();
const mockSubmitGdprRequest = vi.fn();
const mockExecuteGdprRequest = vi.fn();

let mockRequestsState: {
  data: { requests: any[]; total: number } | null;
  loading: boolean;
  error: Error | null;
  refetch: ReturnType<typeof vi.fn>;
};

vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: vi.fn() }));
vi.mock('@/hooks/useBreadcrumbTitle', () => ({ useBreadcrumbTitle: vi.fn() }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: mockToast }) }));
vi.mock('@/hooks/use-api', () => ({
  useGdprRequests: () => mockRequestsState,
}));
vi.mock('@/components/ui/term', () => ({
  Term: ({ children }: { children: React.ReactNode }) => <span>{children}</span>,
}));
vi.mock('@/lib/api', () => ({
  api: {
    submitGdprRequest: (...args: unknown[]) => mockSubmitGdprRequest(...args),
    executeGdprRequest: (...args: unknown[]) => mockExecuteGdprRequest(...args),
  },
}));

describe('GdprAnonymizationPage', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockRequestsState = {
      data: { requests: [], total: 0 },
      loading: false,
      error: null,
      refetch: mockRefetch,
    };
  });

  afterEach(() => {
    cleanup();
    vi.useRealTimers();
  });

  it('explains erasure in plain English without exposing storage-engine internals (UI-019)', () => {
    render(<GdprAnonymizationPage />);
    expect(
      screen.getByText(
        /This hides the person's details from search right away, then removes them from storage\. We keep only a scrambled fingerprint as proof\./i,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/tombstone/i)).toBeNull();
    expect(screen.queryByText(/salted hash/i)).toBeNull();
    expect(screen.queryByText(/nanostore/i)).toBeNull();
    expect(screen.queryByText(/ClickHouse/i)).toBeNull();
  });

  it('shows an error banner with Retry when listing requests fails', () => {
    mockRequestsState = {
      data: null,
      loading: false,
      error: new Error('503 Service Unavailable'),
      refetch: mockRefetch,
    };
    render(<GdprAnonymizationPage />);
    expect(screen.getByTestId('gdpr-requests-error')).toBeTruthy();
    expect(screen.getByText(/503 Service Unavailable/)).toBeTruthy();
    expect(screen.queryByText(/No anonymization requests yet/i)).toBeNull();

    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(mockRefetch).toHaveBeenCalledTimes(1);
  });

  it('resets the form and refetches when closing the preview dialog with Close', async () => {
    mockSubmitGdprRequest.mockResolvedValue({
      request_id: '01950000-0000-7000-8000-000000000001',
      identifier_type: 'username',
      status: 'pending',
      estimated_logs: 13,
      estimated_identity_observations: 0,
      estimated_cloud_activity: 4,
      estimated_user_registry: 1,
      limitations: [],
    });

    render(<GdprAnonymizationPage />);
    const input = screen.getByPlaceholderText('jdoe') as HTMLInputElement;
    fireEvent.change(input, { target: { value: 'alice' } });
    fireEvent.click(screen.getByRole('button', { name: /Submit request/i }));

    await waitFor(() => {
      expect(screen.getByText('Anonymization request created')).toBeTruthy();
    });
    expect(screen.getByText('Logs (non-cloud)')).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Close' }));

    await waitFor(() => {
      expect(mockRefetch).toHaveBeenCalled();
      expect(input.value).toBe('');
    });
  });

  it('polls while any request is in running status', () => {
    vi.useFakeTimers();
    mockRequestsState = {
      data: {
        requests: [
          {
            id: '01950000-0000-7000-8000-000000000002',
            identifier_type: 'email',
            identifier_hash: 'abc',
            status: 'running',
            logs_affected: 5,
            identity_observations_affected: 0,
            cloud_activity_affected: 2,
            user_registry_affected: 1,
            mutation_ids: [],
            justification: null,
            error_message: null,
            requested_by: null,
            created_at: '2026-01-01T00:00:00Z',
            started_at: '2026-01-01T00:00:01Z',
            completed_at: null,
          },
        ],
        total: 1,
      },
      loading: false,
      error: null,
      refetch: mockRefetch,
    };

    render(<GdprAnonymizationPage />);
    act(() => {
      vi.advanceTimersByTime(3100);
    });
    expect(mockRefetch).toHaveBeenCalledTimes(1);
  });

  it('shows what a completed request left alone', () => {
    const note = 'Not erased: 2 matching baseline packet(s) attached to cases';
    mockRequestsState = {
      data: {
        requests: [
          {
            id: '01950000-0000-7000-8000-000000000003',
            identifier_type: 'email',
            identifier_hash: 'abc',
            status: 'completed',
            logs_affected: 5,
            identity_observations_affected: 0,
            cloud_activity_affected: 0,
            user_registry_affected: 0,
            mutation_ids: ['case_packets_skipped_unknown_owner:2'],
            justification: null,
            error_message: note,
            requested_by: null,
            created_at: '2026-01-01T00:00:00Z',
            started_at: '2026-01-01T00:00:01Z',
            completed_at: '2026-01-01T00:00:02Z',
          },
        ],
        total: 1,
      },
      loading: false,
      error: null,
      refetch: mockRefetch,
    };
    render(<GdprAnonymizationPage />);
    expect(screen.getByText(note)).toBeTruthy();
  });
});
