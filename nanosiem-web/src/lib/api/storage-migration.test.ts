// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it, vi } from 'vitest';
import { StorageMigrationApi } from './storage-migration';

describe('StorageMigrationApi.dismiss', () => {
  it('POSTs the persistent decommission-banner dismissal', async () => {
    const request = vi.fn().mockResolvedValue({ status: 'completed', decommission_dismissed: true });
    const api = new StorageMigrationApi(request as never);

    const resp = await api.dismiss({ source_table: 'ocsf_logs' });
    expect(resp.decommission_dismissed).toBe(true);
    expect(request).toHaveBeenCalledWith('/api/admin/storage-migration/dismiss', {
      method: 'POST',
      body: JSON.stringify({ source_table: 'ocsf_logs' }),
    });

    await api.dismiss();
    expect(request).toHaveBeenLastCalledWith('/api/admin/storage-migration/dismiss', {
      method: 'POST',
      body: '{}',
    });
  });
});
