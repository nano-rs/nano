// SPDX-License-Identifier: AGPL-3.0-or-later
import { expect, it, vi } from 'vitest';
import { SearchApi } from './search';

vi.mock('../authenticated-fetch.ts', () => ({ authenticatedFetch: vi.fn() }));

const bodyOf = (request: ReturnType<typeof vi.fn>, call = 0) =>
  JSON.parse(((request.mock.calls[call] as unknown as [string, RequestInit])[1].body as string) ?? '{}');

it('sends the dataset with /api/search/log for non-logs rows (NAN-6140)', async () => {
  const request = vi.fn(async () => ({ event: null }));
  const search = new SearchApi(request as never);
  await search.fetchLog('id-1', undefined, 'findings', undefined, 'signals');
  expect(bodyOf(request)).toEqual({ id: 'id-1', source_type: 'findings', dataset: 'signals' });
  await search.fetchLog('id-2', undefined, undefined, undefined, 'logs');
  expect(bodyOf(request, 1)).toEqual({ id: 'id-2' });
  await search.fetchLog('id-3');
  expect(bodyOf(request, 2).dataset).toBeUndefined();
});
