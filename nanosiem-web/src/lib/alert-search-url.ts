// SPDX-License-Identifier: AGPL-3.0-or-later

import { parseSearchDataset } from '@/lib/api/types';
import { withDatasetPrefix } from '@/lib/dataset-prefix';

/**
 * The Search URL for an nPL query on `dataset`. A non-logs dataset is kept
 * twice over, as the query's leading `dataset=` token and as the fragment's
 * `dataset` param, so the query runs where the rule runs.
 */
export function searchUrlFor(query: string, dataset?: string | null): string {
  const ds = dataset ? parseSearchDataset(dataset) : null;
  const params = new URLSearchParams();
  params.set('q', ds && ds !== 'logs' ? withDatasetPrefix(query, ds) : query);
  if (ds && ds !== 'logs') params.set('dataset', ds);
  return `/search#${params.toString()}`;
}
