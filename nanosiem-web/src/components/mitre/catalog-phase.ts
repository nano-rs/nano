// SPDX-License-Identifier: AGPL-3.0-or-later

// What the MITRE Coverage page shows while the ATT&CK catalog is empty.

import type { MitreSyncState } from '@/hooks/useMitreData';

export function catalogEmptyPhase(
  syncState: MitreSyncState | null,
  catalogError: string | null,
  catalogLoading: boolean,
): 'syncing' | 'error' | 'unavailable' {
  // A failed catalog request is an error, not "syncing" — without a sync
  // state the page used to spin on "catalog syncing…" forever.
  if (catalogError) return 'error';
  if (syncState?.status === 'failed') return 'unavailable';
  if (syncState == null) return catalogLoading ? 'syncing' : 'unavailable';
  if (syncState.status === 'syncing' || syncState.last_success_at == null) return 'syncing';
  return 'unavailable';
}
