// SPDX-License-Identifier: AGPL-3.0-or-later

import { useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { useAuthOptional } from '@/contexts/AuthContext';
import { DropdownMenuSeparator } from '@/components/ui/dropdown-menu';

/**
 * Displays the current NanoSIEM version in a compact format.
 * Fetches from /health/detailed (authenticated, requires `settings:system`
 * per NAN-2070). Designed to sit in the user dropdown at the bottom of the
 * sidebar; non-privileged roles skip the fetch cleanly rather than firing 403s.
 */
export function VersionBadge({ withSeparator = false }: { withSeparator?: boolean } = {}) {
  const auth = useAuthOptional();
  const canReadDetailedHealth = Boolean(auth?.hasPermission('settings:system'));
  const { data } = useQuery({
    queryKey: ['version'],
    queryFn: () => api.getVersion(),
    enabled: canReadDetailedHealth,
    staleTime: 5 * 60 * 1000, // cache for 5 minutes
    retry: false,
  });

  if (!data?.version) return null;

  return (
    <>
      {withSeparator && <DropdownMenuSeparator />}
      <div className="px-2 py-1 text-[10.5px] font-mono text-muted-foreground/80 flex items-center justify-between">
        <span>nano v{data.version}</span>
      </div>
    </>
  );
}
