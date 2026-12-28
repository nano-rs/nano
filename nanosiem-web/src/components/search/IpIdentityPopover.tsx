// SPDX-License-Identifier: AGPL-3.0-or-later

import React from 'react';
import { useQuery } from '@tanstack/react-query';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { Monitor } from 'lucide-react';
import { LoadingIcon } from '@/components/icons/LoadingIcon';
import { api } from '@/lib/api';
import { formatUTC } from '@/lib/date-utils';
import type { IdentityResolveResponse } from '@/lib/api/types';
import { IdentityConfidenceGuard } from './IdentityConfidenceGuard';
import { normalizeIdentityResolve } from './identity-confidence';

interface IpIdentityPopoverProps {
  ip: string;
  timestamp?: string;
}

export function IpIdentityPopover({ ip, timestamp }: IpIdentityPopoverProps) {
  const [open, setOpen] = React.useState(false);

  const { data, isLoading, isError } = useQuery<IdentityResolveResponse>({
    queryKey: ['identity-resolve', ip, timestamp ?? null],
    queryFn: () => api.resolveIpIdentity(ip, timestamp),
    enabled: open,
    staleTime: 5 * 60 * 1000, // 5 minutes
  });

  const resolved = React.useMemo(() => normalizeIdentityResolve(data), [data]);

  return (
    <Popover open={open} onOpenChange={setOpen}>
      <PopoverTrigger asChild>
        <button
          type="button"
          onClick={(e) => e.stopPropagation()}
          className="inline-flex items-center justify-center w-4 h-4 rounded hover:bg-muted text-muted-foreground hover:text-foreground transition-colors opacity-0 group-hover:opacity-100 shrink-0"
          title="Resolve IP identity"
          aria-label={`Resolve identity for ${ip}`}
        >
          <Monitor className="w-3 h-3" strokeWidth={1.75} />
        </button>
      </PopoverTrigger>
      <PopoverContent
        className="w-80 p-0 overflow-hidden"
        side="top"
        align="start"
        onClick={(e) => e.stopPropagation()}
      >
        {isLoading && (
          <div className="flex items-center gap-2 p-3 text-muted-foreground text-xs">
            <LoadingIcon variant="tail" className="w-3 h-3" />
            <span>Resolving identity...</span>
          </div>
        )}

        {isError && (
          <p className="p-3 text-xs text-destructive">Failed to resolve identity</p>
        )}

        {data && !resolved && (
          <div className="p-3 text-center">
            <p className="search-console-section-header justify-center"><Monitor />Identity Resolve</p>
            <p className="mt-3 text-xs text-foreground">No identity mapping returned</p>
          </div>
        )}

        {resolved && (
          <div>
            <div className="border-b border-border px-3 py-2">
              <div className="search-console-section-header"><Monitor />Identity Resolve</div>
              <div className="search-console-section-meta mt-1 font-mono">{ip}</div>
            </div>
            <div className="space-y-2.5 p-3">
              {/* Hostname */}
              {resolved.hostname && (
                <div>
                  <p className="search-console-section-meta mb-0.5">Hostname</p>
                  <p className="text-[12.5px] font-mono text-foreground truncate">{resolved.hostname}</p>
                </div>
              )}

              {/* User */}
              {resolved.user && (
                <div>
                  <p className="search-console-section-meta mb-0.5">User</p>
                  <p className="text-[12.5px] font-mono text-foreground truncate">
                    {resolved.display_name ? `${resolved.display_name} (${resolved.user})` : resolved.user}
                  </p>
                  {(resolved.department || resolved.title) && (
                    <p className="text-[11px] text-muted-foreground truncate">
                      {[resolved.title, resolved.department].filter(Boolean).join(' · ')}
                    </p>
                  )}
                </div>
              )}

              {/* Confidence + Source Provenance + Reassignment Guard + Competing Candidates */}
              <IdentityConfidenceGuard guard={resolved} compact />

              {/* Observed at / Last seen */}
              {resolved.observed_at && (
                <p className="text-[10px] font-mono text-muted-foreground">
                  Observed {formatUTC(resolved.observed_at)}
                </p>
              )}
            </div>
          </div>
        )}
      </PopoverContent>
    </Popover>
  );
}
