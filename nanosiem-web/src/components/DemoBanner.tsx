// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Demo mode banner
 *
 * Shown at the top of the content area when the user is a demo user.
 * Displays remaining time, a brief message, and a CTA to sign up.
 */

import { useEffect, useState } from 'react';
import { Clock, ExternalLink, X } from 'lucide-react';
import { api } from '../lib/api';
import { useAuth } from '../contexts/AuthContext';
import type { DemoSessionStatus } from '../lib/api/demo';

export function DemoBanner() {
  const { isDemoUser } = useAuth();
  const [status, setStatus] = useState<DemoSessionStatus | null>(null);
  const [dismissed, setDismissed] = useState(false);

  useEffect(() => {
    if (!isDemoUser) return;

    const fetchStatus = async () => {
      try {
        const s = await api.demo.getSessionStatus();
        setStatus(s);
      } catch {
        // Ignore — might not have demo service
      }
    };

    fetchStatus();
    const interval = setInterval(fetchStatus, 60_000); // Update every minute
    return () => clearInterval(interval);
  }, [isDemoUser]);

  if (!isDemoUser || dismissed) return null;

  const hoursLeft = status?.remaining_hours;
  const timeText = typeof hoursLeft === 'number' && Number.isFinite(hoursLeft)
    ? hoursLeft > 24
      ? `${Math.floor(hoursLeft / 24)}d ${Math.floor(hoursLeft % 24)}h remaining`
      : hoursLeft > 1
        ? `${Math.floor(hoursLeft)}h remaining`
        : `${Math.max(1, Math.floor(hoursLeft * 60))}m remaining`
    : null;

  return (
    <div className="mx-2 sm:mx-6 mt-3 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 rounded-md border border-primary/30 bg-primary/10 px-3 py-2 text-[12px]">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 min-w-0">
        {timeText && (
          <div className="flex items-center gap-1.5 text-primary">
            <Clock className="h-4 w-4" strokeWidth={1.5} />
            <span className="font-medium">{timeText}</span>
          </div>
        )}
        <span className="text-muted-foreground">
          Demo instance with sample data.
        </span>
      </div>
      <div className="flex items-center gap-2 shrink-0">
        <a
          href="https://nano.rs"
          target="_blank"
          rel="noopener noreferrer"
          className="inline-flex items-center gap-1.5 h-7 rounded-md bg-primary px-2.5 text-[12px] font-medium text-primary-foreground hover:bg-primary/90 transition-colors"
        >
          Get Full Access
          <ExternalLink className="h-3 w-3" />
        </a>
        <button
          onClick={() => setDismissed(true)}
          className="rounded p-1 text-primary hover:text-primary hover:bg-primary/10 transition-colors"
          aria-label="Dismiss banner"
        >
          <X className="h-3.5 w-3.5" />
        </button>
      </div>
    </div>
  );
}
