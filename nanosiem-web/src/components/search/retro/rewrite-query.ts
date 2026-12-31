// SPDX-License-Identifier: AGPL-3.0-or-later

import { findStage } from '@/lib/npl-pipeline';
import { nplQuoted } from '@/lib/npl-quote';

export type RetroViewId = 'summary' | 'list' | 'asset' | 'user';

/**
 * Rewrite the `| retro` segment of the running query for a view-switcher pick.
 * - summary: drop any `in [..]`/`feed()` source AND the `by …` axis suffix.
 * - list:    keep the source (or fall back to ioc=<indicator>), drop `by …`.
 * - asset/user: keep everything, set the `by <axis>` suffix.
 */
export function rewriteRetroQuery(
  query: string | undefined,
  pick: RetroViewId,
  indicator: string | null
): string | null {
  if (!query) return null;
  const stage = findStage(query, 'retro');
  if (!stage) return null;

  // head = everything before `| retro` (the ioc source clause).
  const head = query.slice(0, stage.start).trim();

  if (pick === 'summary') {
    // Collapse to a single-indicator hunt. Prefer the known indicator; else the
    // existing `ioc=…` clause; else leave the head as-is (server resolves).
    // NAN-6140: the value is always re-quoted (`nplQuoted`) — an email, URL
    // or a value with spaces breaks the unquoted value grammar.
    const iocEq = head.match(/ioc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^"'\s|]+))/i);
    const fromHead = iocEq ? (iocEq[1] ?? iocEq[2] ?? iocEq[3] ?? null) : null;
    const value = indicator || fromHead;
    const base = value ? `ioc=${nplQuoted(value)}` : head || 'ioc';
    return `${base} | retro`;
  }

  // list / asset / user keep the source clause from the head.
  const base = head || (indicator ? `ioc=${nplQuoted(indicator)}` : 'ioc');
  if (pick === 'list') return `${base} | retro`;
  return `${base} | retro by ${pick}`;
}
