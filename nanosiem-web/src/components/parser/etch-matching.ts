// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Shared canonical slug/parser matching between Log Sources and Etch parsers (`NAN-6185`).
 */

import type { LogSource } from '@/lib/api';
import { isGenericTransportSourceType, safeNonBlankLogSourceName } from '@/lib/log-source-lanes';

/** Strip trailing `_ocsfauto` or `_ocsf` suffixes and lowercase for canonical comparison. */
export function canonicalEtchSlug(raw: string): string {
  const lower = raw.trim().toLowerCase();
  if (lower.endsWith('_ocsfauto')) return lower.slice(0, -'_ocsfauto'.length);
  if (lower.endsWith('_ocsf')) return lower.slice(0, -'_ocsf'.length);
  return lower;
}

/** Expand a source slug into its exact + canonical variants (`foo`, `foo_ocsf`, `foo_ocsfauto`). */
export function etchSlugVariants(raw: string): string[] {
  const lower = raw.trim().toLowerCase();
  if (!lower) return [];
  const base = canonicalEtchSlug(lower);
  return Array.from(new Set([lower, base, `${base}_ocsf`, `${base}_ocsfauto`]));
}

/** Collect all route/type slugs associated with a LogSource. */
export function logSourceEtchSlugs(
  source: Pick<LogSource, 'source_type' | 'match_values'> & Partial<Pick<LogSource, 'name'>>,
): Set<string> {
  const out = new Set<string>();
  const matchValues = (source.match_values ?? []).map((v) => v.trim()).filter((v) => v.length > 0);
  const raw: string[] = [...matchValues];
  const sourceTypeIsGeneric = isGenericTransportSourceType(canonicalEtchSlug(source.source_type ?? ''));
  if (source.source_type && !sourceTypeIsGeneric) {
    raw.push(source.source_type);
  }
  if (matchValues.length === 0 && sourceTypeIsGeneric) {
    const safe = safeNonBlankLogSourceName(source.name);
    if (safe) {
      raw.push(safe);
    }
  }
  if (raw.length === 0 && source.source_type?.trim()) {
    raw.push(source.source_type);
  }
  for (const s of raw) {
    if (!s) continue;
    for (const v of etchSlugVariants(s)) {
      out.add(v);
    }
  }
  return out;
}

/** True when a parser name or source_type matches any of the target source slugs. */
export function matchesEtchSource(
  candidateNames: Array<string | null | undefined>,
  targetSlugs: Set<string>,
): boolean {
  if (targetSlugs.size === 0) return false;
  for (const name of candidateNames) {
    if (!name) continue;
    for (const variant of etchSlugVariants(name)) {
      if (targetSlugs.has(variant)) return true;
    }
  }
  return false;
}

/** True when a parser name or source_type belongs to a single scoped source slug. */
export function matchesScopedSource(
  candidateNames: Array<string | null | undefined>,
  scopeSlug: string,
): boolean {
  return matchesEtchSource(candidateNames, new Set(etchSlugVariants(scopeSlug)));
}
