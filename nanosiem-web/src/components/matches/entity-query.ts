// SPDX-License-Identifier: AGPL-3.0-or-later
import { buildMultiFieldFilter, type SchemaProfileId, type SemanticField } from '@/lib/schema-fields';
import { nplQuotedBody } from '@/lib/npl-quote';
import type { MatchEntity } from './helpers';
import { isUnresolvedEntity } from './search-query';

// Build an nPL query that filters on a specific entity, on the indexed entity
// columns rather than the message body.
//
// NAN-1656: emit ONLY the ACTIVE schema profile's real columns — OR-ing the
// inactive profile's names resolves them to unindexed `ext` JSON lookups and
// defeats the bloom index (a 7-day full scan on Saturn). NAN-4903: the columns
// come from the profile-aware field map.
const ENTITY_QUERY_CONCEPTS: Partial<Record<MatchEntity['type'], readonly SemanticField[]>> = {
  user: ['user'],
  role: ['user'],
  service: ['user'],
  host: ['host', 'destHost'],
  ip: ['srcIp', 'destIp'],
};

// OCSF identities beyond the name: email and uid, actor and subject user.
const OCSF_USER_EXTRA_COLUMNS = ['actor.user.email_addr', 'actor.user.uid', 'user.email_addr', 'user.uid'] as const;

export const isIdentityType = (t: MatchEntity['type']) => t === 'user' || t === 'role' || t === 'service';

/**
 * The 7-day entity search. `null` for the unresolved placeholder (no
 * `"unknown"` free-text scans) and for an empty value.
 */
export function entitySearchQuery(entity: MatchEntity, profile: SchemaProfileId): string | null {
  if (isUnresolvedEntity(entity)) return null;
  const raw = (entity.raw || entity.label || '').trim();
  if (!raw) return null;
  // NAN-2184: double backslashes and strip `"` — nPL has no `\"` escape.
  const escaped = nplQuotedBody(raw);
  if (isIdentityType(entity.type) && raw.startsWith('arn:')) {
    // OCSF carries the ARN as the actor uid (or name); UDM as user_identity.arn.
    return profile === 'ocsf'
      ? `(actor.user.uid="${escaped}" OR actor.user.name="${escaped}")`
      : `user_identity.arn="${escaped}"`;
  }
  const concepts = ENTITY_QUERY_CONCEPTS[entity.type];
  // Fall back to a free-text search on the raw value.
  if (!concepts) return `"${escaped}"`;
  const extra = profile === 'ocsf' && isIdentityType(entity.type) ? OCSF_USER_EXTRA_COLUMNS : [];
  return buildMultiFieldFilter(profile, concepts, raw, extra);
}

