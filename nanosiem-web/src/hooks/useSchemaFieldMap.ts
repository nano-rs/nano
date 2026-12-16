// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * useSchemaFieldMap — the active deployment's profile-aware field map
 * (NAN-4903). Reads the schema discriminator from `GET /api/schema/fields`
 * (shared React Query cache key with `useSchemaEntityMap`, fetched once per
 * session) and returns the bound helpers from `@/lib/schema-fields`.
 *
 * The frontend never guesses the tenant's schema. Until the API answers — or
 * while it is failing — the map is `unresolved`: callers must not build a query
 * from it. Buttons disable on `unresolved`; click handlers wrap themselves in
 * `guard(fn)`, which refuses with an error toast (and kicks a refetch) instead
 * of running. A failed fetch keeps retrying in the background.
 */

import { useCallback, useContext, useMemo, useSyncExternalStore } from 'react';
import { QueryClientContext, useQuery } from '@tanstack/react-query';
import { api } from '@/lib/api';
import { toast } from '@/hooks/use-toast';
import {
  UNRESOLVED_SCHEMA_PROFILE,
  schemaFieldMap,
  toSchemaProfile,
  type SchemaFieldMap,
} from '@/lib/schema-fields';

export const SCHEMA_FIELDS_QUERY_KEY = ['schema-fields'] as const;

/** Retry cadence while `/api/schema/fields` is failing. */
const ERROR_REFETCH_MS = 10_000;

export interface SchemaFieldMapState extends SchemaFieldMap {
  /** The profile is known; queries may be built. */
  ready: boolean;
  /** Not known yet (loading) or unavailable (error): build no queries. */
  unresolved: boolean;
  /** The last fetch failed; a retry is scheduled. */
  error: boolean;
  /** Why actions are disabled, for a title/tooltip; null once ready. */
  unresolvedReason: string | null;
  /** Refetch the profile now. */
  retry: () => void;
  /**
   * Wrap a query-producing action. While unresolved it shows an error toast,
   * triggers a refetch, and does NOT run `fn`.
   */
  guard: <A extends unknown[]>(fn: (...args: A) => void) => (...args: A) => void;
}

export const SCHEMA_PROFILE_LOADING_REASON = 'Loading the schema profile…';
export const SCHEMA_PROFILE_ERROR_REASON = 'Schema profile unavailable. Retrying…';

export function useSchemaFieldMap(): SchemaFieldMapState {
  const { data, isError, refetch } = useQuery({
    queryKey: SCHEMA_FIELDS_QUERY_KEY,
    queryFn: () => api.getSchemaFields(),
    staleTime: Infinity,
    gcTime: Infinity,
    refetchInterval: (query) => (query.state.status === 'error' ? ERROR_REFETCH_MS : false),
  });
  const resolved = toSchemaProfile(data?.schema);
  const ready = resolved !== null;
  const error = !ready && isError;
  const unresolvedReason = ready ? null : error ? SCHEMA_PROFILE_ERROR_REASON : SCHEMA_PROFILE_LOADING_REASON;

  const retry = useCallback(() => {
    void refetch();
  }, [refetch]);

  const guard = useCallback(
    <A extends unknown[]>(fn: (...args: A) => void) =>
      (...args: A) => {
        if (ready) {
          fn(...args);
          return;
        }
        toast({
          title: 'Schema profile not loaded',
          description: `${unresolvedReason} The action was not run, so no query was built against a guessed schema.`,
          variant: 'destructive',
        });
        retry();
      },
    [ready, unresolvedReason, retry],
  );

  return useMemo(
    () => ({
      ...schemaFieldMap(resolved ?? UNRESOLVED_SCHEMA_PROFILE),
      ready,
      unresolved: !ready,
      error,
      unresolvedReason,
      retry,
      guard,
    }),
    [resolved, ready, error, unresolvedReason, retry, guard],
  );
}

/**
 * Lightweight, provider-safe check for whether the active deployment schema is
 * OCSF (`true`) vs UDM (`false`). Subscribes reactively to the shared
 * `['schema-fields']` React Query cache when mounted inside a
 * `<QueryClientProvider>`, and gracefully defaults to `true` in isolated unit
 * tests rendered without one.
 */
export function useIsOcsfOptional(override?: boolean): boolean {
  const queryClient = useContext(QueryClientContext);
  const subscribe = useCallback(
    (onStoreChange: () => void) => {
      if (!queryClient || override !== undefined) return () => {};
      return queryClient.getQueryCache().subscribe((event) => {
        const key = event?.query?.queryKey;
        if (Array.isArray(key) && key[0] === SCHEMA_FIELDS_QUERY_KEY[0]) {
          onStoreChange();
        }
      });
    },
    [queryClient, override],
  );
  const getSnapshot = useCallback(() => {
    if (override !== undefined) return override;
    if (!queryClient) return true;
    const cached = queryClient.getQueryData<{ schema?: string }>(SCHEMA_FIELDS_QUERY_KEY);
    return cached?.schema !== 'udm';
  }, [queryClient, override]);
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}

type SchemaFieldsCachePayload = {
  schema?: string;
  fields?: ReadonlyArray<{ name: string }>;
};

const knownSchemaFieldsCache = new WeakMap<SchemaFieldsCachePayload, ReadonlySet<string>>();

/**
 * Lightweight, provider-safe reader for the active OCSF deployment's known
 * schema field names from the shared `['schema-fields']` React Query cache.
 * Memoizes one `ReadonlySet<string>` per cached response reference so table
 * cells / `FieldValueMenu` never create duplicate query subscriptions or
 * per-cell `Set` allocations.
 */
export function useKnownSchemaFieldsOptional(
  override?: ReadonlySet<string>,
): ReadonlySet<string> | undefined {
  const queryClient = useContext(QueryClientContext);
  const subscribe = useCallback(
    (onStoreChange: () => void) => {
      if (!queryClient || override !== undefined) return () => {};
      return queryClient.getQueryCache().subscribe((event) => {
        const key = event?.query?.queryKey;
        if (Array.isArray(key) && key[0] === SCHEMA_FIELDS_QUERY_KEY[0]) {
          onStoreChange();
        }
      });
    },
    [queryClient, override],
  );
  const getSnapshot = useCallback((): ReadonlySet<string> | undefined => {
    if (override !== undefined) return override;
    if (!queryClient) return undefined;
    const cached = queryClient.getQueryData<SchemaFieldsCachePayload>(SCHEMA_FIELDS_QUERY_KEY);
    if (!cached || cached.schema === 'udm' || !cached.fields?.length) return undefined;
    let set = knownSchemaFieldsCache.get(cached);
    if (!set) {
      set = new Set(cached.fields.map((f) => f.name));
      knownSchemaFieldsCache.set(cached, set);
    }
    return set;
  }, [queryClient, override]);
  return useSyncExternalStore(subscribe, getSnapshot, getSnapshot);
}
