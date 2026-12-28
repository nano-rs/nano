// SPDX-License-Identifier: AGPL-3.0-or-later

import { enclaveStorageKey } from '@/lib/enclave-isolation';

export const PINNED_SEARCHES_KEY = 'nanosiem-saved-queries-pinned';
const LEGACY_PINNED_SEARCHES_KEY = 'nanosiem_pinned_searches';
export const PINNED_SEARCHES_EVENT = 'nanosiem-pinned-searches-changed';

function parseStringArray(raw: string | null): string[] {
  if (!raw) return [];
  try {
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [];
  } catch {
    return [];
  }
}

/**
 * Load pinned saved-search IDs from localStorage, migrating any entries
 * stored under the retired `nanosiem_pinned_searches` key on first read.
 */
export function loadPinnedSearchIds(): string[] {
  try {
    const canonicalKey = enclaveStorageKey(PINNED_SEARCHES_KEY);
    const legacyKey = enclaveStorageKey(LEGACY_PINNED_SEARCHES_KEY);
    const current = parseStringArray(localStorage.getItem(canonicalKey));
    const legacyRaw = localStorage.getItem(legacyKey);
    if (!legacyRaw) return current;

    const legacy = parseStringArray(legacyRaw);
    const merged = Array.from(new Set([...current, ...legacy]));
    localStorage.setItem(canonicalKey, JSON.stringify(merged));
    localStorage.removeItem(legacyKey);
    return merged;
  } catch {
    return [];
  }
}

/**
 * Persist pinned saved-search IDs and notify same-tab listeners immediately.
 */
export function savePinnedSearchIds(ids: Iterable<string>): void {
  const unique = Array.from(new Set(ids));
  try {
    localStorage.setItem(enclaveStorageKey(PINNED_SEARCHES_KEY), JSON.stringify(unique));
  } catch {
    /* ignore storage quota / privacy errors */
  }
  window.dispatchEvent(new CustomEvent<string[]>(PINNED_SEARCHES_EVENT, { detail: unique }));
}

/**
 * Subscribe to pinned saved-search updates from both same-tab edits and
 * cross-tab `storage` events.
 */
export function subscribePinnedSearchIds(onChange: (ids: string[]) => void): () => void {
  const canonicalKey = enclaveStorageKey(PINNED_SEARCHES_KEY);
  const handleCustom = (e: Event) => {
    const detail = (e as CustomEvent<string[]>).detail;
    onChange(Array.isArray(detail) ? detail : loadPinnedSearchIds());
  };
  const handleStorage = (e: StorageEvent) => {
    if (e.key === canonicalKey) {
      onChange(parseStringArray(e.newValue));
    }
  };
  window.addEventListener(PINNED_SEARCHES_EVENT, handleCustom);
  window.addEventListener('storage', handleStorage);
  return () => {
    window.removeEventListener(PINNED_SEARCHES_EVENT, handleCustom);
    window.removeEventListener('storage', handleStorage);
  };
}
