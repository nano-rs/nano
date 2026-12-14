// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * Short display form of an alert id: `alert_` + the LAST 6 characters of the
 * typeid suffix. The leading characters of a UUIDv7 typeid encode its
 * timestamp, so alerts raised in the same burst share them; the tail is the
 * random part that tells them apart. The full id belongs in a `title`.
 */
export function shortAlertId(id: string): string {
  if (id.startsWith('alert_')) {
    const suffix = id.slice('alert_'.length);
    return `alert_${suffix.slice(-6)}`;
  }
  return id.length > 12 ? id.slice(-12) : id;
}
