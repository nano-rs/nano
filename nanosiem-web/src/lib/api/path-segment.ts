// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * One value as one segment of an API path. Ids arrive decoded from the page URL,
 * so `../../x/approve?` in a case link would otherwise pick another endpoint with
 * the analyst's session (NAN-6321). `.` and `..` survive encoding:
 * `assertSafeApiPath` refuses those when the request is sent.
 */
export function pathSegment(value: string | number): string {
  return encodeURIComponent(String(value));
}

/**
 * Last check before a request leaves: a path that the browser would resolve to a
 * different one (`..`, `%2e%2e`, a backslash) is refused whatever built it.
 */
export function assertSafeApiPath(endpoint: string): void {
  const path = endpoint.split(/[?#]/, 1)[0];
  if (/[\\\t\r\n]/.test(path) || /(?:^|\/)(?:\.|%2e){1,2}(?:\/|$)/i.test(path)) {
    throw new Error('Invalid id in the address.');
  }
}
