// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-5270: which result-row fields the search Rarity view reads artifacts from.
//
// The Rarity scatter extracts hashes/domains client-side from search rows. It
// used to read UDM names only (`dest_host`, `file_hash`, `url`, ...), but OCSF
// parsers deliberately don't populate UDM, so an OCSF search (e.g. a MITM proxy
// with thousands of hostnames) yielded zero artifacts and Rarity read "0
// unique". OCSF rows arrive with FLAT dotted keys (`dst_endpoint.hostname`)
// from the search API; nested objects are accepted too.
//
// The OCSF paths mirror what the OCSF prevalence baseline reads
// (`domain_prevalence_source_ocsf_mv`: dst_endpoint/query/url hostname;
// `hash_prevalence_source_ocsf_mv`: file / process.file hashes.sha256), plus
// the HTTP-activity URL object and the `*_unified` projections the search
// service adds. The dict keys are lowercased; callers lowercase values.
//
// NAN-5280: the six field lists below are mirrored server-side in
// nanosiem-core/src/prevalence/artifact_fields.rs (POST
// /api/prevalence/query-artifacts). nanosiem-core/tests/
// prevalence_artifact_fields_parity.rs parses these arrays and fails on drift:
// edit both together, keep the `export const X = [...] as const;` shape.

/** UDM fields carrying a file hash. */
export const UDM_HASH_FIELDS = ['file_hash', 'process_hash', 'metadata.file_hash', 'metadata.process_hash'] as const;

/** OCSF fields carrying a file hash (scalar sha256 or hash arrays). */
export const OCSF_HASH_FIELDS = [
  'file.hashes.sha256',
  'process.file.hashes.sha256',
  'actor.process.file.hashes.sha256',
  'file.hashes.value',
  'process.file.hashes.value',
  'actor.process.file.hashes.value',
  'process_hash_unified',
] as const;

/** UDM fields carrying a bare domain / hostname. */
export const UDM_DOMAIN_FIELDS = ['dest_host', 'dest_domain', 'domain', 'query', 'url_domain', 'http_host'] as const;

/** OCSF fields carrying a bare domain / hostname. */
export const OCSF_DOMAIN_FIELDS = [
  'dst_endpoint.hostname',
  'query.hostname',
  'url.hostname',
  'http_request.url.hostname',
  'url_domain_unified',
] as const;

/** UDM fields that may carry a full URL (hostname parsed out). */
export const UDM_URL_FIELDS = ['url', 'http_referrer', 'file_path'] as const;

/** OCSF fields that may carry a full URL. */
export const OCSF_URL_FIELDS = [
  'url.url_string',
  'http_request.url.url_string',
  'http_request.referrer',
  'url_unified',
] as const;

/**
 * Read `path` from a result row: the flat dotted key first (what the search
 * API returns for OCSF columns), then a nested walk. A nested walk that meets
 * an array maps the rest of the path over its elements, so the native OCSF
 * shape `file.hashes = [{algorithm_id, value}]` yields `file.hashes.value` as
 * an array of values (the same shape as the flat `file.hashes.value` column).
 */
export function readField(fields: Record<string, unknown>, path: string): unknown {
  if (path in fields) return fields[path];
  return walk(fields, path.split('.'));
}

function walk(cur: unknown, parts: string[]): unknown {
  if (parts.length === 0) return cur;
  if (Array.isArray(cur)) {
    const out = cur.flatMap((el) => {
      const v = walk(el, parts);
      return v === undefined ? [] : Array.isArray(v) ? v : [v];
    });
    return out.length > 0 ? out : undefined;
  }
  if (cur == null || typeof cur !== 'object') return undefined;
  return walk((cur as Record<string, unknown>)[parts[0]], parts.slice(1));
}

function collect(fields: Record<string, unknown>, paths: readonly string[]): unknown[] {
  const out: unknown[] = [];
  for (const p of paths) {
    const v = readField(fields, p);
    if (Array.isArray(v)) out.push(...v);
    else if (v != null && v !== '') out.push(v);
  }
  return out;
}

/** Raw (unvalidated) artifact candidates from one row, UDM + OCSF. */
export function artifactCandidates(fields: Record<string, unknown>): {
  hashes: unknown[];
  domains: unknown[];
  urls: unknown[];
} {
  return {
    hashes: collect(fields, [...UDM_HASH_FIELDS, ...OCSF_HASH_FIELDS]),
    domains: collect(fields, [...UDM_DOMAIN_FIELDS, ...OCSF_DOMAIN_FIELDS]),
    urls: collect(fields, [...UDM_URL_FIELDS, ...OCSF_URL_FIELDS]),
  };
}

// ---------------------------------------------------------------------------
// Extended OCSF prevalence artifact extraction (v2.6.1: all 8 kinds)
//
// Added below the six parity-checked arrays above so
// `nanosiem-core/tests/prevalence_artifact_fields_parity.rs` stays untouched.
// ---------------------------------------------------------------------------

/** OCSF fields carrying a destination IP address. */
export const OCSF_DST_IP_FIELDS = ['dst_endpoint.ip'] as const;

/** OCSF fields carrying a non-web source IP address. */
export const OCSF_SRC_IP_FIELDS = ['src_endpoint.ip'] as const;

/** OCSF fields carrying a web/HTTP client IP address (XFF first, then src_endpoint.ip). */
export const OCSF_WEB_SRC_IP_FIELDS = ['http_request.x_forwarded_for', 'src_endpoint.ip'] as const;

/** OCSF fields carrying an explicit eTLD+1 / registered domain. */
export const OCSF_REGISTERED_DOMAIN_FIELDS = [
  'query.registered_domain',
  'http_request.url.registered_domain',
  'dst_endpoint.domain',
] as const;

/** OCSF fields carrying a child / executed process image name or path. */
export const OCSF_PROCESS_NAME_FIELDS = [
  'process.name',
  'process.file.name',
  'process.file.path',
] as const;

/** OCSF fields carrying a parent / actor process image name or path. */
export const OCSF_PARENT_PROCESS_FIELDS = [
  'process.parent_process.name',
  'process.parent_process.file.name',
  'process.parent_process.file.path',
  'actor.process.name',
  'actor.process.file.name',
  'actor.process.file.path',
] as const;

/**
 * Normalize a process executable name or path to its lowercase basename
 * (mirrors `nano_spool::types::normalize_process_basename`).
 */
export function normalizeProcessBasename(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/^["']+|["']+$/g, '').trim();
  if (!trimmed) return null;
  const parts = trimmed.split(/[\\/]/);
  const base = (parts[parts.length - 1] ?? '').trim();
  if (!base || base.length > 128) return null;
  if (/^\d+$/.test(base)) return null;
  for (let i = 0; i < base.length; i++) {
    const code = base.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return null;
  }
  return base.toLowerCase();
}

/**
 * True when an OCSF row represents HTTP/Web/Proxy/WAF traffic whose external
 * client IP belongs in `web_src_ip` rather than general `src_ip`
 * (mirrors `nano_spool::types::is_web_prevalence_event`).
 */
export function isWebEventRow(fields: Record<string, unknown>): boolean {
  const classUid = Number(readField(fields, 'class_uid'));
  if (classUid === 4002) return true;
  const httpReq = fields.http_request;
  if (
    httpReq != null &&
    typeof httpReq === 'object' &&
    !Array.isArray(httpReq) &&
    Object.keys(httpReq as Record<string, unknown>).length > 0
  ) {
    return true;
  }
  for (const key of Object.keys(fields)) {
    if (key.startsWith('http_request.') && fields[key] != null && fields[key] !== '') {
      return true;
    }
  }
  return false;
}

const IPV4_STRICT_RE = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/;

function parsePublicIpv4(raw: string): string | null {
  const m = IPV4_STRICT_RE.exec(raw);
  if (!m) return null;
  const a = Number(m[1]);
  const b = Number(m[2]);
  const c = Number(m[3]);
  const d = Number(m[4]);
  if (
    a > 255 || b > 255 || c > 255 || d > 255 ||
    (m[1].length > 1 && m[1].startsWith('0')) ||
    (m[2].length > 1 && m[2].startsWith('0')) ||
    (m[3].length > 1 && m[3].startsWith('0')) ||
    (m[4].length > 1 && m[4].startsWith('0'))
  ) {
    return null;
  }
  if (
    a === 0 ||
    a === 10 ||
    (a === 100 && (b & 0xc0) === 64) ||
    a === 127 ||
    (a === 169 && b === 254) ||
    (a === 172 && (b & 0xf0) === 16) ||
    (a === 192 && b === 168) ||
    a >= 224
  ) {
    return null;
  }
  return `${a}.${b}.${c}.${d}`;
}

function parseIpv6Segments(raw: string): number[] | null {
  if (!raw.includes(':')) return null;
  const lower = raw.toLowerCase();
  // Strip zone ID if present (e.g. fe80::1%eth0 — link-local anyway, invalid as bare IP).
  if (lower.includes('%')) return null;
  const doubleColonParts = lower.split('::');
  if (doubleColonParts.length > 2) return null;

  const parseHalf = (half: string): number[] | null => {
    if (!half) return [];
    const tokens = half.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        // Embedded IPv4 only permitted as the final token
        if (i !== tokens.length - 1) return null;
        const m = IPV4_STRICT_RE.exec(tok);
        if (!m) return null;
        const octs = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
        if (octs.some((o) => o > 255)) return null;
        out.push((octs[0] << 8) | octs[1], (octs[2] << 8) | octs[3]);
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseHalf(doubleColonParts[0]);
  if (!left) return null;
  if (doubleColonParts.length === 1) {
    return left.length === 8 ? left : null;
  }
  const right = parseHalf(doubleColonParts[1]);
  if (!right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

/**
 * Parse, canonicalize (unwrapping `::ffff:a.b.c.d` -> IPv4), and validate that
 * `raw` is a globally routable public IPv4 or IPv6 address
 * (mirrors `nano_spool::types::canonical_public_ip`).
 */
export function canonicalPublicIp(raw: unknown): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;

  if (!trimmed.includes(':')) {
    return parsePublicIpv4(trimmed);
  }

  const segs = parseIpv6Segments(trimmed);
  if (!segs) return null;

  // Unwrap IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
  if (
    segs[0] === 0 && segs[1] === 0 && segs[2] === 0 &&
    segs[3] === 0 && segs[4] === 0 && segs[5] === 0xffff
  ) {
    const mapped = `${segs[6] >> 8}.${segs[6] & 0xff}.${segs[7] >> 8}.${segs[7] & 0xff}`;
    return parsePublicIpv4(mapped);
  }

  // Unspecified (::) and loopback (::1)
  const firstSevenZero = segs.slice(0, 7).every((s) => s === 0);
  if (firstSevenZero && (segs[7] === 0 || segs[7] === 1)) return null;
  // Multicast (ff00::/8)
  if ((segs[0] & 0xff00) === 0xff00) return null;
  // ULA (fc00::/7)
  if ((segs[0] & 0xfe00) === 0xfc00) return null;
  // Link-local (fe80::/10)
  if ((segs[0] & 0xffc0) === 0xfe80) return null;
  // RFC 3849 documentation (2001:db8::/32)
  if (segs[0] === 0x2001 && segs[1] === 0x0db8) return null;
  // NAT64 well-known (64:ff9b::/96) and local (64:ff9b:1::/48)
  if (
    segs[0] === 0x0064 &&
    segs[1] === 0xff9b &&
    ((segs[2] === 0 && segs[3] === 0 && segs[4] === 0 && segs[5] === 0) || segs[2] === 1)
  ) {
    return null;
  }

  return trimmed.toLowerCase();
}

/** True when `raw` is a valid, globally routable public IPv4 or IPv6 address. */
export function isPublicIpv4OrV6(raw: string): boolean {
  return canonicalPublicIp(raw) !== null;
}

/** Extract the first valid normalized `parent->child` process pair from one row. */
export function extractParentChildPair(fields: Record<string, unknown>): string | null {
  let child: string | null = null;
  for (const p of OCSF_PROCESS_NAME_FIELDS) {
    const norm = normalizeProcessBasename(readField(fields, p));
    if (norm) {
      child = norm;
      break;
    }
  }
  if (!child) return null;

  for (const p of OCSF_PARENT_PROCESS_FIELDS) {
    const norm = normalizeProcessBasename(readField(fields, p));
    if (norm) {
      return `${norm}->${child}`;
    }
  }
  return null;
}

function extractFirstPublicIpFromXffValue(val: unknown): string | null {
  if (Array.isArray(val)) {
    for (const item of val) {
      const pub = extractFirstPublicIpFromXffValue(item);
      if (pub) return pub;
    }
    return null;
  }
  if (typeof val !== 'string') return null;
  const trimmed = val.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        return extractFirstPublicIpFromXffValue(parsed);
      }
    } catch {
      // Malformed bracketed value — fall through to comma/bracket/quote stripping.
    }
  }
  for (const hop of trimmed.split(',')) {
    const cleaned = hop.trim().replace(/^["'[\]]+|["'[\]]+$/g, '').trim();
    const pub = canonicalPublicIp(cleaned);
    if (pub) return pub;
  }
  return null;
}

/** Extract the first valid public client IP for a web/HTTP row (XFF first, then src_endpoint.ip). */
export function extractWebSrcIp(fields: Record<string, unknown>): string | null {
  const xffIp = extractFirstPublicIpFromXffValue(readField(fields, 'http_request.x_forwarded_for'));
  if (xffIp) return xffIp;
  return canonicalPublicIp(readField(fields, 'src_endpoint.ip'));
}

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  'co.uk', 'org.uk', 'gov.uk', 'ac.uk', 'me.uk', 'net.uk',
  'com.au', 'net.au', 'org.au', 'gov.au', 'edu.au',
  'co.jp', 'ne.jp', 'or.jp', 'go.jp', 'ac.jp',
  'co.nz', 'org.nz', 'govt.nz', 'net.nz',
  'com.br', 'net.br', 'org.br', 'gov.br',
  'com.cn', 'net.cn', 'org.cn', 'gov.cn',
  'co.in', 'net.in', 'org.in', 'gov.in', 'ac.in',
  'co.za', 'org.za', 'gov.za',
  'co.kr', 'or.kr', 'go.kr',
  'com.mx', 'org.mx', 'gob.mx',
  'com.sg', 'org.sg', 'gov.sg',
  'com.hk', 'org.hk', 'gov.hk',
  'com.tw', 'org.tw', 'gov.tw',
  'com.tr', 'org.tr', 'gov.tr',
  'com.ar', 'org.ar', 'gov.ar',
  'com.pl', 'net.pl', 'org.pl',
  'co.il', 'org.il', 'gov.il',
  'co.id', 'or.id', 'go.id',
  'com.ua', 'org.ua', 'gov.ua',
  'com.my', 'org.my', 'gov.my',
  'com.vn', 'org.vn', 'gov.vn',
  'com.ph', 'org.ph', 'gov.ph',
  'com.sa', 'com.eg', 'com.ng', 'com.co', 'com.pe', 'com.ve',
  'com.pk', 'com.bd', 'com.gr', 'com.ro', 'com.pt', 'com.es', 'co.th',
  'github.io', 'cloudfront.net', 'amazonaws.com', 'azurewebsites.net',
  'appspot.com', 'herokuapp.com', 'pages.dev', 'workers.dev',
  'vercel.app', 'netlify.app', 'fly.dev',
]);

/**
 * Lightweight client-side eTLD+1 folding for subdomains (complements the
 * server's compiled Public Suffix List in `nano_spool::types::extract_registered_domain`).
 */
export function extractRegisteredDomain(raw: string): string | null {
  const norm = raw.trim().replace(/\.+$/, '').toLowerCase();
  if (!norm || norm.length > 255 || /\s/.test(norm) || !norm.includes('.')) return null;
  if (IPV4_STRICT_RE.test(norm) || norm.includes(':')) return null;
  const labels = norm.split('.').filter(Boolean);
  if (labels.length < 2) return null;
  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
    return labels.length >= 3 ? `${labels[labels.length - 3]}.${lastTwo}` : null;
  }
  return lastTwo;
}

/** Extended OCSF artifact candidates (IPs, processes, parent->child, explicit registered domains). */
export function extendedArtifactCandidates(fields: Record<string, unknown>): {
  dstIps: string[];
  srcIps: string[];
  webSrcIps: string[];
  processes: string[];
  parentChildProcesses: string[];
  registeredDomains: string[];
} {
  const dstIps: string[] = [];
  for (const raw of collect(fields, OCSF_DST_IP_FIELDS)) {
    const pub = canonicalPublicIp(raw);
    if (pub) dstIps.push(pub);
  }

  const srcIps: string[] = [];
  const webSrcIps: string[] = [];
  if (isWebEventRow(fields)) {
    const webIp = extractWebSrcIp(fields);
    if (webIp) webSrcIps.push(webIp);
  } else {
    for (const raw of collect(fields, OCSF_SRC_IP_FIELDS)) {
      const pub = canonicalPublicIp(raw);
      if (pub) srcIps.push(pub);
    }
  }

  const processes: string[] = [];
  for (const p of OCSF_PROCESS_NAME_FIELDS) {
    const norm = normalizeProcessBasename(readField(fields, p));
    if (norm) {
      processes.push(norm);
      break;
    }
  }

  const parentChildProcesses: string[] = [];
  const pair = extractParentChildPair(fields);
  if (pair) parentChildProcesses.push(pair);

  const registeredDomains: string[] = [];
  for (const raw of collect(fields, OCSF_REGISTERED_DOMAIN_FIELDS)) {
    if (typeof raw === 'string') {
      const reg = extractRegisteredDomain(raw);
      if (reg) registeredDomains.push(reg);
    }
  }

  return { dstIps, srcIps, webSrcIps, processes, parentChildProcesses, registeredDomains };
}
