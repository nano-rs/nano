// SPDX-License-Identifier: AGPL-3.0-or-later

// Open-core dashboard intake. Replaces the AI-driven HeroIntake when melod
// isn't available. Takes a raw IOC (IP, domain, hash, user, URL) or free-text
// search term, classifies it, builds the appropriate nPL query, and lands the
// user on /search with a run grant so the result executes immediately.

import { useEffect, useMemo, useRef, useState, type KeyboardEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Search as SearchIcon, ArrowRight } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  buildFieldFilter,
  buildMultiFieldFilter,
  type SchemaProfileId,
  type SemanticField,
} from '@/lib/schema-fields';
import { useSchemaFieldMap } from '@/hooks/useSchemaFieldMap';
import { isInternalName } from '@/lib/internal-domains';
import { useInternalDomains } from '@/hooks/use-internal-domains';
import { withSearchAutoRun } from '@/lib/search-auto-run';

export type IocKind =
  | 'ipv4'
  | 'ipv6'
  | 'sha256'
  | 'sha1'
  | 'md5'
  | 'email'
  | 'url'
  | 'domain'
  | 'host'
  | 'text';

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d?\d)$/;
const IPV6 = /^(?=.*:)[0-9a-fA-F:]+$/;
const SHA256 = /^[a-fA-F0-9]{64}$/;
const SHA1 = /^[a-fA-F0-9]{40}$/;
const MD5 = /^[a-fA-F0-9]{32}$/;
const EMAIL = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const URL_RE = /^https?:\/\//i;
const DOMAIN = /^(?!-)[A-Za-z0-9-]{1,63}(\.[A-Za-z0-9-]{2,63})+$/;

/**
 * `internalSuffixes` (NAN-3226): dotted names under an internal suffix are
 * internal hosts, not internet domains. The query is the same hostname pivot;
 * only the label changes.
 */
export function classify(raw: string, internalSuffixes: readonly string[] = []): IocKind {
  const v = raw.trim();
  if (!v) return 'text';
  if (IPV4.test(v)) return 'ipv4';
  if (IPV6.test(v) && v.includes(':')) return 'ipv6';
  if (SHA256.test(v)) return 'sha256';
  if (SHA1.test(v)) return 'sha1';
  if (MD5.test(v)) return 'md5';
  if (URL_RE.test(v)) return 'url';
  if (EMAIL.test(v)) return 'email';
  if (DOMAIN.test(v)) return isInternalName(v, internalSuffixes) ? 'host' : 'domain';
  return 'text';
}

const KIND_LABEL: Record<IocKind, string> = {
  ipv4: 'IPv4 address',
  ipv6: 'IPv6 address',
  sha256: 'SHA-256 hash',
  sha1: 'SHA-1 hash',
  md5: 'MD5 hash',
  email: 'Email / user',
  url: 'URL',
  domain: 'Domain',
  host: 'Internal host',
  text: 'Free text',
};

/** Build the pivot nPL for a classified IOC under the active schema profile
 *  (NAN-4903: column names come from the profile-aware field map). */
export function buildQuery(kind: IocKind, raw: string, profile: SchemaProfileId): string {
  const v = raw.trim();
  const either = (a: SemanticField, b: SemanticField) =>
    `${buildFieldFilter(profile, a, v)} OR ${buildFieldFilter(profile, b, v)}`;
  switch (kind) {
    case 'ipv4':
    case 'ipv6':
      return either('srcIp', 'destIp');
    case 'sha256':
    case 'sha1':
    case 'md5':
      return buildMultiFieldFilter(profile, ['processHash', 'fileHash'], v);
    case 'email':
      return buildFieldFilter(profile, 'user', v);
    case 'url':
      return buildFieldFilter(profile, 'url', v);
    case 'domain':
    case 'host':
      return either('destHost', 'srcHost');
    case 'text':
      return v;
  }
}

export function QuickPivotIntake() {
  const navigate = useNavigate();
  const [input, setInput] = useState('');
  const inputRef = useRef<HTMLTextAreaElement>(null);

  useEffect(() => {
    const t = setTimeout(() => inputRef.current?.focus(), 100);
    return () => clearTimeout(t);
  }, []);

  // NAN-4903: no query is built until the tenant's schema profile is known.
  const { profile, ready, guard, unresolvedReason } = useSchemaFieldMap();
  const internalSuffixes = useInternalDomains();
  const kind = useMemo(() => classify(input, internalSuffixes), [input, internalSuffixes]);
  const trimmed = input.trim();

  const run = guard(() => {
    const q = buildQuery(kind, trimmed, profile);
    navigate(withSearchAutoRun(`/search#q=${encodeURIComponent(q)}`));
  });
  const submit = () => {
    if (!trimmed) return;
    run();
  };

  const onKeyDown = (e: KeyboardEvent<HTMLTextAreaElement>) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      submit();
    }
  };

  return (
    <div className="flex w-full flex-col gap-2">
      <div className="flex items-center gap-2.5 rounded-md border border-input-border bg-card px-3 py-1.5 transition-colors focus-within:border-primary/60 focus-within:ring-2 focus-within:ring-ring/30">
        <SearchIcon className="h-4 w-4 shrink-0 text-muted-foreground" strokeWidth={1.5} />
        <textarea
          ref={inputRef}
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={onKeyDown}
          placeholder="Paste an IP, domain, hash, user, URL, or type a search term..."
          aria-label="Quick pivot search"
          rows={1}
          className="min-h-[20px] max-h-[120px] flex-1 resize-none bg-transparent text-[12.5px] leading-5 text-foreground placeholder:text-muted-foreground outline-none"
          style={{ fieldSizing: 'content' } as React.CSSProperties}
        />
        <Button
          type="button"
          size="sm"
          onClick={submit}
          disabled={!trimmed || !ready}
          title={unresolvedReason ?? undefined}
          aria-label="Run search"
          className="h-7 shrink-0 px-2.5 text-[12px]"
        >
          <ArrowRight className="h-3.5 w-3.5" strokeWidth={1.5} />
          Search
        </Button>
      </div>
      {trimmed && (
        <div className="flex items-center gap-2 px-1 text-[11.5px] text-muted-foreground">
          <span className="shrink-0">{KIND_LABEL[kind]}</span>
          <span aria-hidden="true" className="opacity-60">
            →
          </span>
          <span className="truncate font-mono text-[11.5px] text-foreground/85">
            {buildQuery(kind, trimmed, profile)}
          </span>
        </div>
      )}
    </div>
  );
}
