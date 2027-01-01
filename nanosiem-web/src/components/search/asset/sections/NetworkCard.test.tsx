// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import { render, screen } from '@testing-library/react';
import { NetworkCard, destinationReputationBadge, hasRareTld } from './NetworkCard';
import type { AssetDossierNetwork } from '@/lib/api/types';

describe('NetworkCard rare-tld badge gating (NAN-6506)', () => {
  it('detects rare TLDs accurately without false positives on common TLDs or bare labels', () => {
    expect(hasRareTld('www.bing.com')).toBe(false);
    expect(hasRareTld('es.agentic-ir.com')).toBe(false);
    expect(hasRareTld('foo.ru.com')).toBe(false);
    expect(hasRareTld('10.10.1.5')).toBe(false);
    expect(hasRareTld('')).toBe(false);
    expect(hasRareTld('.xyz')).toBe(false);
    expect(hasRareTld('..xyz')).toBe(false);
    expect(hasRareTld('ru')).toBe(false);

    expect(hasRareTld('drop.evil.xyz')).toBe(true);
    expect(hasRareTld('C2.EXAMPLE.RU.')).toBe(true);
    expect(hasRareTld('beacon.top')).toBe(true);
    expect(hasRareTld('host.cn')).toBe(true);
    expect(hasRareTld('panel.tk')).toBe(true);
    expect(hasRareTld('relay.ro')).toBe(true);
  });

  it('shows `new` for common-TLD low-prevalence domains and `rare-tld + new` only for rare TLDs', () => {
    expect(destinationReputationBadge('www.bing.com', 'new-domain')).toBe('new');
    expect(destinationReputationBadge('drop.evil.xyz', 'new-domain')).toBe('rare-tld + new');
    expect(destinationReputationBadge('drop.evil.xyz', 'known-good')).toBeNull();
    expect(destinationReputationBadge('www.bing.com', 'unknown')).toBeNull();
  });

  it('renders `new` for www.bing.com and `rare-tld + new` for a .xyz destination', () => {
    const network: AssetDossierNetwork = {
      total_conns: 12,
      bytes_in: 1000,
      bytes_out: 65000,
      unique_dsts: 2,
      new_domains: 2,
      rare_countries: [],
      top_dsts: [
        { host: 'www.bing.com', ip: '204.79.197.200', country: 'SE', bytes: 62400, conns: 5, rep: 'new-domain' },
        { host: 'c2.example.xyz', ip: '198.51.100.10', country: 'RU', bytes: 2048, conns: 2, rep: 'new-domain' },
      ],
    };
    render(<NetworkCard network={network} />);
    expect(screen.getByText('www.bing.com')).toBeTruthy();
    expect(screen.getByText('new')).toBeTruthy();
    expect(screen.getByText('c2.example.xyz')).toBeTruthy();
    expect(screen.getByText('rare-tld + new')).toBeTruthy();
  });
});
