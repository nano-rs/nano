// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen, within } from '@testing-library/react';
import {
  SettingsActions,
  SettingsDividedGroups,
  SettingsGroup,
  SettingsListHeader,
  SettingsPageHeader,
  SettingsRow,
} from './SettingsForm';

afterEach(cleanup);

describe('SettingsForm primitives', () => {
  it('renders SettingsPageHeader with settings-meta spaced by gaps and no middle dots', () => {
    render(
      <SettingsPageHeader
        title="SOAR"
        description="Response automation"
        meta={[<span key="s">on</span>, null, <span key="r">revision 7</span>]}
        actions={<button type="button">Reset</button>}
      />,
    );

    expect(screen.getByRole('heading', { level: 1, name: 'SOAR' })).toBeTruthy();
    expect(screen.getByText('Response automation')).toBeTruthy();
    const meta = screen.getByTestId('settings-meta');
    expect(meta.textContent).toContain('on');
    expect(meta.textContent).toContain('revision 7');
    expect(meta.textContent).not.toContain('·');
    expect(meta.className).toContain('gap-x-4');
    expect(screen.getByRole('button', { name: 'Reset' })).toBeTruthy();
  });

  it('renders SettingsGroup with a sentence-case h2 linked via aria-labelledby', () => {
    render(
      <SettingsDividedGroups>
        <SettingsGroup
          title="Rarity policy"
          description="Controls prevalence thresholds"
          testId="rarity-group"
        >
          <SettingsListHeader>Field</SettingsListHeader>
          <SettingsRow
            label="Host count threshold"
            hint="3 to 5 suits most networks."
            hintId="host-hint"
            htmlFor="host-input"
            testId="host-row"
          >
            <input id="host-input" aria-describedby="host-hint" />
          </SettingsRow>
          <SettingsActions note="Unsaved changes">
            <button type="button">Save policy</button>
          </SettingsActions>
        </SettingsGroup>
      </SettingsDividedGroups>,
    );

    const region = screen.getByRole('region', { name: 'Rarity policy' });
    expect(region.getAttribute('data-testid')).toBe('rarity-group');

    const h2 = within(region).getByRole('heading', { level: 2, name: 'Rarity policy' });
    expect(h2.className).not.toContain('uppercase');
    expect(h2.className).not.toContain('tracking-');

    const listHeader = screen.getByText('Field');
    expect(listHeader.className).not.toContain('uppercase');
    expect(listHeader.className).toContain('text-[11.5px]');

    expect(screen.getByLabelText('Host count threshold').id).toBe('host-input');
    expect(screen.getByText('3 to 5 suits most networks.').id).toBe('host-hint');
    expect(screen.getByText('Unsaved changes').className).not.toContain('font-mono');
  });
});
