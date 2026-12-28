// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, beforeAll, describe, expect, it, vi } from 'vitest';

import { SourceTypeCombobox } from '@/components/log-sources/SourceTypeCombobox';
import { SourceTypeCombobox as RepoCombobox } from '@/components/repositories/SourceTypeCombobox';
import type { LogSource } from '@/lib/api';

beforeAll(() => {
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
  Element.prototype.scrollIntoView ??= () => {};
});
afterEach(cleanup);

const open = () => fireEvent.click(screen.getByRole('combobox'));
const search = (text: string) =>
  fireEvent.change(screen.getByPlaceholderText(/^Search/), { target: { value: text } });
const options = () => screen.getAllByRole('option').map((o) => o.textContent);

describe('Combobox', () => {
  it('filters, picks with the keyboard, then closes and forgets the search', () => {
    const onSelect = vi.fn();
    render(<RepoCombobox value="aws_cloudtrail" onSelect={onSelect} sourceTypes={['aws_cloudtrail', 'okta']} suggestedType="okta" allowSkip />);
    expect(screen.getByRole('combobox').getAttribute('aria-expanded')).toBe('false');
    open();
    expect(options()).toEqual(['Skip (keep original)', 'aws_cloudtrail', 'oktaSuggested']);
    expect(document.querySelector('[data-current="true"]')?.textContent).toBe('aws_cloudtrail');
    search('okt');
    expect(options()).toEqual(['oktaSuggested']);
    fireEvent.keyDown(screen.getByPlaceholderText(/^Search/), { key: 'Enter' });
    expect(onSelect).toHaveBeenCalledWith('okta');
    expect(screen.queryByRole('option')).toBeNull();
    open();
    expect(options()).toHaveLength(3);
  });

  it('says so when nothing matches', () => {
    render(<RepoCombobox value="" onSelect={vi.fn()} sourceTypes={['okta']} />);
    open();
    search('zzz');
    expect(screen.queryByRole('option')).toBeNull();
    expect(screen.getByText('No source types found.')).toBeTruthy();
  });

  it('lets a parser that is not in the list be typed in and picked with Enter', () => {
    const onChange = vi.fn();
    const sources = [{ id: '1', name: 'Okta', source_type: 'okta', match_values: ['okta'] }] as unknown as LogSource[];
    render(<SourceTypeCombobox value="" onChange={onChange} logSources={sources} />);
    open();
    search('OKTA');
    expect(options()).toEqual(['oktaOkta']);
    search('my_app');
    expect(options()).toEqual(['Use custom value: my_app']);
    fireEvent.keyDown(screen.getByPlaceholderText(/^Search/), { key: 'Enter' });
    expect(onChange).toHaveBeenCalledWith('my_app');
  });

  it('trims whitespace before offering or selecting a custom parser value', () => {
    const onChange = vi.fn();
    const sources = [{ id: '1', name: 'Okta', source_type: 'okta', match_values: ['okta'] }] as unknown as LogSource[];
    render(<SourceTypeCombobox value="" onChange={onChange} logSources={sources} />);
    open();
    search('   ');
    expect(options()).toEqual(['oktaOkta']);
    search('  okta  ');
    expect(options()).toEqual(['oktaOkta']);
    search('  my_app  ');
    expect(options()).toEqual(['Use custom value: my_app']);
    fireEvent.keyDown(screen.getByPlaceholderText(/^Search/), { key: 'Enter' });
    expect(onChange).toHaveBeenCalledWith('my_app');
  });

  it('does not offer a whitespace-only custom value when no parsers exist', () => {
    const onChange = vi.fn();
    render(<SourceTypeCombobox value="" onChange={onChange} logSources={[]} />);
    open();
    search('   ');
    expect(screen.queryByRole('option')).toBeNull();
    expect(screen.getByText('No parsers found.')).toBeTruthy();
    fireEvent.keyDown(screen.getByPlaceholderText(/^Search/), { key: 'Enter' });
    expect(onChange).not.toHaveBeenCalled();
  });
});
