// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it } from 'vitest';
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from './table';

afterEach(cleanup);

describe('Table primitive (NAN-6290)', () => {
  it('defaults to comfortable density with guaranteed 12px outer edge padding', () => {
    render(
      <Table testId="comfortable-table">
        <TableHeader>
          <TableRow>
            <TableHead>Name</TableHead>
            <TableHead>Count</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow>
            <TableCell>alpha</TableCell>
            <TableCell>42</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );

    const table = screen.getByTestId('comfortable-table');
    expect(table.getAttribute('data-density')).toBe('comfortable');

    const head = screen.getByRole('columnheader', { name: 'Name' });
    expect(head.className).toContain('h-8');
    expect(head.className).toContain('text-[11.5px]');
    expect(head.className).toContain('px-2.5');
    expect(head.className).toContain('first:pl-3');
    expect(head.className).toContain('last:pr-3');

    const cell = screen.getByRole('cell', { name: 'alpha' });
    expect(cell.className).toContain('py-2.5');
    expect(cell.className).toContain('px-2.5');
    expect(cell.className).toContain('first:pl-3');
    expect(cell.className).toContain('last:pr-3');
    expect(cell.className).not.toContain('whitespace-nowrap');

    // Header row does not get hover highlight; body row uses canonical hover & selected tokens
    const [headerRow, bodyRow] = screen.getAllByRole('row');
    expect(headerRow.className).not.toContain('hover:bg-card/50');
    expect(bodyRow.className).toContain('hover:bg-card/50');
    expect(bodyRow.className).toContain('data-[state=selected]:bg-primary/[0.08]');
    expect(bodyRow.className).toContain('data-[state=selected]:hover:bg-primary/[0.10]');
  });

  it('propagates compact density via context with h-8, tabular-nums, whitespace-nowrap, wrap, and mono', () => {
    render(
      <Table density="compact" testId="compact-table">
        <TableHeader>
          <TableRow>
            <TableHead>Key</TableHead>
            <TableHead>Message</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          <TableRow>
            <TableCell mono>evt_01</TableCell>
            <TableCell wrap>Long wrapped message</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );

    const table = screen.getByTestId('compact-table');
    expect(table.getAttribute('data-density')).toBe('compact');
    expect(table.className).toContain('tabular-nums');

    const monoCell = screen.getByRole('cell', { name: 'evt_01' });
    expect(monoCell.className).toContain('h-8');
    expect(monoCell.className).toContain('py-1.5');
    expect(monoCell.className).toContain('tabular-nums');
    expect(monoCell.className).toContain('whitespace-nowrap');
    expect(monoCell.className).toContain('font-mono');
    expect(monoCell.className).toContain('first:pl-3');
    expect(monoCell.className).toContain('last:pr-3');

    const wrapCell = screen.getByRole('cell', { name: 'Long wrapped message' });
    expect(wrapCell.className).toContain('h-8');
    expect(wrapCell.className).not.toContain('whitespace-nowrap');
  });

  it('applies bleed (-mx-3), containerQuery (@container/table), wrapperClassName, and tableClassName', () => {
    render(
      <Table
        bleed
        containerQuery
        testId="bleed-table"
        wrapperClassName="custom-wrapper"
        tableClassName="table-fixed"
        wrapperProps={{ role: 'region', 'aria-label': 'Bleed region', tabIndex: 0 }}
      >
        <TableBody>
          <TableRow>
            <TableCell>row</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );

    const table = screen.getByTestId('bleed-table');
    expect(table.className).toContain('table-fixed');

    const wrapper = screen.getByRole('region', { name: 'Bleed region' });
    expect(wrapper.getAttribute('tabindex')).toBe('0');
    expect(wrapper.className).toContain('-mx-3');
    expect(wrapper.className).toContain('w-[calc(100%+1.5rem)]');
    expect(wrapper.className).toContain('@container/table');
    expect(wrapper.className).toContain('custom-wrapper');
  });

  it('supports selected and interactive props on TableRow without clobbering data-state callers', () => {
    render(
      <Table>
        <TableBody>
          <TableRow selected interactive data-testid="row-selected">
            <TableCell>one</TableCell>
          </TableRow>
          <TableRow selected={false} data-testid="row-unselected">
            <TableCell>two</TableCell>
          </TableRow>
          <TableRow data-state="selected" data-testid="row-legacy-state">
            <TableCell>three</TableCell>
          </TableRow>
          <TableRow selected={false} data-state="selected" data-testid="row-override-false">
            <TableCell>four</TableCell>
          </TableRow>
        </TableBody>
      </Table>,
    );

    const selectedRow = screen.getByTestId('row-selected');
    expect(selectedRow.getAttribute('data-state')).toBe('selected');
    expect(selectedRow.className).toContain('cursor-pointer');

    const unselectedRow = screen.getByTestId('row-unselected');
    expect(unselectedRow.getAttribute('data-state')).toBeNull();

    const legacyRow = screen.getByTestId('row-legacy-state');
    expect(legacyRow.getAttribute('data-state')).toBe('selected');

    const overrideFalseRow = screen.getByTestId('row-override-false');
    expect(overrideFalseRow.getAttribute('data-state')).toBeNull();
  });
});
