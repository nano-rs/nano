// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from './dropdown-menu';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from './select';
import { Popover, PopoverContent, PopoverTrigger } from './popover';

describe('Unified overlay menu sizing (NAN-6160)', () => {
  afterEach(cleanup);

  it('renders DropdownMenuItem in both default and compact density with unified 13px / min-h-8 sizing', () => {
    render(
      <DropdownMenu open>
        <DropdownMenuTrigger>Actions</DropdownMenuTrigger>
        <DropdownMenuContent>
          <DropdownMenuItem>Edit item</DropdownMenuItem>
          <DropdownMenuItem density="compact">Duplicate item</DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>,
    );

    const defItem = screen.getByRole('menuitem', { name: 'Edit item' });
    const cmpItem = screen.getByRole('menuitem', { name: 'Duplicate item' });
    expect(defItem.className).toContain('text-[13px]');
    expect(defItem.className).toContain('min-h-8');
    expect(cmpItem.className).toContain('text-[13px]');
    expect(cmpItem.className).toContain('min-h-8');
  });

  it('renders SelectTrigger and SelectItem with unified 13px / min-h-8 sizing', () => {
    render(
      <Select open defaultValue="high">
        <SelectTrigger aria-label="Priority">
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="high">High</SelectItem>
        </SelectContent>
      </Select>,
    );

    const trigger = screen.getByRole('combobox', { name: 'Priority', hidden: true });
    const option = screen.getByRole('option', { name: 'High' });
    expect(trigger.className).toContain('text-[13px]');
    expect(option.className).toContain('text-[13px]');
    expect(option.className).toContain('min-h-8');
  });

  it('renders PopoverContent with unified rounded-xl 13px chrome', () => {
    render(
      <Popover open>
        <PopoverTrigger>Info</PopoverTrigger>
        <PopoverContent data-testid="test-popover">Details</PopoverContent>
      </Popover>,
    );

    const pop = screen.getByTestId('test-popover');
    expect(pop.className).toContain('rounded-xl');
    expect(pop.className).toContain('text-[13px]');
  });
});
