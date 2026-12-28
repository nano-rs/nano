// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Button, buttonVariants } from './button';
import { cn } from '@/lib/utils';

const classes = (size: Parameters<typeof buttonVariants>[0]) => cn(buttonVariants(size)).split(' ');

describe('Button sizes', () => {
  // About 940 call sites depend on these; the dense sizes must not move them.
  it.each([
    ['default', ['h-8', 'px-3.5', 'py-1.5', 'text-[12px]']],
    ['sm', ['h-8', 'px-3', 'text-xs']],
    ['lg', ['h-10', 'px-8']],
    ['icon', ['h-8', 'w-8']],
  ] as const)('%s is unchanged', (size, expected) => {
    expect(classes({ size })).toEqual(expect.arrayContaining([...expected]));
  });

  it.each([
    ['xs', ['h-6', 'px-2', 'text-[11px]', 'gap-1']],
    ['icon-xs', ['h-6', 'w-6']],
    ['compact', ['h-7', 'px-2.5', 'text-[11.5px]']],
    ['icon-compact', ['h-7', 'w-7']],
  ] as const)('%s is a dense size with nano corners', (size, expected) => {
    const got = classes({ size });
    expect(got).toEqual(expect.arrayContaining([...expected, 'rounded-md']));
    expect(got).not.toContain('h-8');
    expect(got).not.toContain('rounded-full');
  });

  it('inline adds no height or padding and takes the size of the text around it', () => {
    const got = classes({ variant: 'link', size: 'inline' });
    expect(got).toEqual(expect.arrayContaining(['h-auto', 'p-0', 'text-[length:inherit]', 'text-primary', 'font-normal']));
    expect(got).not.toContain('text-[12px]');
    expect(got).not.toContain('font-medium');
    expect(got).not.toContain('whitespace-nowrap');
  });

  it('inline works on a link through asChild', () => {
    render(
      <Button asChild variant="link" size="inline">
        <a href="/rules">Rules</a>
      </Button>,
    );
    expect(screen.getByRole('link', { name: 'Rules' }).className).toContain('h-auto');
  });
});
