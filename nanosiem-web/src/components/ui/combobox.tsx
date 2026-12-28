// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';
import { Check } from 'lucide-react';

import {
  Command,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from '@/components/ui/command';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import { cn } from '@/lib/utils';

export interface ComboboxOption {
  value: string;
  /** Defaults to the value, in mono. */
  label?: React.ReactNode;
}

export interface ComboboxGroup {
  heading?: string;
  options: ComboboxOption[];
}

/**
 * Pick one value from a searchable list (NAN-6271), built from our `Command`
 * and `Popover`. The caller draws the button; this sets its combobox role.
 */
export function Combobox({
  value,
  onSelect,
  groups,
  trigger,
  label,
  searchPlaceholder,
  empty,
  footer,
  contentClassName,
  align = 'start',
  side,
}: {
  value: string;
  onSelect: (value: string) => void;
  /** A list the box filters by value, or a function that filters it itself. */
  groups: ComboboxGroup[] | ((search: string) => ComboboxGroup[]);
  /** One button element. */
  trigger: (open: boolean) => React.ReactElement;
  /** Names the list and its search box. */
  label: string;
  searchPlaceholder: string;
  empty: string;
  footer?: React.ReactNode;
  contentClassName?: string;
  align?: 'start' | 'end';
  side?: 'top' | 'bottom';
}) {
  const [open, setOpen] = React.useState(false);
  const [search, setSearch] = React.useState('');
  const change = (next: boolean) => {
    setOpen(next);
    if (!next) setSearch('');
  };
  const own = typeof groups === 'function';
  const shown = !open ? [] : own ? groups(search) : groups;

  return (
    <Popover open={open} onOpenChange={change}>
      <PopoverTrigger asChild role="combobox" aria-haspopup="listbox">
        {trigger(open)}
      </PopoverTrigger>
      <PopoverContent
        side={side}
        align={align}
        collisionPadding={16}
        className={cn('w-(--radix-popover-trigger-width) p-0', contentClassName)}
      >
        <Command shouldFilter={!own} label={label}>
          <CommandInput
            value={search}
            onValueChange={setSearch}
            placeholder={searchPlaceholder}
            aria-label={`Search ${label.toLowerCase()}`}
            className="h-8 text-[12px]"
          />
          <CommandList
            label={label}
            className="max-h-[min(300px,var(--radix-popover-content-available-height,300px))]"
          >
            <CommandEmpty className="py-3 text-center text-[11.5px] text-muted-foreground">
              {empty}
            </CommandEmpty>
            {shown
              .filter((g) => g.options.length > 0)
              .map((g, i) => (
                <CommandGroup
                  key={g.heading ?? i}
                  heading={g.heading}
                  className="[&_[cmdk-group-heading]]:text-[11px]"
                >
                  {g.options.map((o) => (
                    <CommandItem
                      key={o.value}
                      value={o.value}
                      onSelect={() => {
                        onSelect(o.value);
                        change(false);
                      }}
                      data-current={value === o.value ? 'true' : undefined}
                      className="gap-1.5 py-1 text-[12px]"
                    >
                      <Check
                        className={cn('size-3 shrink-0 text-primary', value !== o.value && 'opacity-0')}
                        strokeWidth={1.5}
                        aria-hidden="true"
                      />
                      {o.label ?? <span className="truncate font-mono">{o.value}</span>}
                    </CommandItem>
                  ))}
                </CommandGroup>
              ))}
          </CommandList>
        </Command>
        {footer}
      </PopoverContent>
    </Popover>
  );
}
