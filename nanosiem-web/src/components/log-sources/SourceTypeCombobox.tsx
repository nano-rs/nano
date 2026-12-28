// SPDX-License-Identifier: AGPL-3.0-or-later

import { useMemo } from 'react';
import { ChevronsUpDown, CircleAlert } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Combobox } from '@/components/ui/combobox';
import { cn } from '@/lib/utils';
import type { LogSource } from '@/lib/api';
import {
  buildSourceTypeOptions,
  findSelectedOption,
  optionMatchesSearch,
} from './source-type-options';

interface SourceTypeComboboxProps {
  value: string;
  onChange: (value: string) => void;
  logSources: LogSource[];
  placeholder?: string;
  disabled?: boolean;
}

export function SourceTypeCombobox({
  value,
  onChange,
  logSources,
  placeholder = 'Select a parser...',
  disabled,
}: SourceTypeComboboxProps) {
  // NAN-1916: one option per parser (log source). match_values are routing
  // aliases, not distinct choices, so they no longer each get their own row —
  // they're kept for search + resolving an already-stored value.
  const options = useMemo(() => buildSourceTypeOptions(logSources), [logSources]);

  // Find the matching option for display (canonical source_type OR any alias).
  const selectedOption = findSelectedOption(options, value);
  const isUnmatched = value && !selectedOption;

  return (
    <Combobox
      value={value}
      onSelect={onChange}
      label="Parsers"
      searchPlaceholder="Search parsers…"
      empty="No parsers found."
      groups={(search) => {
        const trimmed = search.trim();
        const found = options.filter((o) => optionMatchesSearch(o, trimmed));
        if (found.length === 0 && trimmed) {
          return [
            {
              options: [
                {
                  value: trimmed,
                  label: (
                    <span className="truncate">
                      Use custom value: <code className="font-mono">{trimmed}</code>
                    </span>
                  ),
                },
              ],
            },
          ];
        }
        return [
          {
            heading: 'Deployed parsers',
            options: found.map((o) => ({
              value: o.sourceType,
              label: (
                <span className="flex min-w-0 flex-col">
                  <span className="truncate font-mono">{o.sourceType}</span>
                  <span className="truncate text-[11px] text-muted-foreground">{o.parserName}</span>
                </span>
              ),
            })),
          },
        ];
      }}
      trigger={() => (
        <Button
          type="button"
          variant="outline"
          className={cn(
            'w-full h-8 justify-between font-normal text-[12px] bg-card',
            !value && 'text-muted-foreground'
          )}
          disabled={disabled}
        >
          <span className="truncate">
            {value ? (
              <span className="flex items-center gap-2">
                <code className="text-[12px] font-mono">
                  {value}
                </code>
                {selectedOption && (
                  <span className="text-[11px] text-muted-foreground">
                    {selectedOption.parserName}
                  </span>
                )}
                {isUnmatched && (
                  <span className="flex items-center gap-1 text-[11px] text-warning">
                    <CircleAlert className="h-3 w-3" />
                    no parser
                  </span>
                )}
              </span>
            ) : (
              placeholder
            )}
          </span>
          <ChevronsUpDown className="ml-2 h-3 w-3 shrink-0 opacity-50" />
        </Button>
      )}
    />
  );
}
