// SPDX-License-Identifier: AGPL-3.0-or-later

import * as React from 'react';
import { CheckIcon } from '@radix-ui/react-icons';
import * as PopoverPrimitive from '@radix-ui/react-popover';

import { cn } from '@/lib/utils';

export interface SuggestionOptionObject {
  value: string;
  label?: string;
  description?: string;
}

export type SuggestionOption = string | SuggestionOptionObject;

interface NormalizedSuggestion {
  value: string;
  label: string;
  description?: string;
}

export interface SuggestionInputProps
  extends Omit<React.InputHTMLAttributes<HTMLInputElement>, 'value' | 'onChange' | 'list'> {
  value: string;
  /** Called with the new string value when typing or selecting a suggestion. */
  onValueChange?: (value: string) => void;
  /** Standard React change handler. Also invoked when a suggestion is picked. */
  onChange?: React.ChangeEventHandler<HTMLInputElement>;
  /** Free-text suggestions shown in a themed popover while editing. */
  options: readonly SuggestionOption[];
  /** Optional `data-testid` applied to the rendered suggestions listbox. */
  listTestId?: string;
  /** Extra classes for the suggestion popover panel. */
  popoverClassName?: string;
  /** Extra classes for each suggestion option's primary label text. */
  optionClassName?: string;
  /** Maximum visible suggestions after filtering (default 100). */
  maxSuggestions?: number;
  ref?: React.Ref<HTMLInputElement>;
}

const DEFAULT_MAX_SUGGESTIONS = 100;

/**
 * Free-text input with a themed suggestion popover (replaces native `<datalist>`).
 *
 * Never restricts input to listed options: users can type any custom value, filter
 * suggestions case-insensitively while typing, navigate with ArrowUp/ArrowDown/Enter/Escape,
 * or click an item without blur racing selection. Opening a pre-filled input shows the
 * full option list so users can switch values in one click without clearing first.
 * Portaled via Radix Popover so dialogs, sheets, and overflow containers never clip the list.
 */
function SuggestionInput({
  value,
  onValueChange,
  onChange,
  options,
  listTestId,
  popoverClassName,
  optionClassName,
  maxSuggestions = DEFAULT_MAX_SUGGESTIONS,
  className,
  type = 'text',
  autoComplete = 'off',
  autoFocus,
  disabled,
  onFocus,
  onBlur,
  onClick,
  onKeyDown,
  ref,
  ...rest
}: SuggestionInputProps) {
  const listboxId = React.useId();
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const listRef = React.useRef<HTMLDivElement | null>(null);
  // Suppress opening on the initial mount focus fired by `autoFocus` inside
  // animating Dialog/Sheet containers so the popover never anchors mid-slide.
  const suppressInitialFocusRef = React.useRef(Boolean(autoFocus));

  const [open, setOpen] = React.useState(false);
  const [isFiltering, setIsFiltering] = React.useState(false);
  const [activeIndex, setActiveIndex] = React.useState(-1);

  const setRefs = React.useCallback(
    (node: HTMLInputElement | null) => {
      inputRef.current = node;
      if (typeof ref === 'function') {
        ref(node);
      } else if (ref) {
        (ref as React.MutableRefObject<HTMLInputElement | null>).current = node;
      }
    },
    [ref],
  );

  const normalizedOptions = React.useMemo<NormalizedSuggestion[]>(() => {
    const seen = new Set<string>();
    const result: NormalizedSuggestion[] = [];
    for (const raw of options) {
      const item: NormalizedSuggestion =
        typeof raw === 'string'
          ? { value: raw, label: raw }
          : { value: raw.value, label: raw.label ?? raw.value, description: raw.description };
      if (seen.has(item.value)) continue;
      seen.add(item.value);
      result.push(item);
    }
    return result;
  }, [options]);

  const filteredOptions = React.useMemo(() => {
    if (!isFiltering) {
      return normalizedOptions.slice(0, maxSuggestions);
    }
    const needle = value.trim().toLowerCase();
    const matched = needle
      ? normalizedOptions.filter(
          (opt) =>
            opt.value.toLowerCase().includes(needle) ||
            opt.label.toLowerCase().includes(needle) ||
            (opt.description?.toLowerCase().includes(needle) ?? false),
        )
      : normalizedOptions;
    return matched.slice(0, maxSuggestions);
  }, [normalizedOptions, isFiltering, value, maxSuggestions]);

  // Only auto-hide a sole exact match while actively typing/filtering, so opening
  // a pre-filled input still shows the full option list for one-click switching.
  const isSoleExactMatch =
    isFiltering && filteredOptions.length === 1 && filteredOptions[0].value === value;
  const isPopoverOpen = open && !disabled && filteredOptions.length > 0 && !isSoleExactMatch;
  const safeActiveIndex =
    activeIndex >= 0 && activeIndex < filteredOptions.length ? activeIndex : -1;

  React.useEffect(() => {
    if (!isPopoverOpen || safeActiveIndex < 0 || !listRef.current) return;
    const item = listRef.current.children[safeActiveIndex] as HTMLElement | undefined;
    if (item && typeof item.scrollIntoView === 'function') {
      item.scrollIntoView({ block: 'nearest' });
    }
  }, [isPopoverOpen, safeActiveIndex]);

  const emitSelectedValue = React.useCallback(
    (nextValue: string) => {
      onValueChange?.(nextValue);
      if (onChange) {
        const syntheticTarget = {
          value: nextValue,
          name: rest.name ?? '',
          id: rest.id ?? '',
          type,
        } as HTMLInputElement;
        onChange({
          target: syntheticTarget,
          currentTarget: syntheticTarget,
        } as React.ChangeEvent<HTMLInputElement>);
      }
    },
    [onChange, onValueChange, rest.id, rest.name, type],
  );

  const selectOption = React.useCallback(
    (opt: NormalizedSuggestion) => {
      emitSelectedValue(opt.value);
      setOpen(false);
      setIsFiltering(false);
      setActiveIndex(-1);
    },
    [emitSelectedValue],
  );

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    suppressInitialFocusRef.current = false;
    onValueChange?.(e.target.value);
    onChange?.(e);
    setIsFiltering(true);
    setOpen(true);
    setActiveIndex(-1);
  };

  const handleFocus = (e: React.FocusEvent<HTMLInputElement>) => {
    onFocus?.(e);
    if (suppressInitialFocusRef.current) {
      suppressInitialFocusRef.current = false;
      return;
    }
    setIsFiltering(false);
    setOpen(true);
    setActiveIndex(-1);
  };

  const handleBlur = (e: React.FocusEvent<HTMLInputElement>) => {
    onBlur?.(e);
    setOpen(false);
    setIsFiltering(false);
    setActiveIndex(-1);
  };

  const handleClick = (e: React.MouseEvent<HTMLInputElement>) => {
    onClick?.(e);
    suppressInitialFocusRef.current = false;
    if (!disabled) {
      if (!isPopoverOpen) {
        setIsFiltering(false);
        setActiveIndex(-1);
      }
      setOpen(true);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (!disabled) {
      if (e.key === 'ArrowDown') {
        const canOpen =
          !isPopoverOpen && (isSoleExactMatch || !isFiltering) && normalizedOptions.length > 0;
        if (isPopoverOpen || canOpen) {
          e.preventDefault();
          e.stopPropagation();
          if (!isPopoverOpen) {
            setIsFiltering(false);
            setOpen(true);
            setActiveIndex(0);
          } else {
            setActiveIndex((prev) => {
              const cur = prev >= 0 && prev < filteredOptions.length ? prev : -1;
              return (cur + 1) % filteredOptions.length;
            });
          }
          return;
        }
      } else if (e.key === 'ArrowUp') {
        const canOpen =
          !isPopoverOpen && (isSoleExactMatch || !isFiltering) && normalizedOptions.length > 0;
        if (isPopoverOpen || canOpen) {
          e.preventDefault();
          e.stopPropagation();
          if (!isPopoverOpen) {
            const fullLen = Math.min(normalizedOptions.length, maxSuggestions);
            setIsFiltering(false);
            setOpen(true);
            setActiveIndex(fullLen - 1);
          } else {
            setActiveIndex((prev) => {
              const cur = prev >= 0 && prev < filteredOptions.length ? prev : -1;
              return cur <= 0 ? filteredOptions.length - 1 : cur - 1;
            });
          }
          return;
        }
      } else if (e.key === 'Enter') {
        if (isPopoverOpen && safeActiveIndex >= 0) {
          e.preventDefault();
          e.stopPropagation();
          selectOption(filteredOptions[safeActiveIndex]);
          return;
        }
      } else if (e.key === 'Escape') {
        if (isPopoverOpen) {
          e.preventDefault();
          e.stopPropagation();
          setOpen(false);
          setIsFiltering(false);
          setActiveIndex(-1);
          return;
        }
      } else if (e.key === 'Tab') {
        if (open || isFiltering) {
          setOpen(false);
          setIsFiltering(false);
          setActiveIndex(-1);
        }
      }
    }

    onKeyDown?.(e);
  };

  return (
    <PopoverPrimitive.Root
      open={isPopoverOpen}
      onOpenChange={(nextOpen) => {
        if (!nextOpen) {
          setOpen(false);
          setIsFiltering(false);
          setActiveIndex(-1);
        }
      }}
    >
      <PopoverPrimitive.Anchor asChild>
        <input
          ref={setRefs}
          type={type}
          role="combobox"
          aria-autocomplete="list"
          aria-expanded={isPopoverOpen}
          aria-controls={isPopoverOpen ? listboxId : undefined}
          aria-activedescendant={
            isPopoverOpen && safeActiveIndex >= 0
              ? `${listboxId}-opt-${safeActiveIndex}`
              : undefined
          }
          autoComplete={autoComplete}
          autoFocus={autoFocus}
          disabled={disabled}
          value={value}
          onChange={handleInputChange}
          onFocus={handleFocus}
          onBlur={handleBlur}
          onClick={handleClick}
          onKeyDown={handleKeyDown}
          className={cn(
            'flex h-8 w-full rounded-md border border-border bg-input px-3 py-1 text-[12px] text-foreground transition-colors file:border-0 file:bg-transparent file:text-[12px] file:font-medium file:text-foreground placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50',
            className,
          )}
          {...rest}
        />
      </PopoverPrimitive.Anchor>
      <PopoverPrimitive.Portal>
        <PopoverPrimitive.Content
          role={undefined}
          align="start"
          sideOffset={4}
          collisionPadding={8}
          onOpenAutoFocus={(e) => e.preventDefault()}
          onCloseAutoFocus={(e) => e.preventDefault()}
          onInteractOutside={(e) => {
            if (inputRef.current?.contains(e.target as Node)) {
              e.preventDefault();
            }
          }}
          onEscapeKeyDown={(e) => {
            e.stopPropagation();
            setOpen(false);
            setIsFiltering(false);
            setActiveIndex(-1);
          }}
          className={cn(
            'z-50 min-w-[var(--radix-popover-trigger-width)] max-w-[min(28rem,calc(100vw-2rem))] overflow-hidden rounded-lg border border-border bg-popover p-1 text-popover-foreground shadow-lg data-[state=open]:animate-in data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=open]:fade-in-0 data-[state=closed]:zoom-out-95 data-[state=open]:zoom-in-95 data-[side=bottom]:slide-in-from-top-2 data-[side=left]:slide-in-from-right-2 data-[side=right]:slide-in-from-left-2 data-[side=top]:slide-in-from-bottom-2',
            popoverClassName,
          )}
        >
          <div
            ref={listRef}
            id={listboxId}
            role="listbox"
            aria-label={rest['aria-label']}
            aria-labelledby={rest['aria-labelledby']}
            data-testid={listTestId}
            className="max-h-56 overflow-y-auto"
            onMouseDown={(e) => e.preventDefault()}
            onWheel={(e) => e.stopPropagation()}
          >
            {filteredOptions.map((opt, idx) => {
              const isHighlighted = idx === safeActiveIndex;
              const isSelected = opt.value === value;
              return (
                <div
                  key={opt.value}
                  id={`${listboxId}-opt-${idx}`}
                  role="option"
                  aria-selected={isHighlighted}
                  data-highlighted={isHighlighted ? '' : undefined}
                  data-selected={isSelected ? '' : undefined}
                  data-value={opt.value}
                  onClick={() => selectOption(opt)}
                  onMouseEnter={() => setActiveIndex(idx)}
                  className={cn(
                    'flex min-h-7 w-full cursor-default select-none items-center justify-between gap-3 rounded-md px-2.5 py-1.5 text-left text-[12px] leading-[1.35] transition-colors',
                    isHighlighted
                      ? 'bg-accent text-accent-foreground'
                      : 'text-popover-foreground hover:bg-accent hover:text-accent-foreground',
                  )}
                >
                  <span className={cn('min-w-0 truncate', optionClassName)}>{opt.label}</span>
                  {(opt.description || isSelected) && (
                    <span className="flex shrink-0 items-center gap-2">
                      {opt.description && (
                        <span
                          className={cn(
                            'text-[11px]',
                            isHighlighted ? 'text-accent-foreground/75' : 'text-muted-foreground',
                          )}
                        >
                          {opt.description}
                        </span>
                      )}
                      {isSelected && (
                        <CheckIcon className="h-3.5 w-3.5 shrink-0 text-primary" aria-hidden="true" />
                      )}
                    </span>
                  )}
                </div>
              );
            })}
          </div>
        </PopoverPrimitive.Content>
      </PopoverPrimitive.Portal>
    </PopoverPrimitive.Root>
  );
}

export { SuggestionInput };
