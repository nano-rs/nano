// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from './dialog';
import { SuggestionInput, type SuggestionOption } from './suggestion-input';

afterEach(cleanup);

function Harness({
  initial = '',
  options,
  onSubmit,
  onValueChange,
  onNativeChangeEvent,
  useNativeOnChange = false,
  ...rest
}: {
  initial?: string;
  options: readonly SuggestionOption[];
  onSubmit?: () => void;
  onValueChange?: (v: string) => void;
  onNativeChangeEvent?: (e: React.ChangeEvent<HTMLInputElement>) => void;
  useNativeOnChange?: boolean;
} & Partial<React.ComponentProps<typeof SuggestionInput>>) {
  const [val, setVal] = useState(initial);
  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        onSubmit?.();
      }}
    >
      <SuggestionInput
        aria-label="Field"
        value={val}
        onValueChange={
          useNativeOnChange
            ? undefined
            : (next) => {
                setVal(next);
                onValueChange?.(next);
              }
        }
        onChange={
          useNativeOnChange
            ? (e) => {
                setVal(e.target.value);
                onValueChange?.(e.target.value);
                onNativeChangeEvent?.(e);
              }
            : undefined
        }
        options={options}
        {...rest}
      />
      <button type="submit">Submit</button>
    </form>
  );
}

describe('SuggestionInput (NAN-6258)', () => {
  it('filters options case-insensitively as the user types and shows all options when empty', () => {
    render(
      <Harness
        options={['aws_cloudtrail', 'okta_system_log', 'gcp_audit']}
        listTestId="source-suggestions"
      />,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    expect(screen.queryByTestId('source-suggestions')).toBeNull();

    fireEvent.focus(input);
    const list = screen.getByTestId('source-suggestions');
    expect(list.getAttribute('aria-label')).toBe('Field');
    expect(within(list).getAllByRole('option').map((el) => el.textContent)).toEqual([
      'aws_cloudtrail',
      'okta_system_log',
      'gcp_audit',
    ]);

    fireEvent.change(input, { target: { value: 'OKTA' } });
    expect(within(screen.getByTestId('source-suggestions')).getAllByRole('option')).toHaveLength(1);
    expect(screen.getByRole('option', { name: 'okta_system_log' })).toBeTruthy();

    fireEvent.change(input, { target: { value: '' } });
    expect(within(screen.getByTestId('source-suggestions')).getAllByRole('option')).toHaveLength(3);
  });

  it('opens the full option list with CheckIcon on pre-filled exact values (click and ArrowDown) while auto-hiding sole exact match while typing (P1-1)', () => {
    render(
      <Harness
        initial="host"
        options={['user', 'host', 'process']}
        listTestId="prefilled-suggestions"
      />,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;

    // Opening a pre-filled exact value via click shows ALL options so the user can switch in one click.
    fireEvent.click(input);
    const list = screen.getByTestId('prefilled-suggestions');
    const opts = within(list).getAllByRole('option');
    expect(opts.map((o) => o.getAttribute('data-value'))).toEqual(['user', 'host', 'process']);
    const hostOpt = opts[1];
    expect(hostOpt.hasAttribute('data-selected')).toBe(true);
    expect(hostOpt.querySelector('svg')).not.toBeNull();
    expect(opts[0].querySelector('svg')).toBeNull();

    // Switch to 'process' in one click without erasing first.
    fireEvent.click(opts[2]);
    expect(input.value).toBe('process');
    expect(screen.queryByTestId('prefilled-suggestions')).toBeNull();

    // Pressing ArrowDown on the pre-filled value re-opens the full list and highlights the first item.
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    const reopened = screen.getByTestId('prefilled-suggestions');
    const reopenedOpts = within(reopened).getAllByRole('option');
    expect(reopenedOpts).toHaveLength(3);
    expect(reopenedOpts[0].getAttribute('aria-selected')).toBe('true');
    expect(reopenedOpts[2].hasAttribute('data-selected')).toBe(true);

    // Typing an exact sole match filters and auto-hides the dropdown cleanly.
    fireEvent.change(input, { target: { value: 'user' } });
    expect(screen.queryByTestId('prefilled-suggestions')).toBeNull();
  });

  it('supports keyboard ArrowDown, ArrowUp, Enter selection without submitting form, and Escape close', () => {
    const onSubmit = vi.fn();
    render(
      <Harness
        options={['user', 'host', 'process']}
        onSubmit={onSubmit}
        listTestId="kind-suggestions"
      />,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    fireEvent.focus(input);
    expect(screen.getByTestId('kind-suggestions')).toBeTruthy();

    // ArrowDown twice highlights 'host'; Enter picks it without submitting the enclosing form.
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    expect(screen.getByRole('option', { name: 'host' }).getAttribute('aria-selected')).toBe('true');

    fireEvent.keyDown(input, { key: 'Enter' });
    expect(input.value).toBe('host');
    expect(onSubmit).not.toHaveBeenCalled();
    expect(screen.queryByTestId('kind-suggestions')).toBeNull();

    // Clear and re-open, then ArrowUp wraps to the last item; Escape closes without selecting.
    fireEvent.change(input, { target: { value: '' } });
    fireEvent.keyDown(input, { key: 'ArrowUp' });
    expect(screen.getByRole('option', { name: 'process' }).getAttribute('aria-selected')).toBe('true');

    fireEvent.keyDown(input, { key: 'Escape' });
    expect(screen.queryByTestId('kind-suggestions')).toBeNull();
    expect(input.value).toBe('');
  });

  it('commits option selection on click (not mousedown/right-click) and preserves input type on synthetic onChange events (P2-1, P3-3)', () => {
    const onChangeSpy = vi.fn();
    const onNativeChangeEvent = vi.fn();
    render(
      <Harness
        options={['claude-opus', 'claude-sonnet']}
        useNativeOnChange
        onValueChange={onChangeSpy}
        onNativeChangeEvent={onNativeChangeEvent}
        listTestId="model-suggestions"
      />,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    fireEvent.focus(input);

    const opt = screen.getByRole('option', { name: 'claude-sonnet' });

    // Right-click (button: 2) or mousedown alone must NOT commit selection.
    fireEvent.mouseDown(opt, { button: 2 });
    fireEvent.contextMenu(opt);
    expect(input.value).toBe('');
    expect(onChangeSpy).not.toHaveBeenCalled();

    // Normal click commits selection and forwards type/name/id on synthetic target.
    fireEvent.click(opt);
    expect(input.value).toBe('claude-sonnet');
    expect(onChangeSpy).toHaveBeenCalledWith('claude-sonnet');
    const lastEvent = onNativeChangeEvent.mock.lastCall?.[0] as React.ChangeEvent<HTMLInputElement>;
    expect(lastEvent.target.type).toBe('text');
    expect(screen.queryByTestId('model-suggestions')).toBeNull();
  });

  it('invokes composed onKeyDown only for unconsumed keys and stops Enter propagation when picking a highlighted option (P2-3)', () => {
    const childKeyDown = vi.fn();
    const parentKeyDown = vi.fn();

    render(
      <div onKeyDown={parentKeyDown}>
        <Harness
          options={['alpha', 'beta']}
          onKeyDown={childKeyDown}
          listTestId="keydown-suggestions"
        />
      </div>,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    fireEvent.focus(input);

    // Highlight first item via ArrowDown (consumed -> neither child nor parent onKeyDown runs).
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    expect(childKeyDown).not.toHaveBeenCalled();
    expect(parentKeyDown).not.toHaveBeenCalled();

    // Enter with active highlight selects option and stops propagation.
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(input.value).toBe('alpha');
    expect(childKeyDown).not.toHaveBeenCalled();
    expect(parentKeyDown).not.toHaveBeenCalled();

    // Enter with NO highlighted option passes through to caller onKeyDown and bubbles to parent.
    fireEvent.keyDown(input, { key: 'Enter' });
    expect(childKeyDown).toHaveBeenCalledTimes(1);
    expect(parentKeyDown).toHaveBeenCalledTimes(1);
  });

  it('works inside a Radix Dialog with a single dialog role, click selection, and layered Escape dismissal (P2-2)', () => {
    function DialogHarness() {
      const [dialogOpen, setDialogOpen] = useState(true);
      const [val, setVal] = useState('');
      return (
        <Dialog open={dialogOpen} onOpenChange={setDialogOpen}>
          <DialogContent>
            <DialogHeader>
              <DialogTitle>Add binding</DialogTitle>
              <DialogDescription>Choose a source</DialogDescription>
            </DialogHeader>
            <SuggestionInput
              aria-label="Log source"
              value={val}
              onValueChange={setVal}
              options={['corp_okta_prod', 'aws_cloudtrail']}
              listTestId="dialog-suggestions"
            />
          </DialogContent>
        </Dialog>
      );
    }

    render(<DialogHarness />);
    const input = screen.getByRole('combobox', { name: 'Log source' }) as HTMLInputElement;

    fireEvent.focus(input);
    expect(screen.getByTestId('dialog-suggestions')).toBeTruthy();

    // Only ONE role="dialog" exists (PopoverContent does not inject a nested unlabeled dialog).
    expect(screen.getAllByRole('dialog')).toHaveLength(1);

    // Escape closes ONLY the suggestion popover while leaving the enclosing Dialog open.
    fireEvent.keyDown(input, { key: 'Escape' });
    expect(screen.queryByTestId('dialog-suggestions')).toBeNull();
    expect(screen.getAllByRole('dialog')).toHaveLength(1);

    // Re-open and click an option -> selects without closing the Dialog.
    fireEvent.click(input);
    fireEvent.click(screen.getByRole('option', { name: 'corp_okta_prod' }));
    expect(input.value).toBe('corp_okta_prod');
    expect(screen.queryByTestId('dialog-suggestions')).toBeNull();
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
  });

  it('allows free-form custom entry and permits Enter form submit when nothing is highlighted', () => {
    const onSubmit = vi.fn();
    render(
      <Harness
        options={['aws_cloudtrail', 'okta_system_log']}
        onSubmit={onSubmit}
        listTestId="custom-suggestions"
      />,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    fireEvent.focus(input);
    fireEvent.change(input, { target: { value: 'custom_corp_firewall' } });

    expect(input.value).toBe('custom_corp_firewall');
    // Zero matching options hides the popover cleanly.
    expect(screen.queryByTestId('custom-suggestions')).toBeNull();

    // Submitting via button or Enter (when nothing highlighted) works normally.
    fireEvent.submit(input.closest('form')!);
    expect(onSubmit).toHaveBeenCalledTimes(1);
  });

  it('renders option labels and descriptions and filters against descriptions too', () => {
    render(
      <Harness
        options={[
          { value: 'src_endpoint.ip', description: 'ip_t (recommended)' },
          { value: 'actor.user.name', description: 'string_t (optional)' },
        ]}
        listTestId="ocsf-suggestions"
      />,
    );

    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    fireEvent.focus(input);
    const list = screen.getByTestId('ocsf-suggestions');
    expect(list.textContent).toContain('src_endpoint.ip');
    expect(list.textContent).toContain('ip_t (recommended)');
    expect(list.textContent).toContain('actor.user.name');
    expect(list.textContent).toContain('string_t (optional)');

    fireEvent.change(input, { target: { value: 'ip_t' } });
    const filtered = within(screen.getByTestId('ocsf-suggestions')).getAllByRole('option');
    expect(filtered).toHaveLength(1);
    expect(filtered[0].getAttribute('data-value')).toBe('src_endpoint.ip');
  });

  it('handles empty options cleanly without opening a listbox', () => {
    render(<Harness options={[]} listTestId="empty-suggestions" />);
    const input = screen.getByRole('combobox', { name: 'Field' }) as HTMLInputElement;
    fireEvent.focus(input);
    fireEvent.keyDown(input, { key: 'ArrowDown' });
    expect(screen.queryByTestId('empty-suggestions')).toBeNull();
    expect(input.getAttribute('aria-expanded')).toBe('false');
  });

  it('preserves standard input attributes (id, name, placeholder, disabled, data-testid)', () => {
    render(
      <Harness
        id="my-field"
        name="source_type"
        placeholder="e.g. okta"
        data-testid="my-suggestion-input"
        disabled
        options={['okta']}
      />,
    );

    const input = screen.getByTestId('my-suggestion-input') as HTMLInputElement;
    expect(input.id).toBe('my-field');
    expect(input.name).toBe('source_type');
    expect(input.placeholder).toBe('e.g. okta');
    expect(input.disabled).toBe(true);
    expect(input.getAttribute('autocomplete')).toBe('off');
  });
});
