// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
/**
 * NAN-5842: the rule editor overflow ("Rule actions") menu uses the shared
 * DropdownMenu compact density and destructive variant, so its rows get the
 * app-standard 12px text, 8px icon gap and 16px icons instead of the bare
 * shadcn item (14px text, no gap, icons jammed against the label). The real
 * rendering is checked by screenshot; these pin the class contract.
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { EditorTopBar } from './EditorTopBar';

vi.mock('@/hooks/use-capabilities', () => ({
  useCapabilities: () => ({ capabilities: { aiTuning: false } }),
}));

afterEach(cleanup);

const META = {
  title: 'nan5842_menu_check',
  severity: 'medium',
  mode: 'staging',
  folder: 'Automated',
  tags: '',
} as unknown as Parameters<typeof EditorTopBar>[0]['metadata'];

const classes = (el: Element) => el.className.toString().split(/\s+/);

function openMenu() {
  render(
    <EditorTopBar
      metadata={META}
      isNewMode={false}
      apiMode="staging"
      dirty={false}
      saving={false}
      valid
      viewMode="code"
      onViewMode={() => {}}
      onBack={() => {}}
      onSave={() => {}}
      onOpenTest={() => {}}
      onDuplicate={() => {}}
      onFormat={() => {}}
      onPromote={() => {}}
      onArchive={() => {}}
      onDelete={() => {}}
    />,
  );
  const trigger = screen.getByRole('button', { name: 'Rule actions' });
  fireEvent.keyDown(trigger, { key: 'Enter' });
  return screen.getByRole('menu');
}

describe('rule editor overflow menu (NAN-5842)', () => {
  it('rows use the shared compact menu density: 13px text, 8px icon gap, 16px non-shrinking icons', () => {
    const menu = openMenu();
    const items = within(menu).getAllByRole('menuitem');
    expect(items.length).toBeGreaterThanOrEqual(4);
    for (const item of items) {
      const c = classes(item);
      expect(c).toContain('gap-2');
      expect(c).toContain('text-[13px]');
      expect(c).toContain('min-h-8');
      expect(c).toContain('[&>svg]:size-4');
      expect(c).not.toContain('text-sm');
      const svg = item.querySelector('svg');
      expect(svg).not.toBeNull();
      // No per-icon size class fighting the item's icon sizing.
      expect(svg!.getAttribute('class') ?? '').not.toMatch(/\bw-3\.5\b/);
      expect(svg!.getAttribute('stroke-width')).toBe('1.5');
    }
  });

  it('archive and delete use the shared destructive variant, other rows do not', () => {
    const menu = openMenu();
    const destructive = ['Archive rule', 'Delete forever'];
    for (const item of within(menu).getAllByRole('menuitem')) {
      const isDestructive = destructive.some((d) => item.textContent?.includes(d));
      expect(classes(item).includes('text-destructive')).toBe(isDestructive);
    }
  });

  it('section labels use the shared sentence-case label style', () => {
    const menu = openMenu();
    const label = within(menu).getByText('Rule actions');
    expect(classes(label)).toEqual(expect.arrayContaining(['text-[12px]', 'font-medium', 'text-muted-foreground']));
    expect(classes(label)).not.toContain('uppercase');
  });

  it('disables Promote to alerting for live dataset=deviations rules with clear 2.7.3 explanation', () => {
    const onPromote = vi.fn();
    render(
      <EditorTopBar
        metadata={{ ...META, dataset: 'deviations', mode: 'live' } as Parameters<typeof EditorTopBar>[0]['metadata']}
        query="deviation.surprise_bits >= 8"
        isNewMode={false}
        apiMode="live"
        dirty={false}
        saving={false}
        valid
        viewMode="code"
        onViewMode={() => {}}
        onBack={() => {}}
        onSave={() => {}}
        onPromote={onPromote}
      />,
    );
    const trigger = screen.getByRole('button', { name: 'Rule actions' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    const promoteItem = screen.getByTestId('promote-alerting-disabled');
    expect(promoteItem.getAttribute('aria-disabled')).toBe('true');
    expect(promoteItem.getAttribute('title')).toContain('2.7.3');
    expect(promoteItem.getAttribute('title')).toContain('Staging and Live');
    fireEvent.click(promoteItem);
    expect(onPromote).not.toHaveBeenCalled();
  });

  it('still allows Promote to live for staging dataset=deviations rules', () => {
    const onPromote = vi.fn();
    render(
      <EditorTopBar
        metadata={{ ...META, dataset: 'deviations', mode: 'staging' } as Parameters<typeof EditorTopBar>[0]['metadata']}
        query="deviation.surprise_bits >= 8"
        isNewMode={false}
        apiMode="staging"
        dirty={false}
        saving={false}
        valid
        viewMode="code"
        onViewMode={() => {}}
        onBack={() => {}}
        onSave={() => {}}
        onPromote={onPromote}
      />,
    );
    const trigger = screen.getByRole('button', { name: 'Rule actions' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    const promoteItem = screen.getByRole('menuitem', { name: /Promote to live/i });
    expect(promoteItem.getAttribute('aria-disabled')).toBeNull();
    fireEvent.click(promoteItem);
    expect(onPromote).toHaveBeenCalledTimes(1);
  });

  it('locks Save, Test rule, Format query, and Discard while comparing versions (NAN-6288)', () => {
    const onSave = vi.fn();
    const onOpenTest = vi.fn();
    const onFormat = vi.fn();
    const onViewMode = vi.fn();

    render(
      <EditorTopBar
        metadata={META}
        isNewMode={false}
        apiMode="staging"
        comparingVersion
        dirty
        saving={false}
        valid
        viewMode="code"
        onViewMode={onViewMode}
        onBack={() => {}}
        onSave={onSave}
        onOpenTest={onOpenTest}
        onFormat={onFormat}
        onDiscard={() => {}}
        enabledLenses={new Set(['code', 'flow', 'form'])}
      />,
    );

    const saveBtn = screen.getByRole('button', { name: /Save rule/i });
    const testBtn = screen.getByRole('button', { name: /Test rule/i });
    expect((saveBtn as HTMLButtonElement).disabled).toBe(true);
    expect((testBtn as HTMLButtonElement).disabled).toBe(true);
    // Disabled buttons carry pointer-events-none, so the hoverable title lives
    // on their wrapper span while aria-description stays on the button itself.
    expect(saveBtn.parentElement?.getAttribute('title')).toBe(
      'Exit comparison to edit, test, or save',
    );
    expect(testBtn.parentElement?.getAttribute('title')).toBe(
      'Exit comparison to edit, test, or save',
    );
    expect(saveBtn.getAttribute('aria-description')).toBe(
      'Exit comparison to edit, test, or save',
    );
    expect(testBtn.getAttribute('aria-description')).toBe(
      'Exit comparison to edit, test, or save',
    );

    // Switching to Flow lens remains available so the user can jump back to editing views
    fireEvent.click(screen.getByRole('button', { name: /flow/i }));
    expect(onViewMode).toHaveBeenCalledWith('flow');

    // Format query and Discard changes are disabled inside the overflow menu with
    // hoverable wrapper titles and aria-description.
    const trigger = screen.getByRole('button', { name: 'Rule actions' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    const formatItem = screen.getByRole('menuitem', { name: /Format query/i });
    const discardItem = screen.getByRole('menuitem', { name: /Discard changes/i });
    expect(formatItem.getAttribute('aria-disabled')).toBe('true');
    expect(discardItem.getAttribute('aria-disabled')).toBe('true');
    expect(formatItem.parentElement?.getAttribute('title')).toBe(
      'Exit comparison to edit, test, or save',
    );
    expect(discardItem.parentElement?.getAttribute('title')).toBe(
      'Exit comparison to edit, test, or save',
    );
    expect(formatItem.getAttribute('aria-description')).toBe(
      'Exit comparison to edit, test, or save',
    );
    expect(discardItem.getAttribute('aria-description')).toBe(
      'Exit comparison to edit, test, or save',
    );
  });
});
