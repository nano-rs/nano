// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
// The panel editor is a sheet with its own discard question (DSH47): Esc,
// Cancel and the header X must ask before dropping edits.
import { afterEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';

vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: {} }) }));
vi.mock('@/contexts/AuthContext', () => ({ useAuth: () => ({ hasPermission: () => true }) }));
vi.mock('@/enterprise/hooks/use-melod-job', () => ({ useMelodJob: () => ({ start: vi.fn() }) }));
vi.mock('@/components/editor', () => ({ QueryEditor: () => null }));
vi.mock('@/components/search/DatasetSelector', () => ({ DatasetSelector: () => null }));
vi.mock('./QueryTestModal', () => ({ QueryTestModal: () => null }));
vi.mock('@/hooks/useSchemaFieldMap', () => ({ useSchemaFieldMap: () => ({ isOcsf: true }) }));

import { PanelEditor } from './PanelEditor';

afterEach(cleanup);

it('closes at once when nothing changed', () => {
  const onCancel = vi.fn();
  render(<PanelEditor onSave={vi.fn()} onCancel={onCancel} />);
  fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
  expect(onCancel).toHaveBeenCalledTimes(1);
});

it('asks before Esc drops an edited panel', async () => {
  const onCancel = vi.fn();
  render(<PanelEditor onSave={vi.fn()} onCancel={onCancel} />);
  fireEvent.change(screen.getByPlaceholderText('Enter panel title'), { target: { value: 'Failed logons' } });
  fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
  const discard = await screen.findByRole('button', { name: /discard/i });
  expect(onCancel).not.toHaveBeenCalled();
  fireEvent.click(discard);
  await waitFor(() => expect(onCancel).toHaveBeenCalledTimes(1));
});
