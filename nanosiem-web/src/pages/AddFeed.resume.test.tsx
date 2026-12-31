// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-6112: Add Feed saves progress as the user goes and picks up where they
 * left off: on reload (`?session=`), from a draft (`?source_id=`), and from
 * the "Pick up where you left off?" prompt. Start over clears the saved
 * progress and can delete the draft. A token is never saved.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter, useLocation } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn().mockResolvedValue(true) }));

type StoredSession = {
  id: string; user_id: string; log_source_id: string | null; step: string; title: string; state: Record<string, unknown>;
  revision: number; created_at: string; updated_at: string; log_source_name?: string | null; log_source_lifecycle_status?: string | null;
};
const store = vi.hoisted(() => ({ sessions: new Map<string, StoredSession>() }));
const mocks = vi.hoisted(() => ({
  createLogSource: vi.fn(), updateLogSource: vi.fn(), deployLogSource: vi.fn(), deleteLogSource: vi.fn(),
  getLogSource: vi.fn(), createToken: vi.fn(), getStatus: vi.fn(), listLogSources: vi.fn(), listStatus: vi.fn(),
  validateLogSourceVrl: vi.fn(), melodStart: vi.fn(),
  save: vi.fn(), get: vi.fn(), list: vi.fn(), discard: vi.fn(),
}));
const access = vi.hoisted(() => ({ permissions: new Set<string>() }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u1' }, hasPermission: (permission: string) => access.permissions.has(permission) }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }), toast: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: { melod: true } }) }));
vi.mock('@/enterprise/hooks/use-melod-job', async (original) => ({
  ...(await original<typeof import('@/enterprise/hooks/use-melod-job')>()),
  useMelodJob: () => ({ start: mocks.melodStart, cancel: vi.fn(), loading: false }),
}));
vi.mock('@/components/editor/VrlEditor', () => ({
  VrlEditor: ({ value, onChange }: { value: string; onChange: (v: string) => void }) => (
    <textarea aria-label="VRL" value={value} onChange={(e) => onChange(e.target.value)} />
  ),
}));
vi.mock('@/lib/api', () => ({
  ApiClientError: class extends Error {},
  api: {
    getSchemaFields: async () => ({ schema: 'ocsf', fields: [] }),
    getIngestEndpoint: async () => ({ base_url: 'http://siem.local', hostname: 'siem.local', scheme: 'http', hec_url: 'http://siem.local:8088',
      hec_event_url: 'http://siem.local:8088/services/collector/event', hec_health_url: '', nano_https_url: 'http://siem.local/ingest',
      otlp_logs_url: 'http://siem.local/otlp/v1/logs', otlp_traces_url: '', otlp_metrics_url: '', configured: true }),
    listLogSources: mocks.listLogSources,
    logSourceConnect: { listStatus: mocks.listStatus, getStatus: mocks.getStatus },
    listSourceConfigs: async () => [],
    listRoutingRules: async () => [],
    getLogSource: mocks.getLogSource,
    createLogSource: mocks.createLogSource,
    updateLogSource: mocks.updateLogSource,
    deployLogSource: mocks.deployLogSource,
    deleteLogSource: mocks.deleteLogSource,
    validateNamespace: async () => ({ valid: true }),
    validateLogSourceVrl: mocks.validateLogSourceVrl,
    testLogSourceVrl: async () => ({ success: true, output: {} }),
    search: async () => ({ results: [] }),
    getSourceTypes: async () => [],
    ingestTokens: { create: mocks.createToken },
    parserRepositories: {
      importParser: vi.fn(),
      listRepositories: async () => ({ repositories: [] }),
      listParsers: async () => [],
    },
    addFeedSessions: { save: mocks.save, get: mocks.get, list: mocks.list, discard: mocks.discard },
  },
}));

import { AddFeed } from './AddFeed';
import { clearRecentIssuedTokens } from '@/lib/recent-issued-tokens';

function LocationProbe() {
  const location = useLocation();
  return <span data-testid="location">{`${location.pathname}${location.search}`}</span>;
}
let lastClient: QueryClient | null = null;
function renderAddFeed(entry = '/ingestion/log-sources/new') {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  lastClient = client;
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[entry]}>
        <AddFeed />
        <LocationProbe />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const NOW = '2026-11-29T12:00:00Z';
function snapshot(over: Record<string, unknown> = {}) {
  return {
    v: 1, activeStep: 1, revealedStep: 0, catalogType: 'custom', feedId: '', name: '', nameTouched: false, identifierTouched: false,
    extraMatchValues: [], nsPrefix: 'default', nsSuffix: '', category: '', vendor: '', product: '', description: '', transport: 'push',
    protocol: 'nano_https', otlpSignal: 'log', sourceConfigId: '', entryPath: 'paste', sampleText: '', samplesTrimmed: false, vrl: '',
    timezone: 'UTC', persistedSourceType: null, repositoryDeployed: false, draftId: null, repairInterrupted: false, beforeRepairVrl: null,
    ...over,
  };
}
function seed(session: Partial<StoredSession> & { id: string; state: Record<string, unknown> }) {
  store.sessions.set(session.id, {
    user_id: 'u1', log_source_id: null, step: 'source', title: '', revision: 3, created_at: NOW, updated_at: NOW, ...session,
  });
}
const lastSavedState = () => {
  const calls = mocks.save.mock.calls;
  return calls.length ? (calls[calls.length - 1][1].state as Record<string, unknown>) : null;
};

beforeEach(() => {
  access.permissions = new Set(['log_sources:view', 'log_sources:create', 'log_sources:edit', 'log_sources:delete', 'melod:parser', 'settings:system']);
  Element.prototype.scrollIntoView ??= () => {};
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;
  store.sessions.clear();
  mocks.listLogSources.mockReset().mockResolvedValue([]);
  mocks.listStatus.mockReset().mockResolvedValue([]);
  mocks.getStatus.mockReset().mockResolvedValue({ source_id: 'lsrc_new', route_key: 'vercel', state: 'awaiting_data', deployed: false,
    lifecycle_status: 'draft', push_capable: true, events_24h: 0, active_tokens: 0, tokens: [] });
  mocks.createLogSource.mockReset().mockResolvedValue({ id: 'lsrc_new' });
  mocks.updateLogSource.mockReset().mockResolvedValue({ id: 'lsrc_new' });
  mocks.deployLogSource.mockReset().mockResolvedValue({ success: true });
  mocks.deleteLogSource.mockReset().mockResolvedValue({ deleted: true });
  mocks.createToken.mockReset().mockResolvedValue({ token: 'nit_TOKENVALUE', credential: { credential_id: 'cred-1', name: 'vercel-hec',
    token_prefix: 'nit_TOKENVA', state: 'active', route_key: 'vercel', created_at: '', revocable: true } });
  mocks.getLogSource.mockReset().mockResolvedValue({
    id: 'lsrc_new', name: 'Vercel', match_values: ['vercel'], parser_vrl: '.old = 1', namespace: 'default', timezone: 'UTC',
    source_type: 'routed', lifecycle_status: 'draft', updated_at: '2026-11-29T11:00:00Z',
  });
  mocks.validateLogSourceVrl.mockReset().mockResolvedValue({ valid: true, errors: [], diagnostics: [] });
  mocks.melodStart.mockReset();
  mocks.save.mockReset().mockImplementation(async (id: string, body: { step: string; title: string; state: Record<string, unknown>; log_source_id?: string | null }) => {
    const prev = store.sessions.get(id);
    const revision = (prev?.revision ?? 0) + 1;
    store.sessions.set(id, { id, user_id: 'u1', log_source_id: body.log_source_id ?? prev?.log_source_id ?? null, step: body.step, title: body.title,
      state: body.state, revision, created_at: NOW, updated_at: NOW });
    return { id, revision, updated_at: NOW, log_source_id: body.log_source_id ?? null, conflict: false, stripped_keys: [] };
  });
  mocks.get.mockReset().mockImplementation(async (id: string) => {
    const s = store.sessions.get(id);
    if (!s) throw Object.assign(new Error('not found'), { status: 404 });
    return { ...s, log_source_lifecycle_status: s.log_source_id ? (s.log_source_lifecycle_status ?? 'draft') : null };
  });
  mocks.list.mockReset().mockImplementation(async (opts: { logSourceId?: string } = {}) => ({
    can_manage_all: true,
    sessions: [...store.sessions.values()]
      .filter((s) => !opts.logSourceId || s.log_source_id === opts.logSourceId)
      .map((s) => ({ ...s, log_source_lifecycle_status: s.log_source_id ? (s.log_source_lifecycle_status ?? 'draft') : null })),
  }));
  mocks.discard.mockReset().mockImplementation(async (id: string) => {
    store.sessions.delete(id);
    return { id };
  });
  clearRecentIssuedTokens();
  localStorage.removeItem('add-feed-side-pane-collapsed');
});
afterEach(cleanup);

/** Wave 23: Step 1 starts in the source catalog; open the Custom source view to type a name. */
async function openCustomSourceInput(timeout = 2000): Promise<HTMLInputElement> {
  const existing = screen.queryByLabelText('Source name');
  if (existing) return existing as HTMLInputElement;
  fireEvent.click(await screen.findByTestId('choose-custom-source', {}, { timeout }));
  return (await screen.findByLabelText('Source name', {}, { timeout })) as HTMLInputElement;
}

it('saves on every step change, attaches to the draft, and never saves the token', async () => {
  renderAddFeed();
  fireEvent.change(await openCustomSourceInput(), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  await waitFor(() => expect(mocks.save).toHaveBeenCalled());
  const [firstId, firstBody] = mocks.save.mock.calls[0];
  expect(firstBody.step).toBe('details');
  expect(firstBody.title).toBe('Vercel');
  expect(firstBody.log_source_id).toBeNull();
  // The address names the session, so a reload comes back here.
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain(`session=${firstId}`));

  fireEvent.click(screen.getByTestId('details-continue'));
  await waitFor(() => expect(mocks.save.mock.calls.at(-1)?.[1].step).toBe('transport'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.save.mock.calls.at(-1)?.[1].step).toBe('connect'));
  expect(mocks.save.mock.calls.at(-1)?.[1].log_source_id).toBe('lsrc_new');
  expect(lastSavedState()?.protocol).toBe('hec');

  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
  fireEvent.click(screen.getByTestId('connect-continue'));
  await waitFor(() => expect(mocks.save.mock.calls.at(-1)?.[1].step).toBe('parse'));
  // Every save used the same session id, and none carried the one-time token.
  for (const [id, body] of mocks.save.mock.calls) {
    expect(id).toBe(firstId);
    expect(JSON.stringify(body)).not.toContain('nit_TOKENVALUE');
  }
  expect(await screen.findByTestId('add-feed-save-status')).toBeTruthy();
});

it('saves edits after a short pause while typing', async () => {
  renderAddFeed();
  fireEvent.change(await openCustomSourceInput(), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await waitFor(() => expect(mocks.save).toHaveBeenCalledTimes(1));
  fireEvent.change(screen.getByLabelText('Vendor'), { target: { value: 'Vercel Inc' } });
  await waitFor(() => expect(lastSavedState()?.vendor).toBe('Vercel Inc'), { timeout: 4000 });
  expect(mocks.save.mock.calls.at(-1)?.[1].step).toBe('details');
});

it('a reload on Details (?session=) comes back to Details with everything filled in', async () => {
  seed({ id: 's-details', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, revealedStep: 1, feedId: 'okta', name: 'Okta', nameTouched: true, vendor: 'Okta Inc' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-details');
  const identifier = await screen.findByTestId('feed-identifier');
  expect((identifier as HTMLInputElement).value).toBe('okta');
  expect((screen.getByLabelText('Vendor') as HTMLInputElement).value).toBe('Okta Inc');
  expect(screen.queryByTestId('add-feed-resume-prompt')).toBeNull();
});

it('a saved session past Transport without a draft goes back to Transport', async () => {
  seed({ id: 's-odd', step: 'parse', title: 'Okta', state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'okta', name: 'Okta', nameTouched: true }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-odd');
  expect(await screen.findByTestId('transport-continue')).toBeTruthy();
  expect(screen.queryByTestId('parse-panes')).toBeNull();
});

it('a reload mid-parse returns to Parse with the samples, mode and newer parser', async () => {
  seed({ id: 's-parse', log_source_id: 'lsrc_new', step: 'parse', title: 'Vercel', updated_at: NOW,
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', nameTouched: true, draftId: 'lsrc_new',
      sampleText: '{"a":1}\n{"a":2}', vrl: '.new = 2', protocol: 'hec' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-parse&source_id=lsrc_new&stage=parse');
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  await waitFor(() => expect((screen.getByLabelText('VRL') as HTMLTextAreaElement).value).toBe('.new = 2'));
  expect(screen.getByDisplayValue(/\{"a":1\}/)).toBeTruthy();
});

it('a draft opened from Log Sources (?source_id=) finds the saved session for it', async () => {
  seed({ id: 's-draft', log_source_id: 'lsrc_new', step: 'review', title: 'Vercel',
    state: snapshot({ activeStep: 4, revealedStep: 5, feedId: 'vercel', name: 'Vercel', nameTouched: true, draftId: 'lsrc_new', vrl: '.new = 2' }) });
  // Log Sources' "Continue setup" only guesses the stage (NAN-6118: stage_hint).
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_new&stage_hint=connect');
  await waitFor(() => expect(mocks.list).toHaveBeenCalledWith({ logSourceId: 'lsrc_new' }));
  // The saved step wins over the guessed stage.
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain('stage=review'));
  expect(screen.getByTestId('location').textContent).toContain('session=s-draft');
  expect(screen.getByTestId('location').textContent).not.toContain('stage_hint');
});

it('NAN-6118: a stage_hint with nothing saved opens that step', async () => {
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_new&stage_hint=parse');
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
});

it('the source wins over an older saved copy for the parser', async () => {
  seed({ id: 's-old', log_source_id: 'lsrc_new', step: 'parse', title: 'Vercel', updated_at: '2026-11-29T10:00:00Z',
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', draftId: 'lsrc_new', vrl: '.stale = 1', sampleText: 'x' }) });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_new');
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  await waitFor(() => expect((screen.getByLabelText('VRL') as HTMLTextAreaElement).value).toBe('.old = 1'));
});

it('leaving mid-repair returns to Parse with the latest parser and does not run the repair again', async () => {
  seed({ id: 's-repair', log_source_id: 'lsrc_new', step: 'parse', title: 'Vercel',
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', draftId: 'lsrc_new', sampleText: '{"a":1}',
      vrl: '.attempt = 2', repairInterrupted: true, beforeRepairVrl: '.before = 1' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-repair&source_id=lsrc_new');
  const notice = await screen.findByTestId('repair-interrupted');
  expect((screen.getByLabelText('VRL') as HTMLTextAreaElement).value).toBe('.attempt = 2');
  expect(mocks.melodStart).not.toHaveBeenCalled();
  fireEvent.click(within(notice).getByRole('button', { name: 'Use the parser from before' }));
  await waitFor(() => expect((screen.getByLabelText('VRL') as HTMLTextAreaElement).value).toBe('.before = 1'));
  expect(screen.queryByTestId('repair-interrupted')).toBeNull();
  // The next save records no running repair.
  await waitFor(() => expect(lastSavedState()?.vrl).toBe('.before = 1'), { timeout: 4000 });
  expect(lastSavedState()?.repairInterrupted).toBe(false);
});

it('offers "Pick up where you left off?" and Resume restores the session', async () => {
  seed({ id: 's-early', step: 'transport', title: 'Okta', state: snapshot({ activeStep: 5, revealedStep: 2, feedId: 'okta', name: 'Okta', nameTouched: true, transport: 'push', protocol: 'otlp_http' }) });
  renderAddFeed();
  const prompt = await screen.findByTestId('add-feed-resume-prompt');
  expect(prompt.textContent).toContain('Pick up where you left off?');
  expect(prompt.textContent).toContain('Okta');
  expect(prompt.textContent).toContain('How data arrives');
  // The wizard waits for the choice.
  expect(screen.queryByTestId('source-catalog')).toBeNull();
  expect(screen.queryByLabelText('Source name')).toBeNull();
  fireEvent.click(screen.getByTestId('add-feed-resume'));
  expect(await screen.findByTestId('transport-continue')).toBeTruthy();
  expect(screen.getByTestId('add-feed-linear').textContent).toContain('okta');
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain('session=s-early'));
});

it('a deep link to a source type skips the prompt', async () => {
  seed({ id: 's-early', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, revealedStep: 1, name: 'Okta', feedId: 'okta' }) });
  renderAddFeed('/ingestion/log-sources/new?type=okta');
  expect(await openCustomSourceInput()).toBeTruthy();
  expect(screen.queryByTestId('add-feed-resume-prompt')).toBeNull();
});

it('a session whose source was published is dropped, not offered', async () => {
  seed({ id: 's-done', log_source_id: 'lsrc_pub', log_source_lifecycle_status: 'active', step: 'review', title: 'Done', state: snapshot({ activeStep: 4 }) });
  renderAddFeed();
  expect(await openCustomSourceInput()).toBeTruthy();
  expect(screen.queryByTestId('add-feed-resume-prompt')).toBeNull();
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-done'));
});

it('Start over on the prompt clears the saved progress and can delete the draft', async () => {
  seed({ id: 's-draft', log_source_id: 'lsrc_new', log_source_name: 'Vercel', step: 'parse', title: 'Vercel', state: snapshot({ activeStep: 3, draftId: 'lsrc_new' }) });
  renderAddFeed();
  fireEvent.click(await screen.findByTestId('add-feed-resume-start-over'));
  const dialog = await screen.findByRole('alertdialog');
  expect(dialog.textContent).toContain('Start over?');
  fireEvent.click(within(dialog).getByRole('checkbox'));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-draft'));
  await waitFor(() => expect(mocks.deleteLogSource).toHaveBeenCalledWith('lsrc_new'));
  const sourceName = await openCustomSourceInput();
  expect(sourceName.value).toBe('');
});

it('Start over on the prompt keeps the draft unless asked', async () => {
  seed({ id: 's-draft', log_source_id: 'lsrc_new', log_source_name: 'Vercel', step: 'parse', title: 'Vercel', state: snapshot({ activeStep: 3, draftId: 'lsrc_new' }) });
  renderAddFeed();
  fireEvent.click(await screen.findByTestId('add-feed-resume-start-over'));
  const dialog = await screen.findByRole('alertdialog');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-draft'));
  expect(mocks.deleteLogSource).not.toHaveBeenCalled();
});

it('Start over inside the wizard clears everything and drops the saved session', async () => {
  seed({ id: 's-details', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, revealedStep: 1, feedId: 'okta', name: 'Okta', nameTouched: true }) });
  // Another saved setup is not offered right after Start over.
  seed({ id: 's-other', step: 'transport', title: 'Zscaler', state: snapshot({ activeStep: 5, revealedStep: 2, name: 'Zscaler' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-details');
  await screen.findByTestId('feed-identifier');
  fireEvent.click(screen.getByTestId('add-feed-start-over'));
  const dialog = await screen.findByRole('alertdialog');
  // No draft yet: nothing to delete.
  expect(within(dialog).queryByRole('checkbox')).toBeNull();
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-details'));
  await waitFor(() => expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/new'));
  expect((await openCustomSourceInput()).value).toBe('');
  expect(screen.queryByTestId('add-feed-resume-prompt')).toBeNull();
});

it('without log_sources:create or edit nothing is saved and nothing is offered', async () => {
  access.permissions = new Set(['log_sources:view']);
  seed({ id: 's-early', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, name: 'Okta' }) });
  renderAddFeed();
  fireEvent.change(await openCustomSourceInput(), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  expect(screen.queryByTestId('add-feed-resume-prompt')).toBeNull();
  expect(mocks.list).not.toHaveBeenCalled();
  expect(mocks.save).not.toHaveBeenCalled();
});

// ----------------------------------------------------------------------------
// NAN-6112 review fixes
// ----------------------------------------------------------------------------

it('P2-2: restoring a session writes nothing until the user changes something', async () => {
  seed({ id: 's-details', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, revealedStep: 1, feedId: 'okta', name: 'Okta', nameTouched: true, vendor: 'Okta Inc' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-details');
  await screen.findByTestId('feed-identifier');
  await new Promise((resolve) => setTimeout(resolve, 2000)); // past the debounce
  expect(mocks.save).not.toHaveBeenCalled();
  fireEvent.change(screen.getByLabelText('Vendor'), { target: { value: 'Okta, Inc.' } });
  await waitFor(() => expect(lastSavedState()?.vendor).toBe('Okta, Inc.'), { timeout: 4000 });
  // It saves over the revision it read, so a race with another tab is flagged.
  expect(mocks.save.mock.calls[0][1].base_revision).toBe(3);
});

it('P2-2: the interrupted-repair choice survives saves until the user makes it', async () => {
  seed({ id: 's-repair', log_source_id: 'lsrc_new', step: 'parse', title: 'Vercel',
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', draftId: 'lsrc_new', sampleText: '{"a":1}',
      vrl: '.attempt = 2', repairInterrupted: true, beforeRepairVrl: '.before = 1' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-repair&source_id=lsrc_new');
  await screen.findByTestId('repair-interrupted');
  fireEvent.change(screen.getByDisplayValue('{"a":1}'), { target: { value: '{"a":1}\n{"a":2}' } });
  await waitFor(() => expect(lastSavedState()?.sampleText).toBe('{"a":1}\n{"a":2}'), { timeout: 4000 });
  expect(lastSavedState()?.repairInterrupted).toBe(true);
  expect(lastSavedState()?.beforeRepairVrl).toBe('.before = 1');
  expect(screen.getByTestId('repair-interrupted')).toBeTruthy();
});

it('P1-2: a saved session on a source published since is dropped and the source page opens', async () => {
  seed({ id: 's-pub', log_source_id: 'lsrc_new', step: 'parse', title: 'Vercel',
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', draftId: 'lsrc_new', vrl: '.stale = 1' }) });
  mocks.getLogSource.mockResolvedValue({
    id: 'lsrc_new', name: 'Vercel', match_values: ['vercel'], parser_vrl: '.live = 1', namespace: 'default', timezone: 'UTC',
    source_type: 'routed', lifecycle_status: 'active', updated_at: '2026-11-29T11:00:00Z',
  });
  renderAddFeed('/ingestion/log-sources/new?session=s-pub&source_id=lsrc_new&stage=parse');
  await waitFor(() => expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/lsrc_new'));
  expect(mocks.discard).toHaveBeenCalledWith('s-pub');
  expect(mocks.save).not.toHaveBeenCalled();
});

it('P1-2: a source opened without saved progress still works even when published', async () => {
  mocks.getLogSource.mockResolvedValue({
    id: 'lsrc_new', name: 'Vercel', match_values: ['vercel'], parser_vrl: '.live = 1', namespace: 'default', timezone: 'UTC',
    source_type: 'routed', lifecycle_status: 'active', updated_at: '2026-11-29T11:00:00Z',
  });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_new&stage=parse');
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  expect(screen.getByTestId('location').textContent).toContain('/ingestion/log-sources/new');
});

it('P1-2: a save refused because the source was published closes the session quietly', async () => {
  seed({ id: 's-draft', log_source_id: 'lsrc_new', step: 'parse', title: 'Vercel',
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', draftId: 'lsrc_new', sampleText: 'x' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-draft&source_id=lsrc_new');
  await screen.findByTestId('parse-panes');
  mocks.save.mockRejectedValueOnce(Object.assign(new Error('published'), { status: 409, code: 'SOURCE_PUBLISHED' }));
  fireEvent.change(screen.getByDisplayValue('x'), { target: { value: 'y' } });
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-draft'), { timeout: 4000 });
  expect(screen.queryByTestId('add-feed-source-gone')).toBeNull();
  // No further saves after it closed.
  fireEvent.change(screen.getByDisplayValue('y'), { target: { value: 'z' } });
  await new Promise((resolve) => setTimeout(resolve, 2000));
  expect(mocks.save).toHaveBeenCalledTimes(1);
});

it('P2-3: Start over refreshes the saved-session lists', async () => {
  seed({ id: 's-details', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, revealedStep: 1, feedId: 'okta', name: 'Okta', nameTouched: true }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-details');
  await screen.findByTestId('feed-identifier');
  const invalidate = vi.spyOn(lastClient!, 'invalidateQueries');
  fireEvent.click(screen.getByTestId('add-feed-start-over'));
  fireEvent.click(within(await screen.findByRole('alertdialog')).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(invalidate).toHaveBeenCalledWith({ queryKey: ['add-feed-sessions'] }));
});

it('P2-3: publishing drops the saved session and refreshes the lists', async () => {
  seed({ id: 's-review', log_source_id: 'lsrc_new', step: 'review', title: 'Vercel',
    state: snapshot({ activeStep: 4, revealedStep: 5, feedId: 'vercel', name: 'Vercel', nameTouched: true, draftId: 'lsrc_new', vrl: '. = .', sampleText: '' }) });
  renderAddFeed('/ingestion/log-sources/new?session=s-review&source_id=lsrc_new');
  const publish = await screen.findByRole('button', { name: /Publish source/ });
  const invalidate = vi.spyOn(lastClient!, 'invalidateQueries');
  // Acknowledge the warnings (no samples, no token) when asked, then publish.
  fireEvent.click(await screen.findByRole('checkbox', { name: /anyway with these warnings/ }));
  await waitFor(() => expect((publish as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(publish);
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-review'));
  expect(invalidate).toHaveBeenCalledWith({ queryKey: ['add-feed-sessions'] });
});

// ----------------------------------------------------------------------------
// NAN-6114: Start over on a resumed draft, and restores that cannot finish
// ----------------------------------------------------------------------------

function seedDraftSession() {
  seed({ id: 's-draft', log_source_id: 'lsrc_new', log_source_name: 'Vercel', step: 'parse', title: 'Vercel',
    state: snapshot({ activeStep: 3, revealedStep: 4, feedId: 'vercel', name: 'Vercel', nameTouched: true, draftId: 'lsrc_new', sampleText: 'x' }) });
}

async function startOverFromParse({ deleteDraft }: { deleteDraft: boolean }) {
  seedDraftSession();
  renderAddFeed('/ingestion/log-sources/new?session=s-draft&source_id=lsrc_new&stage=parse');
  await screen.findByTestId('parse-panes');
  expect(mocks.getLogSource).toHaveBeenCalledTimes(1);
  if (deleteDraft) {
    // The draft is gone after this: a late GET of it would 404.
    mocks.deleteLogSource.mockImplementation(async () => {
      mocks.getLogSource.mockRejectedValue(Object.assign(new Error('Log source not found'), { status: 404 }));
      return { deleted: true };
    });
  }
  fireEvent.click(screen.getByTestId('add-feed-start-over'));
  const dialog = await screen.findByRole('alertdialog');
  if (deleteDraft) fireEvent.click(within(dialog).getByRole('checkbox'));
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-draft'));
}

async function expectFreshWizard() {
  // Lands on step one, empty, right away: never on "Checking for saved progress".
  const sourceName = await openCustomSourceInput(2000);
  expect(sourceName.value).toBe('');
  expect(screen.queryByTestId('add-feed-restoring')).toBeNull();
  expect(screen.queryByTestId('add-feed-resume-prompt')).toBeNull();
  await waitFor(() => expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/new'));
  // The new wizard never asked for the old draft again.
  expect(mocks.getLogSource).toHaveBeenCalledTimes(1);
  expect(screen.queryByTestId('add-feed-restore-note')).toBeNull();
}

it('NAN-6114: Start over on a resumed draft lands on a fresh wizard and keeps the draft', async () => {
  await startOverFromParse({ deleteDraft: false });
  expect(mocks.deleteLogSource).not.toHaveBeenCalled();
  await expectFreshWizard();
});

it('NAN-6114: Start over that deletes the draft lands on a fresh wizard with no GET of the deleted draft', async () => {
  await startOverFromParse({ deleteDraft: true });
  await waitFor(() => expect(mocks.deleteLogSource).toHaveBeenCalledWith('lsrc_new'));
  await expectFreshWizard();
  // Nothing more happens later either.
  await new Promise((resolve) => setTimeout(resolve, 300));
  expect(mocks.getLogSource).toHaveBeenCalledTimes(1);
  expect(screen.queryByTestId('add-feed-restoring')).toBeNull();
});

it('NAN-6114: a draft that no longer exists opens a fresh wizard with a short note', async () => {
  seedDraftSession();
  mocks.getLogSource.mockRejectedValue(Object.assign(new Error('Log source not found'), { status: 404 }));
  renderAddFeed('/ingestion/log-sources/new?session=s-draft&source_id=lsrc_new&stage=parse');
  const note = await screen.findByTestId('add-feed-restore-note');
  expect(note.textContent).toContain('could not open your saved setup');
  expect((await openCustomSourceInput()).value).toBe('');
  expect(screen.queryByTestId('add-feed-restoring')).toBeNull();
  // The address no longer points at the missing draft, so a reload starts fresh too.
  await waitFor(() => expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/new'));
});

const LATE_SOURCE = { id: 'lsrc_new', name: 'Vercel', match_values: ['vercel'], parser_vrl: '.old = 1', namespace: 'default', timezone: 'UTC',
  source_type: 'routed', lifecycle_status: 'draft', updated_at: '2026-11-29T11:00:00Z' };
const RESUME_URL = '/ingestion/log-sources/new?session=s-draft&source_id=lsrc_new&stage=parse';

it('NAN-6114: a restore that takes too long keeps the setup and offers Try again', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  try {
    seedDraftSession();
    let resolveLate: (value: unknown) => void = () => {};
    mocks.getLogSource.mockImplementation(() => new Promise((resolve) => { resolveLate = resolve; }));
    renderAddFeed(RESUME_URL);
    expect(await screen.findByTestId('add-feed-restoring')).toBeTruthy();
    await vi.advanceTimersByTimeAsync(10_500);
    const panel = await screen.findByTestId('add-feed-restore-failed');
    expect(panel.textContent).toContain('taking too long');
    expect(screen.queryByTestId('add-feed-restoring')).toBeNull();
    // The address and the saved session are kept.
    expect(screen.getByTestId('location').textContent).toBe(RESUME_URL);
    expect(mocks.discard).not.toHaveBeenCalled();
    // A late answer to the abandoned attempt changes nothing.
    resolveLate(LATE_SOURCE);
    await vi.advanceTimersByTimeAsync(100);
    expect(screen.queryByTestId('parse-panes')).toBeNull();
    expect(screen.getByTestId('add-feed-restore-failed')).toBeTruthy();
    // Try again resumes the setup.
    mocks.getLogSource.mockReset().mockResolvedValue(LATE_SOURCE);
    fireEvent.click(screen.getByTestId('add-feed-restore-retry'));
    expect(await screen.findByTestId('parse-panes')).toBeTruthy();
    expect(mocks.getLogSource).toHaveBeenCalledWith('lsrc_new');
    expect(screen.queryByTestId('add-feed-restore-failed')).toBeNull();
  } finally {
    vi.useRealTimers();
  }
});

it('NAN-6114: a server error keeps the setup; Try again resumes it', async () => {
  seedDraftSession();
  mocks.getLogSource.mockRejectedValueOnce(Object.assign(new Error('Bad gateway'), { status: 502 }));
  renderAddFeed(RESUME_URL);
  const panel = await screen.findByTestId('add-feed-restore-failed');
  expect(panel.textContent).toContain('could not load your saved setup right now');
  expect(screen.queryByTestId('add-feed-restore-note')).toBeNull();
  expect(screen.getByTestId('location').textContent).toBe(RESUME_URL);
  fireEvent.click(screen.getByTestId('add-feed-restore-retry'));
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  expect(mocks.getLogSource).toHaveBeenCalledTimes(2);
  expect(screen.getByTestId('location').textContent).toContain('source_id=lsrc_new');
});

it('NAN-6114: a server error offers Start fresh, which keeps the saved session on the server', async () => {
  seedDraftSession();
  mocks.getLogSource.mockRejectedValue(Object.assign(new Error('Service unavailable'), { status: 503 }));
  renderAddFeed(RESUME_URL);
  fireEvent.click(await screen.findByTestId('add-feed-restore-fresh'));
  expect((await openCustomSourceInput()).value).toBe('');
  await waitFor(() => expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/new'));
  expect(screen.queryByTestId('add-feed-restore-failed')).toBeNull();
  expect(mocks.discard).not.toHaveBeenCalled();
  expect(store.sessions.has('s-draft')).toBe(true);
});

it('NAN-6114: a saved session that fails to load with a server error offers Try again', async () => {
  seed({ id: 's-details', step: 'details', title: 'Okta', state: snapshot({ activeStep: 6, revealedStep: 1, feedId: 'okta', name: 'Okta', nameTouched: true }) });
  const realGet = mocks.get.getMockImplementation()!;
  mocks.get.mockImplementationOnce(async () => { throw Object.assign(new Error('Internal error'), { status: 500 }); });
  renderAddFeed('/ingestion/log-sources/new?session=s-details');
  await screen.findByTestId('add-feed-restore-failed');
  expect(screen.getByTestId('location').textContent).toBe('/ingestion/log-sources/new?session=s-details');
  mocks.get.mockImplementation(realGet);
  fireEvent.click(screen.getByTestId('add-feed-restore-retry'));
  expect(((await screen.findByTestId('feed-identifier')) as HTMLInputElement).value).toBe('okta');
});

it('NAN-6114 review P2-2: leaving for the clean page during a resume opens the fresh wizard at once', async () => {
  seedDraftSession();
  let resolveLate: (value: unknown) => void = () => {};
  mocks.getLogSource.mockImplementation(() => new Promise((resolve) => { resolveLate = resolve; }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const { MemoryRouter: Router, Link } = await import('react-router-dom');
  render(
    <QueryClientProvider client={client}>
      <Router initialEntries={[RESUME_URL]}>
        <Link to="/ingestion/log-sources/new">Add source</Link>
        <AddFeed />
        <LocationProbe />
      </Router>
    </QueryClientProvider>,
  );
  expect(await screen.findByTestId('add-feed-restoring')).toBeTruthy();
  fireEvent.click(screen.getByRole('link', { name: 'Add source' }));
  // Well under the 10 s safety timeout.
  const sourceName = await openCustomSourceInput(1500);
  expect(sourceName.value).toBe('');
  expect(screen.queryByTestId('add-feed-restoring')).toBeNull();
  expect(screen.queryByTestId('add-feed-restore-failed')).toBeNull();
  // The cancelled resume answering late changes nothing.
  resolveLate(LATE_SOURCE);
  await new Promise((resolve) => setTimeout(resolve, 100));
  expect(screen.queryByTestId('parse-panes')).toBeNull();
});

// ----------------------------------------------------------------------------
// NAN-6118: an explicit ?stage= beats the saved step; the Review gate links
// ----------------------------------------------------------------------------

function seedReviewSession(over: Record<string, unknown> = {}) {
  seed({ id: 's-review', log_source_id: 'lsrc_new', step: 'review', title: 'Vercel',
    state: snapshot({ activeStep: 4, revealedStep: 5, feedId: 'vercel', name: 'Vercel', nameTouched: true, draftId: 'lsrc_new',
      vrl: '. = .', sampleText: '{"a":1}', ...over }) });
}

it('NAN-6118: ?stage=parse on a draft with saved progress opens Sample & parse, not the saved Review', async () => {
  seedReviewSession();
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_new&stage=parse');
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  expect(screen.queryByTestId('deploy-gate')).toBeNull();
  // The saved copy still came back (its samples), only the step is the link's.
  expect(screen.getByDisplayValue('{"a":1}')).toBeTruthy();
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain('stage=parse'));
});

it('NAN-6118: a ?source= link that also names the draft and its stage keeps that stage', async () => {
  seedReviewSession();
  mocks.listLogSources.mockResolvedValue([{ id: 'lsrc_new', name: 'Vercel', match_values: ['vercel'], lifecycle_status: 'draft' }]);
  renderAddFeed('/ingestion/log-sources/new?source=vercel&stage=parse&source_id=lsrc_new');
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  await new Promise((resolve) => setTimeout(resolve, 300));
  expect(screen.getByTestId('location').textContent).toContain('stage=parse');
  expect(screen.getByTestId('location').textContent).not.toContain('stage=connect');
  expect(screen.queryByTestId('deploy-gate')).toBeNull();
});

it('NAN-6118: without ?stage= the saved step still wins', async () => {
  seedReviewSession();
  renderAddFeed('/ingestion/log-sources/new?session=s-review&source_id=lsrc_new');
  expect(await screen.findByTestId('deploy-gate')).toBeTruthy();
});

it('NAN-6118: the Review gate names the real step, and its link opens Sample & parse', async () => {
  // A bad parser: the gate blocks on it.
  mocks.validateLogSourceVrl.mockResolvedValue({ valid: false, errors: ['boom'], diagnostics: [{ severity: 'error', message: 'boom' }] });
  seedReviewSession({ vrl: '. = parse_json!(' });
  renderAddFeed('/ingestion/log-sources/new?session=s-review&source_id=lsrc_new&stage=review');
  const row = await screen.findByTestId('gate-parser');
  await waitFor(() => expect(row.getAttribute('data-status')).toBe('block'));
  expect(row.textContent).toContain('fix in the Sample & parse step');
  expect(row.textContent).not.toMatch(/step \d/);
  expect(screen.getByTestId('gate-status').textContent).toContain('the Sample & parse step');
  expect(screen.getByTestId('gate-status').textContent).not.toMatch(/step \d/);
  fireEvent.click(within(row).getByRole('button', { name: 'Go to Sample & parse' }));
  expect(await screen.findByTestId('parse-panes')).toBeTruthy();
  await waitFor(() => expect(screen.getByTestId('location').textContent).toContain('stage=parse'));
});

// NAN-6321: "Start over" offered to delete a live source as "never published".
it.each([
  ['published', { lifecycle_status: 'published', deployed: true }],
  ['of unknown state', { lifecycle_status: undefined }],
])('Start over never offers to delete a source that is %s', async (_label, state) => {
  mocks.getLogSource.mockResolvedValue({ ...LATE_SOURCE, ...state });
  renderAddFeed('/ingestion/log-sources/new?source_id=lsrc_new&stage=parse');
  fireEvent.click(await screen.findByTestId('add-feed-start-over'));
  const dialog = await screen.findByRole('alertdialog');
  expect(within(dialog).queryByRole('checkbox')).toBeNull();
  expect(dialog.textContent).not.toContain('never published');
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(mocks.deleteLogSource).not.toHaveBeenCalled();
});

it('Start over keeps a draft that was published while the dialog was open', async () => {
  seedDraftSession();
  renderAddFeed(RESUME_URL);
  await screen.findByTestId('parse-panes');
  fireEvent.click(screen.getByTestId('add-feed-start-over'));
  const dialog = await screen.findByRole('alertdialog');
  fireEvent.click(within(dialog).getByRole('checkbox'));
  mocks.getStatus.mockResolvedValue({ source_id: 'lsrc_new', route_key: 'vercel', state: 'receiving', deployed: true,
    lifecycle_status: 'published', push_capable: true, events_24h: 5, active_tokens: 1, tokens: [] });
  fireEvent.click(within(dialog).getByRole('button', { name: 'Start over' }));
  await waitFor(() => expect(mocks.discard).toHaveBeenCalledWith('s-draft'));
  await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull());
  expect(mocks.deleteLogSource).not.toHaveBeenCalled();
});
