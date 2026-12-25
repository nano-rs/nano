// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-6109: "pivt didn't fix the errors or didn't put the changes into the
 * config, so I could not progress." These cover the Parse step's pivt repair
 * end to end with a scripted AI: a fix lands in the wizard's parser (the one
 * validate, tests and publish read), is re-checked in place, retries feed the
 * measured errors back, a failed repair says what failed and which model
 * answered, and editing it yourself stays on the same step.
 *
 * The API mock mirrors AddFeed.linear.test.tsx.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import type { MelodEditParserRequest, MelodEditParserResponse } from '@/lib/api';

vi.mock('@/lib/clipboard', () => ({ copyText: vi.fn().mockResolvedValue(true) }));

const BROKEN = '.a = upcase(';
const FIXED = '.a = upcase(string(.message) ?? "")';
const SAMPLE = '{"user":"alice","action":"login"}';

const mocks = vi.hoisted(() => ({
  createLogSource: vi.fn(), updateLogSource: vi.fn(), deployLogSource: vi.fn(), importParser: vi.fn(),
  getLogSource: vi.fn(), createToken: vi.fn(), getStatus: vi.fn(), listLogSources: vi.fn(), listStatus: vi.fn(),
  validateLogSourceVrl: vi.fn(), testLogSourceVrl: vi.fn(), melodEditParser: vi.fn(),
  /** The scripted AI: one reply per edit job. */
  pivt: vi.fn(),
  cancel: vi.fn(),
}));
const access = vi.hoisted(() => ({ melod: true, permissions: new Set<string>() }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ user: { id: 'u' }, hasPermission: (permission: string) => access.permissions.has(permission) }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }), toast: vi.fn() }));
vi.mock('@/hooks/use-capabilities', () => ({ useCapabilities: () => ({ capabilities: { melod: access.melod } }) }));
vi.mock('@/enterprise/hooks/use-melod-job', async (original) => ({
  ...(await original<typeof import('@/enterprise/hooks/use-melod-job')>()),
  useMelodJob: () => ({
    // Start the job (records the request), then answer from the script.
    start: async (fn: () => Promise<unknown>) => {
      await fn();
      return mocks.pivt();
    },
    cancel: mocks.cancel,
    loading: false,
  }),
}));
vi.mock('@/components/editor/VrlEditor', () => ({
  VrlEditor: ({ value, onChange, readOnly }: { value: string; onChange: (v: string) => void; readOnly?: boolean }) => (
    <textarea aria-label="VRL" value={value} readOnly={readOnly} onChange={(e) => onChange(e.target.value)} />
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
    validateNamespace: async () => ({ valid: true }),
    validateLogSourceVrl: mocks.validateLogSourceVrl,
    testLogSourceVrl: mocks.testLogSourceVrl,
    melodEditParser: mocks.melodEditParser,
    cancelMelodJob: async () => undefined,
    search: async () => ({ results: [] }),
    getSourceTypes: async () => [],
    ingestTokens: { create: mocks.createToken },
    parserRepositories: {
      importParser: mocks.importParser,
      listRepositories: async () => ({ repositories: [] }),
      listParsers: async () => [],
    },
  },
}));

import { AddFeed } from './AddFeed';
import { clearRecentIssuedTokens } from '@/lib/recent-issued-tokens';

function renderAddFeed() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={['/ingestion/log-sources/new']}>
        <AddFeed />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const reply = (updated_vrl: string | undefined, model = 'mock/small-model'): MelodEditParserResponse => ({
  session_id: 's',
  message: updated_vrl ? 'Fixed the parser.' : 'It looks fine to me.',
  updated_vrl,
  model,
});

beforeEach(() => {
  access.melod = true;
  access.permissions = new Set(['settings:system', 'melod:parser']);
  Element.prototype.scrollIntoView ??= () => {};
  globalThis.ResizeObserver ??= class { observe() {} unobserve() {} disconnect() {} } as unknown as typeof ResizeObserver;
  mocks.listLogSources.mockReset().mockResolvedValue([]);
  mocks.listStatus.mockReset().mockResolvedValue([]);
  mocks.getStatus.mockReset().mockResolvedValue({ source_id: 'lsrc_new', route_key: 'vercel', state: 'awaiting_data', deployed: false,
    lifecycle_status: 'draft', push_capable: true, events_24h: 0, active_tokens: 0, tokens: [] });
  mocks.createLogSource.mockReset().mockResolvedValue({ id: 'lsrc_new' });
  mocks.updateLogSource.mockReset().mockResolvedValue({ id: 'lsrc_new' });
  mocks.deployLogSource.mockReset().mockResolvedValue({ success: true });
  mocks.createToken.mockReset().mockResolvedValue({ token: 'nit_TOKENVALUE', credential: { credential_id: 'cred-1', name: 'vercel-hec',
    token_prefix: 'nit_TOKENVA', state: 'active', route_key: 'vercel', created_at: '', revocable: true } });
  // The checker: only FIXED compiles and parses the sample.
  mocks.validateLogSourceVrl.mockReset().mockImplementation(async (vrl: string) =>
    vrl === FIXED
      ? { valid: true, errors: [], diagnostics: [] }
      : { valid: false, errors: ['error[E100]: unexpected end of program'],
          diagnostics: [{ severity: 'error', line: 1, message: 'error[E100]: unexpected end of program' }] });
  mocks.testLogSourceVrl.mockReset().mockImplementation(async (vrl: string) =>
    vrl === FIXED ? { success: true, output: { user: 'alice' }, extracted_field_count: 3 } : { success: false, error: 'event dropped' });
  mocks.melodEditParser.mockReset().mockResolvedValue({ job_id: 'job-1' });
  mocks.pivt.mockReset();
  mocks.cancel.mockReset();
  clearRecentIssuedTokens();
  localStorage.removeItem('add-feed-side-pane-collapsed');
});
afterEach(cleanup);

const editor = () => screen.getByLabelText('VRL') as HTMLTextAreaElement;
const editRequests = () => mocks.melodEditParser.mock.calls.map((c) => c[0] as MelodEditParserRequest);

/** Source → Details → Transport → Connect → Parse, with one sample and a broken parser. */
async function reachBrokenParser() {
  renderAddFeed();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  fireEvent.click(screen.getByTestId('details-continue'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
  fireEvent.click(screen.getByTestId('connect-continue'));
  await screen.findByTestId('parse-panes');
  fireEvent.change(screen.getByPlaceholderText(/event_type/), { target: { value: SAMPLE } });
  fireEvent.change(editor(), { target: { value: BROKEN } });
  // The auto-check finds the errors and offers the fix.
  return screen.findByTestId('parser-fix-with-pivt', undefined, { timeout: 3000 });
}

it('the reported bug: a pivt fix lands in the wizard parser, is re-checked in place, and stops at the first pass', async () => {
  mocks.pivt.mockResolvedValueOnce(reply('.a = still_broken(')).mockResolvedValueOnce(reply(FIXED, 'mock/opus-class'));
  fireEvent.click(await reachBrokenParser());

  expect(await screen.findByTestId('repair-passed', undefined, { timeout: 3000 })).toBeTruthy();
  expect(screen.getByTestId('repair-passed').textContent).toMatch(/Fixed\. The VRL is valid and 1\/1 samples pass\./);
  // The fix is the wizard's parser now: the editor, validate and the sample tests all use it.
  expect(editor().value).toBe(FIXED);
  expect(mocks.validateLogSourceVrl).toHaveBeenCalledWith(FIXED);
  expect(mocks.testLogSourceVrl).toHaveBeenCalledWith(FIXED, SAMPLE, undefined, undefined, undefined);
  // Two tries, stopped early. Each is asked about the parser the try before it left,
  // with the errors the checker measured, on this draft, with the samples.
  const requests = editRequests();
  expect(requests).toHaveLength(2);
  expect(requests[0]).toMatchObject({ parser_id: 'lsrc_new', current_vrl: BROKEN, sample_logs: [SAMPLE] });
  expect(requests[0].message).toContain('error[E100]: unexpected end of program');
  expect(requests[0].message).toContain('sample 1 fails: event dropped');
  expect(requests[1].current_vrl).toBe('.a = still_broken(');
  // No problems left: the fix button is gone and the step's footer counts the pass.
  await waitFor(() => expect(screen.queryByTestId('parser-fix-with-pivt')).toBeNull());
});

it('a repair that still fails says what failed, names the model, keeps the latest try, and never claims success', async () => {
  // Other AI grants do not reach the Agent Models tab, so they get no link.
  access.permissions = new Set(['settings:system', 'melod:parser', 'settings:ai', 'settings:ai_providers']);
  let n = 0;
  mocks.pivt.mockImplementation(async () => reply(`.try_${++n} = upcase(`));
  fireEvent.click(await reachBrokenParser());

  const failed = await screen.findByTestId('repair-failed', undefined, { timeout: 3000 });
  expect(editRequests()).toHaveLength(3);
  expect(screen.queryByTestId('repair-passed')).toBeNull();
  expect(failed.textContent).toMatch(/pivt could not fix this parser/);
  expect(failed.textContent).toMatch(/It tried 3 times\. The editor has its latest try, and it still fails the checks\./);
  expect(within(failed).getByTestId('repair-problems').textContent).toContain('line 1: error[E100]: unexpected end of program');
  expect(within(failed).getByTestId('repair-model').textContent).toBe('mock/small-model');
  expect(within(failed).getByTestId('repair-model-hint').textContent).toMatch(/A stronger model usually fixes this/);
  // No settings:agent_models: no dead link, a plain next step instead.
  expect(within(failed).queryByTestId('repair-ai-settings')).toBeNull();
  expect(failed.textContent).toMatch(/Ask an admin to pick a stronger model/);
  // Never silently the old parser: the editor has the latest attempt.
  expect(editor().value).toBe('.try_3 = upcase(');
  // Plain copy: no em dashes.
  expect(failed.textContent).not.toContain('—');
});

it('links to AI & pivt settings when the user may change the model', async () => {
  access.permissions = new Set(['settings:system', 'melod:parser', 'settings:agent_models']);
  mocks.pivt.mockImplementation(async () => reply(undefined));
  fireEvent.click(await reachBrokenParser());
  const failed = await screen.findByTestId('repair-failed', undefined, { timeout: 3000 });
  expect(failed.textContent).toMatch(/pivt did not send back a changed parser\. The editor still has your version\./);
  expect(within(failed).getByTestId('repair-ai-settings').getAttribute('href')).toBe('/settings/ai?tab=agents');
  // Every try without code is followed by a request that insists on the code.
  expect(editRequests()[1].message).toMatch(/last answer had no ```vrl code block/);
  expect(editor().value).toBe(BROKEN);
});

it('expert mode round trip: edit the latest try yourself on the same step, and the edit is the parser', async () => {
  mocks.pivt.mockImplementation(async () => reply('.close = upcase('));
  fireEvent.click(await reachBrokenParser());
  fireEvent.click(await screen.findByTestId('repair-edit-yourself', undefined, { timeout: 3000 }));
  // Same step, Diagnostics in view, the latest try in an editable editor.
  expect(screen.getByTestId('parse-panes')).toBeTruthy();
  expect(screen.getByRole('button', { name: /Diagnostics/ }).className).toContain('bg-muted');
  expect(editor().value).toBe('.close = upcase(');
  expect(editor().readOnly).toBe(false);
  // The hand edit is checked like any other.
  fireEvent.change(editor(), { target: { value: FIXED } });
  await waitFor(() => expect(mocks.testLogSourceVrl).toHaveBeenCalledWith(FIXED, SAMPLE, undefined, undefined, undefined), { timeout: 3000 });
  await waitFor(() => expect(screen.queryByTestId('parser-fix-with-pivt')).toBeNull());
  // Save draft carries the hand-edited parser.
  fireEvent.click(screen.getByTestId('parse-continue'));
  const save = await screen.findByRole('button', { name: /Save draft/ });
  fireEvent.click(save);
  await waitFor(() => expect(mocks.updateLogSource).toHaveBeenCalledWith('lsrc_new', expect.objectContaining({ parser_vrl: FIXED })));
});

it('undo puts back the parser from before the repair', async () => {
  mocks.pivt.mockImplementation(async () => reply('.worse = upcase('));
  fireEvent.click(await reachBrokenParser());
  fireEvent.click(await screen.findByTestId('repair-undo', undefined, { timeout: 3000 }));
  expect(editor().value).toBe(BROKEN);
});

it('a still-failing repair keeps publishing blocked', async () => {
  mocks.pivt.mockImplementation(async () => reply('.nope = upcase('));
  fireEvent.click(await reachBrokenParser());
  await screen.findByTestId('repair-failed', undefined, { timeout: 3000 });
  fireEvent.click(screen.getByTestId('parse-continue'));
  const publish = await screen.findByRole('button', { name: /Publish source/ });
  expect((publish as HTMLButtonElement).disabled).toBe(true);
  expect(screen.getAllByText(/VRL syntax · 1 error/).length).toBeGreaterThan(0);
  expect(mocks.deployLogSource).not.toHaveBeenCalled();
});

it('a chat suggestion applies to the wizard parser and its check shows where it was applied', async () => {
  mocks.pivt.mockResolvedValueOnce(reply(FIXED));
  await reachBrokenParser();
  fireEvent.click(screen.getByRole('button', { name: 'pivt' }));
  fireEvent.click(screen.getByRole('button', { name: 'Explain this parser' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Apply to editor' }));
  expect(editor().value).toBe(FIXED);
  await waitFor(() =>
    expect(screen.getByTestId('pivt-apply-check').textContent).toMatch(/Applied\. The VRL is valid and 1\/1 samples pass\./),
  );
});

it('a chat answer without code says the parser did not change', async () => {
  mocks.pivt.mockResolvedValueOnce(reply(undefined));
  await reachBrokenParser();
  fireEvent.click(screen.getByRole('button', { name: 'pivt' }));
  fireEvent.click(screen.getByRole('button', { name: 'Explain this parser' }));
  expect((await screen.findByTestId('pivt-suggestion-no-code')).textContent).toMatch(/without changing the parser/);
  expect(screen.queryByRole('button', { name: 'Apply to editor' })).toBeNull();
  expect(editor().value).toBe(BROKEN);
});

it('warns before a chat suggestion overwrites edits made after asking', async () => {
  let answer: (r: MelodEditParserResponse) => void = () => {};
  mocks.pivt.mockImplementationOnce(() => new Promise((resolve) => { answer = resolve; }));
  await reachBrokenParser();
  fireEvent.click(screen.getByRole('button', { name: 'pivt' }));
  fireEvent.click(screen.getByRole('button', { name: 'Explain this parser' }));
  await waitFor(() => expect(mocks.melodEditParser).toHaveBeenCalled());
  fireEvent.change(editor(), { target: { value: `${BROKEN}\n# my edit` } });
  answer(reply(FIXED));
  expect(await screen.findByTestId('pivt-suggestion-stale')).toBeTruthy();
  expect(screen.getByRole('button', { name: 'Apply anyway' })).toBeTruthy();
});

it('without melod:parser there is no repair at all', async () => {
  access.permissions = new Set(['settings:system']);
  renderAddFeed();
  fireEvent.click(screen.getByTestId('choose-custom-source'));
  fireEvent.change(screen.getByLabelText('Source name'), { target: { value: 'Vercel' } });
  fireEvent.click(screen.getByTestId('source-continue'));
  await screen.findByTestId('feed-identifier');
  fireEvent.click(screen.getByTestId('details-continue'));
  fireEvent.click(within(await screen.findByTestId('transport-hec')).getByRole('radio'));
  fireEvent.click(screen.getByTestId('transport-continue'));
  await waitFor(() => expect(mocks.createLogSource).toHaveBeenCalled());
  fireEvent.click(await screen.findByRole('button', { name: /Issue token/ }));
  await waitFor(() => expect(mocks.createToken).toHaveBeenCalled());
  fireEvent.click(screen.getByRole('button', { name: 'Copy token' }));
  fireEvent.click(screen.getByTestId('connect-continue'));
  await screen.findByTestId('parse-panes');
  fireEvent.change(editor(), { target: { value: BROKEN } });
  await waitFor(() => expect(mocks.validateLogSourceVrl).toHaveBeenCalledWith(BROKEN), { timeout: 3000 });
  expect(screen.queryByTestId('parser-fix-with-pivt')).toBeNull();
  expect(mocks.melodEditParser).not.toHaveBeenCalled();
});

// ------------------------------------------------ NAN-6109 review (P2-3)

it('while a repair runs, samples, mode, Save draft and Publish are locked; they unlock when it ends', async () => {
  let answer: (r: MelodEditParserResponse) => void = () => {};
  mocks.pivt.mockImplementationOnce(() => new Promise((resolve) => { answer = resolve; }));
  fireEvent.click(await reachBrokenParser());
  expect(await screen.findByTestId('repair-running')).toBeTruthy();
  await waitFor(() => expect(mocks.melodEditParser).toHaveBeenCalled());
  const samples = screen.getByPlaceholderText(/event_type/) as HTMLTextAreaElement;
  // A disabled fieldset disables its controls (jsdom reports it via :disabled).
  expect(samples.matches(':disabled')).toBe(true);
  expect((screen.getByRole('button', { name: /Write VRL/ }) as HTMLButtonElement).matches(':disabled')).toBe(true);
  expect(editor().readOnly).toBe(true);
  fireEvent.click(screen.getByTestId('parse-continue'));
  const save = (await screen.findByRole('button', { name: /Save draft/ })) as HTMLButtonElement;
  expect(save.disabled).toBe(true);
  expect((screen.getByRole('button', { name: /Publish source/ }) as HTMLButtonElement).disabled).toBe(true);
  fireEvent.click(save);
  expect(mocks.updateLogSource).not.toHaveBeenCalled();
  // The repair ends (the Parse step is collapsed now, Review is open): Save unlocks.
  answer(reply(FIXED));
  await waitFor(() => expect(mocks.testLogSourceVrl).toHaveBeenCalledWith(FIXED, SAMPLE, undefined, undefined, undefined), { timeout: 3000 });
  await waitFor(() => expect(save.disabled).toBe(false));
  fireEvent.click(save);
  await waitFor(() => expect(mocks.updateLogSource).toHaveBeenCalledWith('lsrc_new', expect.objectContaining({ parser_vrl: FIXED })));
});

it('an applied suggestion whose check is overtaken by an edit shows no stale verdict', async () => {
  mocks.pivt.mockResolvedValueOnce(reply(FIXED));
  await reachBrokenParser();
  fireEvent.click(screen.getByRole('button', { name: 'pivt' }));
  fireEvent.click(screen.getByRole('button', { name: 'Explain this parser' }));
  const apply = await screen.findByRole('button', { name: 'Apply to editor' });
  // Hold the sample test for the applied parser so its check is still running.
  let finishTest: (r: unknown) => void = () => {};
  mocks.testLogSourceVrl.mockImplementationOnce(() => new Promise((resolve) => { finishTest = resolve; }));
  fireEvent.click(apply);
  expect(screen.getByTestId('pivt-apply-check').textContent).toMatch(/Checking/);
  // The user edits before the check returns.
  fireEvent.change(editor(), { target: { value: `${FIXED}\n.extra = 1` } });
  await waitFor(() => expect(screen.queryByTestId('pivt-apply-check')).toBeNull());
  finishTest({ success: true, output: { user: 'alice' }, extracted_field_count: 3 });
  // The old verdict never comes back over the newer parser.
  await new Promise((r) => setTimeout(r, 50));
  expect(screen.queryByTestId('pivt-apply-check')).toBeNull();
});
