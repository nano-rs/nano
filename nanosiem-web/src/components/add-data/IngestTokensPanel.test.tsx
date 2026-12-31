// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
/**
 * NAN-4907 (ported from main's NAN-3770 / NAN-3806 tests): named ingest tokens
 * on Log Sources → Credentials (NAN-4922; formerly Ingestion → Ingest tokens). Every token is bound to one source; unbound
 * tokens are refused until an admin binds them; rotate shows the new value
 * once; the install token's deprecated legacy multiplex mode is flagged.
 */
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';

const permissions = vi.hoisted(() => ({ admin: true }));
const calls = vi.hoisted(() => ({
  list: vi.fn(),
  create: vi.fn(),
  bind: vi.fn(),
  revoke: vi.fn(),
  rotate: vi.fn(),
  setInstallTokenStrict: vi.fn(),
  setInstallTokenEnabled: vi.fn(),
  bindInstallToken: vi.fn(),
}));

// Radix Select and Checkbox (inside forms) need these in jsdom.
beforeEach(() => {
  Element.prototype.hasPointerCapture ??= () => false;
  Element.prototype.releasePointerCapture ??= () => {};
  Element.prototype.scrollIntoView ??= () => {};
  globalThis.ResizeObserver ??= class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({
    user: { id: 'u' },
    hasPermission: (p: string) => (p === 'settings:system' ? permissions.admin : true),
  }),
}));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));
vi.mock('@/lib/api', () => ({
  api: {
    ingestTokens: calls,
    getIngestEndpoint: async () => ({
      base_url: 'https://siem.example.com',
      hostname: 'siem.example.com',
      scheme: 'https',
      hec_url: 'https://siem.example.com:18080',
      hec_event_url: 'https://siem.example.com:18080/services/collector/event',
      hec_health_url: 'https://siem.example.com:18080/services/collector/health',
      nano_https_url: 'https://siem.example.com/ingest',
      direct_ocsf_url: 'https://siem.example.com/v1/direct-ocsf',
      otlp_logs_url: 'https://siem.example.com/otlp/v1/logs',
      otlp_traces_url: 'https://siem.example.com/otlp/v1/traces',
      otlp_metrics_url: 'https://siem.example.com/otlp/v1/metrics',
      configured: true,
    }),
    listCredentials: async () => ({ credentials: [] }),
    listSourceConfigs: async () => [],
  },
}));

import { IngestCredentials } from '@/pages/IngestCredentials';

const APACHE = {
  source_id: '5a0c0000-0000-4000-8000-0000000000a1',
  name: 'Apache HTTP',
  source_type: 'routed',
  route_key: 'apache_access',
  enabled: true,
};
const FIREWALL = {
  source_id: '5a0c0000-0000-4000-8000-0000000000f1',
  name: 'Palo Alto',
  source_type: 'splunk_hec',
  route_key: 'pan_traffic',
  enabled: true,
};
const ACTIVE = {
  credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a01',
  name: 'lab-steady-blaster',
  token_prefix: 'nit_AbCd1234',
  state: 'active',
  source_id: APACHE.source_id,
  source_name: APACHE.name,
  route_key: APACHE.route_key,
  request_count: 1234,
  created_at: '2026-10-13T16:00:00Z',
  last_used_at: '2026-10-13T16:05:00Z',
  revocable: true,
};
const UNBOUND = {
  ...ACTIVE,
  credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a04',
  name: 'edge-legacy',
  token_prefix: 'nit_Unb0und1',
  state: 'unbound',
  source_id: null,
  source_name: null,
  route_key: null,
  request_count: 0,
};
const REVOKED = {
  ...ACTIVE,
  credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a02',
  name: 'old-forwarder',
  token_prefix: 'nit_ZyXw9876',
  state: 'revoked',
  revoked_at: '2026-10-13T16:10:00Z',
  last_used_at: null,
};

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <IngestCredentials />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  permissions.admin = true;
  calls.list.mockResolvedValue({
    tokens: [ACTIVE, REVOKED],
    install_token: {
      name: 'Install token (legacy)',
      enabled: true,
      mode: 'strict',
      deprecated: false,
      state: 'active',
      source_id: APACHE.source_id,
      source_name: APACHE.name,
      route_key: APACHE.route_key,
    },
    sources: [APACHE, FIREWALL],
  });
  calls.create.mockResolvedValue({
    credential: { ...ACTIVE, credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a03', name: 'fw-edge-01' },
    token: 'nit_TESTVALUEtestvalueTESTVALUEtestvalue12',
  });
  calls.revoke.mockResolvedValue({ ...ACTIVE, state: 'revoked' });
  calls.bind.mockResolvedValue({ ...UNBOUND, state: 'active', source_id: FIREWALL.source_id, route_key: 'pan_traffic' });
  calls.bindInstallToken.mockResolvedValue({ name: 'Install token (legacy)', enabled: true, state: 'active' });
  calls.rotate.mockResolvedValue({
    credential: { ...ACTIVE, credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a09', rotated_from: ACTIVE.credential_id },
    token: 'nit_ROTATEDrotatedROTATEDrotatedROTATED12',
    replaced: { ...ACTIVE, state: 'revoked' },
  });
  calls.setInstallTokenStrict.mockResolvedValue({ name: 'Install token (legacy)', enabled: true, state: 'unbound' });
  calls.setInstallTokenEnabled.mockResolvedValue({ name: 'Install token (legacy)', enabled: false });
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

it('lists named tokens by prefix and the install token as legacy, never a value', async () => {
  renderPage();
  const panel = await screen.findByTestId('ingest-tokens-panel');
  expect(within(panel).getByText('Install token (legacy)')).toBeTruthy();
  const rows = within(panel).getAllByTestId('ingest-token-row');
  expect(rows).toHaveLength(2);
  expect(within(rows[0]).getByText('nit_AbCd1234…')).toBeTruthy();
  // Each token shows the source it decides, and its request count.
  expect(within(rows[0]).getByText('apache_access')).toBeTruthy();
  expect(within(rows[0]).getByText('1,234')).toBeTruthy();
  expect(within(screen.getByTestId('install-token-row')).getByText('apache_access')).toBeTruthy();
  expect(screen.queryByTestId('unbound-tokens-alert')).toBeNull();
  expect(within(rows[0]).getByText('2026-10-13 16:05')).toBeTruthy();
  expect(within(rows[1]).getByText('revoked 2026-10-13 16:10')).toBeTruthy();
  // Only the active row can be revoked.
  expect(within(rows[0]).getByRole('button', { name: 'Revoke' })).toBeTruthy();
  expect(within(rows[1]).queryByRole('button', { name: 'Revoke' })).toBeNull();
  // Only the active row can be rotated.
  expect(within(rows[0]).getByRole('button', { name: 'Rotate' })).toBeTruthy();
  expect(within(rows[1]).queryByRole('button', { name: 'Rotate' })).toBeNull();
  expect(screen.queryByTestId('legacy-multiplex-alert')).toBeNull();
});

/** Opens a shared (Radix) Select by its label and picks an option. */
async function pick(container: HTMLElement, label: string, option: RegExp) {
  const trigger = within(container).getByRole('combobox', { name: label });
  fireEvent.keyDown(trigger, { key: 'Enter' });
  await waitFor(() => expect(trigger.getAttribute('aria-expanded')).toBe('true'));
  // The open listbox is the last one: a closed Select from an earlier render
  // can linger in the document under jsdom.
  const item = await waitFor(() => {
    const listboxes = document.querySelectorAll('[role="listbox"]');
    const listbox = listboxes[listboxes.length - 1];
    const found = listbox
      ? Array.from(listbox.querySelectorAll('[role="option"]')).find((el) => option.test(el.textContent ?? ''))
      : undefined;
    if (!found) throw new Error(`no option ${option} in ${label}`);
    return found;
  });
  fireEvent.keyDown(item, { key: 'Enter' });
  await waitFor(() => expect(trigger.textContent).toMatch(option));
}

// Kept ahead of the dialog tests: under jsdom a Radix Select opened after an
// earlier test's issue dialog reports expanded but never mounts its listbox.
it('keeps send snippets and the external forwarder config tucked behind the Snippets drawer', async () => {
  renderPage();
  await screen.findByTestId('ingest-tokens-panel');
  // Neither the Send data block nor the external HEC forwarder TOML pollutes the main page.
  expect(screen.queryByTestId('send-data-section')).toBeNull();
  expect(screen.queryByTestId('snippet-vector-aggregator')).toBeNull();

  fireEvent.click(screen.getByTestId('open-send-snippets'));
  const section = await screen.findByTestId('send-data-section');
  // Even inside the Snippets drawer, the multi-source forwarder TOML stays collapsed until asked.
  expect(within(section).queryByTestId('snippet-vector-aggregator')).toBeNull();

  await pick(section, 'Send data to', /apache_access/);
  expect(within(section).getByTestId('send-data-tokens').textContent).toContain('lab-steady-blaster (nit_AbCd1234…)');
  const hec = within(section).getByTestId('snippet-hec').textContent ?? '';
  expect(hec).toContain('https://siem.example.com:18080/services/collector/event');
  expect(hec).not.toContain(':8088');
  expect(hec).toContain('Authorization: Splunk $NANO_TOKEN_APACHE_ACCESS');
  // The HEC listener has acknowledgements on: a request without a channel is refused (code 10).
  expect(hec).toContain('X-Splunk-Request-Channel:');
  // The token decides the source: no snippet declares a sourcetype.
  expect(hec).not.toContain('"sourcetype"');
  const http = within(section).getByTestId('snippet-http').textContent ?? '';
  expect(http).toContain('https://siem.example.com/ingest');
  expect(http).not.toContain(':8080');
  expect(http).toContain('Authorization: Bearer $NANO_TOKEN_APACHE_ACCESS');
  expect(http).not.toContain('X-Source-Type');
  const directOcsf = within(section).getByTestId('snippet-direct-ocsf').textContent ?? '';
  expect(directOcsf).toContain('https://siem.example.com/v1/direct-ocsf');
  expect(directOcsf).toContain('Authorization: Bearer $NANO_TOKEN_APACHE_ACCESS');

  fireEvent.click(within(section).getByTestId('toggle-external-forwarder-snippet'));
  const vector = (await within(section).findByTestId('snippet-vector-aggregator')).textContent ?? '';
  expect(vector.match(/type = "splunk_hec_logs"/g)).toHaveLength(2);
  expect(vector).toContain('default_token = "${NANO_TOKEN_APACHE_ACCESS}"');
  expect(vector).toContain('default_token = "${NANO_TOKEN_PAN_TRAFFIC}"');
  expect(vector).not.toMatch(/^\s*sourcetype\s*=/m);
  // User-facing text says HEC, never the vendor name (the sink type is a wire literal).
  expect(section.textContent?.replace(/splunk_hec_logs|Authorization: Splunk|X-Splunk-Request-Channel/g, '')).not.toMatch(/splunk/i);
  // Admins can issue a token for the picked source straight from here.
  fireEvent.click(within(section).getByRole('button', { name: /Token for apache_access/ }));
  const dialog = await screen.findByTestId('issue-ingest-token-dialog');
  expect(within(dialog).getByRole('combobox', { name: 'Source' }).textContent).toContain('apache_access');
});

it('paginates, filters by state, and searches large ingest token lists', async () => {
  const manyTokens = Array.from({ length: 23 }, (_, i) => ({
    ...ACTIVE,
    credential_id: `tok-${i + 1}`,
    name: `sender-${String(i + 1).padStart(2, '0')}`,
    token_prefix: `nit_Tok${String(i + 1).padStart(4, '0')}`,
    state: i >= 20 ? 'revoked' : 'active',
    revoked_at: i >= 20 ? '2026-10-13T16:10:00Z' : null,
  }));
  calls.list.mockResolvedValue({
    tokens: manyTokens,
    install_token: {
      name: 'Install token (legacy)',
      enabled: true,
      mode: 'strict',
      deprecated: false,
      state: 'active',
      source_id: APACHE.source_id,
      source_name: APACHE.name,
      route_key: APACHE.route_key,
    },
    sources: [APACHE, FIREWALL],
  });

  renderPage();
  const panel = await screen.findByTestId('ingest-tokens-panel');
  expect(within(panel).getAllByTestId('ingest-token-row')).toHaveLength(10);
  expect(within(panel).getByTestId('tokens-page-indicator').textContent).toBe('1 / 3');
  expect(within(panel).getByText('sender-01')).toBeTruthy();
  expect(within(panel).queryByText('sender-11')).toBeNull();

  // Next page shows items 11–20 and hides the legacy install row from page 2.
  fireEvent.click(within(panel).getByTestId('tokens-page-next'));
  expect(within(panel).getByTestId('tokens-page-indicator').textContent).toBe('2 / 3');
  expect(within(panel).getByText('sender-11')).toBeTruthy();
  expect(within(panel).queryByTestId('install-token-row')).toBeNull();

  // State filter resets to page 1 and scopes cleanly to revoked tokens.
  fireEvent.click(within(panel).getByRole('button', { name: /Revoked/ }));
  expect(within(panel).getAllByTestId('ingest-token-row')).toHaveLength(3);
  expect(within(panel).getByText('sender-21')).toBeTruthy();

  // Search narrows directly to a single token across all states.
  fireEvent.click(within(panel).getByRole('button', { name: /^All/ }));
  fireEvent.change(within(panel).getByLabelText('Search ingest tokens'), {
    target: { value: 'sender-19' },
  });
  expect(within(panel).getAllByTestId('ingest-token-row')).toHaveLength(1);
  expect(within(panel).getByText('sender-19')).toBeTruthy();
});

it('issues a token bound to a source and shows its value once', async () => {
  renderPage();
  fireEvent.click(await screen.findByRole('button', { name: /New token/ }));
  const dialog = await screen.findByTestId('issue-ingest-token-dialog');
  fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: ' fw-edge-01 ' } });
  // No source, no token.
  expect(within(dialog).getByRole('button', { name: 'Issue token' }).hasAttribute('disabled')).toBe(true);
  await pick(dialog, 'Source', /pan_traffic/);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Issue token' }));
  await waitFor(() => expect(calls.create).toHaveBeenCalledWith('fw-edge-01', FIREWALL.source_id));
  expect((await screen.findByTestId('issued-ingest-token')).textContent).toBe(
    'nit_TESTVALUEtestvalueTESTVALUEtestvalue12',
  );
  fireEvent.click(screen.getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByTestId('issued-ingest-token')).toBeNull());
  expect(document.body.textContent).not.toContain('nit_TESTVALUE');
});

async function issueWith(ingest_ready: object) {
  calls.create.mockResolvedValueOnce({
    credential: { ...ACTIVE, credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a03', name: 'fw-edge-01' },
    token: 'nit_TESTVALUEtestvalueTESTVALUEtestvalue12',
    ingest_ready,
  });
  renderPage();
  fireEvent.click(await screen.findByRole('button', { name: /New token/ }));
  const dialog = await screen.findByTestId('issue-ingest-token-dialog');
  fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'fw-edge-01' } });
  await pick(dialog, 'Source', /pan_traffic/);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Issue token' }));
  await screen.findByTestId('issued-ingest-token');
  return screen.getByTestId('issue-ingest-token-dialog');
}

it('keeps the one-time token focus and close rules in the issue sheet', async () => {
  const dialog = await issueWith({ ready: true, delivery: 'shared_volume', waited_ms: 10 });
  const token = within(dialog).getByTestId('issued-ingest-token').textContent ?? '';
  expect(token).not.toBe('');
  // Copy takes the focus once the value is on screen, never the title's Term.
  expect(document.activeElement).toBe(within(dialog).getByRole('button', { name: 'Copy' }));

  // Esc closes without asking, and the value is gone for good.
  fireEvent.keyDown(dialog, { key: 'Escape' });
  await waitFor(() => expect(screen.queryByTestId('issue-ingest-token-dialog')).toBeNull());
  expect(document.body.textContent).not.toContain(token);

  // Reopening starts blank, on the name field.
  fireEvent.click(screen.getByRole('button', { name: 'New token' }));
  const again = await screen.findByTestId('issue-ingest-token-dialog');
  const name = within(again).getByLabelText('Name') as HTMLInputElement;
  expect(name.value).toBe('');
  await waitFor(() => expect(document.activeElement).toBe(name));
});

it('says the issued token is live only when the API confirms it (NAN-5395)', async () => {
  const dialog = await issueWith({ ready: true, delivery: 'shared_volume', waited_ms: 2100 });
  expect(dialog.textContent).toContain('Ingest already accepts it.');
  expect(dialog.textContent).not.toContain('may answer 401');
});

it('tells the sender to retry a 401 when the token is not confirmed (NAN-5395)', async () => {
  const dialog = await issueWith({ ready: false, delivery: 'http', waited_ms: 0, retry_after_secs: 5 });
  expect(dialog.textContent).toContain('HEC/HTTP may answer 401 for about 5 s; retry.');
  expect(dialog.textContent).not.toContain('already accepts');
});

it('revokes after confirmation', async () => {
  renderPage();
  const rows = await screen.findAllByTestId('ingest-token-row');
  fireEvent.click(within(rows[0]).getByRole('button', { name: 'Revoke' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Revoke' }));
  await waitFor(() => expect(calls.revoke).toHaveBeenCalledWith(ACTIVE.credential_id));
});

it('warns before disabling the install token', async () => {
  renderPage();
  const row = await screen.findByTestId('install-token-row');
  fireEvent.click(within(row).getByRole('button', { name: 'Disable' }));
  expect(await screen.findByText(/Move every sender to a named token first/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: 'Disable' }));
  await waitFor(() => expect(calls.setInstallTokenEnabled).toHaveBeenCalledWith(false));
});

it('hides create, revoke and install toggles from non-admins', async () => {
  permissions.admin = false;
  renderPage();
  await screen.findByTestId('ingest-tokens-panel');
  expect(screen.queryByRole('button', { name: /New token/ })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Revoke' })).toBeNull();
  expect(screen.queryByRole('button', { name: 'Disable' })).toBeNull();
});

it('flags unbound tokens as refused and binds them to a source', async () => {
  calls.list.mockResolvedValue({
    tokens: [UNBOUND, ACTIVE],
    install_token: { name: 'Install token (legacy)', enabled: true, mode: 'strict', deprecated: false, state: 'unbound' },
    sources: [APACHE, FIREWALL],
  });
  renderPage();
  const alert = await screen.findByTestId('unbound-tokens-alert');
  expect(alert.textContent).toContain('2 tokens are not bound to a source');
  expect(alert.textContent).toContain('HTTP 401');
  expect(alert.textContent).toContain('may still accept the install token for now');
  const rows = screen.getAllByTestId('ingest-token-row');
  expect(within(rows[0]).getByText('unbound')).toBeTruthy();
  expect(within(rows[0]).getByText('no source')).toBeTruthy();
  // A bound token has no Bind action: a binding never changes.
  expect(within(rows[1]).queryByRole('button', { name: 'Bind' })).toBeNull();

  fireEvent.click(within(rows[0]).getByRole('button', { name: 'Bind' }));
  const dialog = await screen.findByTestId('bind-ingest-token-dialog');
  expect(within(dialog).getByText('Bind this token to a source')).toBeTruthy();
  await pick(dialog, 'Source', /pan_traffic/);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Bind' }));
  await waitFor(() => expect(calls.bind).toHaveBeenCalledWith(UNBOUND.credential_id, FIREWALL.source_id));

  // The install token binds the same way.
  fireEvent.click(within(screen.getByTestId('install-token-row')).getByRole('button', { name: 'Bind' }));
  const installDialog = await screen.findByTestId('bind-ingest-token-dialog');
  await pick(installDialog, 'Source', /apache_access/);
  fireEvent.click(within(installDialog).getByRole('button', { name: 'Bind' }));
  await waitFor(() => expect(calls.bindInstallToken).toHaveBeenCalledWith(APACHE.source_id));
});

it('rotates after confirmation and shows the new value once', async () => {
  renderPage();
  const rows = await screen.findAllByTestId('ingest-token-row');
  fireEvent.click(within(rows[0]).getByRole('button', { name: 'Rotate' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Rotate' }));
  await waitFor(() => expect(calls.rotate).toHaveBeenCalledWith(ACTIVE.credential_id));
  expect((await screen.findByTestId('rotated-ingest-token')).textContent).toBe(
    'nit_ROTATEDrotatedROTATEDrotatedROTATED12',
  );
  fireEvent.click(screen.getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByTestId('rotated-ingest-token')).toBeNull());
  expect(document.body.textContent).not.toContain('nit_ROTATED');
});

it('flags the deprecated legacy multiplex install token and can end it', async () => {
  calls.list.mockResolvedValue({
    tokens: [ACTIVE],
    install_token: {
      name: 'Install token (legacy)',
      enabled: true,
      mode: 'legacy_multiplex',
      deprecated: true,
      state: 'legacy_multiplex',
    },
    sources: [APACHE, FIREWALL],
  });
  renderPage();
  const alert = await screen.findByTestId('legacy-multiplex-alert');
  expect(alert.textContent).toContain('Deprecated');
  expect(alert.textContent).toContain('X-Source-Type');
  expect(within(screen.getByTestId('install-token-row')).getByText('X-Source-Type (multiplex)')).toBeTruthy();
  // Legacy multiplex is not "unbound": it is accepted, so no 401 alert.
  expect(screen.queryByTestId('unbound-tokens-alert')).toBeNull();
  fireEvent.click(within(alert).getByRole('button', { name: 'Stop multiplexing' }));
  const confirms = await screen.findAllByRole('button', { name: 'Stop multiplexing' });
  fireEvent.click(confirms[confirms.length - 1]);
  await waitFor(() => expect(calls.setInstallTokenStrict).toHaveBeenCalled());
});

it('flags a publicly known install token as refused and offers no install-token actions', async () => {
  calls.list.mockResolvedValue({
    tokens: [ACTIVE],
    install_token: {
      name: 'Install token (legacy)',
      enabled: true,
      mode: 'legacy_multiplex',
      deprecated: false,
      state: 'public_refused',
    },
    sources: [APACHE],
  });
  renderPage();
  const alert = await screen.findByTestId('public-install-token-alert');
  expect(alert.textContent).toContain('publicly known default');
  expect(alert.textContent).toContain('VECTOR_AUTH_TOKEN');
  expect(alert.textContent).toContain('HTTP 401');
  expect(alert.textContent).toContain('may still accept the install token for now');
  expect(screen.queryByTestId('legacy-multiplex-alert')).toBeNull();
  const row = screen.getByTestId('install-token-row');
  expect(within(row).getByText('public refused')).toBeTruthy();
  expect(within(row).queryByRole('button', { name: 'Bind' })).toBeNull();
  expect(within(row).queryByRole('button', { name: /Disable|Enable/ })).toBeNull();
});

it('refuses to offer token issuing when delivery to Vector is not configured', async () => {
  calls.list.mockResolvedValue({
    tokens: [ACTIVE],
    install_token: { name: 'Install token (legacy)', enabled: true, mode: 'strict', deprecated: false, state: 'unbound' },
    sources: [APACHE],
    delivery: 'none',
  });
  renderPage();
  const alert = await screen.findByTestId('token-delivery-alert');
  expect(alert.textContent).toContain('NANO_INGEST_TOKENS_DELIVERY');
  expect(screen.queryByRole('button', { name: /New token/ })).toBeNull();
});

it('discards the rotated value from mutation state when the dialog closes', async () => {
  renderPage();
  const rows = await screen.findAllByTestId('ingest-token-row');
  fireEvent.click(within(rows[0]).getByRole('button', { name: 'Rotate' }));
  fireEvent.click(await screen.findByRole('button', { name: 'Rotate' }));
  await screen.findByTestId('rotated-ingest-token');
  fireEvent.click(screen.getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByTestId('rotated-ingest-token')).toBeNull());
  // Re-opening the confirm never resurfaces the previous value.
  fireEvent.click(within(screen.getAllByTestId('ingest-token-row')[0]).getByRole('button', { name: 'Rotate' }));
  expect(document.body.textContent).not.toContain('nit_ROTATED');
});

it('supports issuing direct_ocsf tokens, shows direct ocsf badge, and uses live URLs + OCSF metadata.log_source', async () => {
  calls.list.mockResolvedValue({
    tokens: [{ ...ACTIVE, ingest_mode: 'direct_ocsf', skip_enrichment: true, skip_pipelines: true }],
    install_token: {
      name: 'Install token (legacy)',
      enabled: true,
      mode: 'strict',
      deprecated: false,
      state: 'active',
      source_id: APACHE.source_id,
      source_name: APACHE.name,
      route_key: APACHE.route_key,
    },
    sources: [APACHE, FIREWALL],
  });
  calls.create.mockResolvedValueOnce({
    credential: {
      ...ACTIVE,
      credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a10',
      name: 'tenzir-ocsf',
      route_key: 'pan_traffic',
      ingest_mode: 'direct_ocsf',
      skip_enrichment: true,
      skip_pipelines: true,
    },
    token: 'nit_DIRECTOCSF1234567890',
    ingest_ready: { ready: true, delivery: 'http', waited_ms: 0 },
  });

  renderPage();
  const row = (await screen.findAllByTestId('ingest-token-row'))[0];
  expect(within(row).getByTestId('ingest-mode-badge').textContent).toBe('direct ocsf');

  fireEvent.click(screen.getByRole('button', { name: /New token/ }));
  const dialog = await screen.findByTestId('issue-ingest-token-dialog');
  fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'tenzir-ocsf' } });
  await pick(dialog, 'Source', /pan_traffic/);
  await pick(dialog, 'Ingest mode', /Direct OCSF/);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Issue token' }));

  await waitFor(() =>
    expect(calls.create).toHaveBeenCalledWith('tenzir-ocsf', FIREWALL.source_id, {
      ingest_mode: 'direct_ocsf',
      skip_enrichment: true,
      skip_pipelines: true,
    }),
  );
  const guidance = await screen.findByTestId('issued-token-guidance');
  expect(guidance.textContent).toContain('https://siem.example.com/v1/direct-ocsf');
  expect(guidance.textContent).toContain('metadata.log_source=pan_traffic');
  expect(guidance.textContent).not.toContain('source_type=');
  expect(guidance.textContent).not.toContain(':8088');
  expect(guidance.textContent).not.toContain(':8080');
});

it('rejects sheet dismissal via Cancel, Escape, outside interaction, or Close while token issuance is pending', async () => {
  let resolveCreate!: (value: {
    credential: typeof ACTIVE;
    token: string;
    ingest_ready: { ready: boolean; delivery: string; waited_ms: number };
  }) => void;
  calls.create.mockImplementationOnce(
    () =>
      new Promise((resolve) => {
        resolveCreate = resolve;
      }),
  );

  renderPage();
  fireEvent.click(await screen.findByRole('button', { name: /New token/ }));
  const dialog = await screen.findByTestId('issue-ingest-token-dialog');
  fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'pending-sender' } });
  await pick(dialog, 'Source', /pan_traffic/);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Issue token' }));

  await waitFor(() =>
    expect(within(dialog).getByRole('button', { name: 'Issuing…' })).toBeTruthy(),
  );

  // Cancel must be disabled and clicking it cannot dismiss the sheet.
  const cancelBtn = within(dialog).getByRole('button', { name: 'Cancel' }) as HTMLButtonElement;
  expect(cancelBtn.disabled).toBe(true);
  fireEvent.click(cancelBtn);
  expect(screen.getByTestId('issue-ingest-token-dialog')).toBeTruthy();

  // Escape must not dismiss while pending.
  fireEvent.keyDown(dialog, { key: 'Escape' });
  fireEvent.keyDown(document.body, { key: 'Escape' });
  expect(screen.getByTestId('issue-ingest-token-dialog')).toBeTruthy();

  // Outside interaction (pointerDown on overlay/body) and header Close X must not dismiss while pending.
  fireEvent.pointerDown(document.body);
  fireEvent.click(document.body);
  fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
  expect(screen.getByTestId('issue-ingest-token-dialog')).toBeTruthy();

  // Once the server answers, the one-time secret is still revealed on screen.
  resolveCreate({
    credential: { ...ACTIVE, credential_id: '0b8f6a52-6f1e-4c55-9a3e-2f1d7c9b1a99', name: 'pending-sender' },
    token: 'nit_PENDINGSECRETVALUE1234567890',
    ingest_ready: { ready: true, delivery: 'http', waited_ms: 10 },
  });
  expect((await screen.findByTestId('issued-ingest-token')).textContent).toBe(
    'nit_PENDINGSECRETVALUE1234567890',
  );

  // After issuance finishes, Done closes cleanly and wipes the secret.
  fireEvent.click(screen.getByRole('button', { name: 'Done' }));
  await waitFor(() => expect(screen.queryByTestId('issue-ingest-token-dialog')).toBeNull());
  expect(document.body.textContent).not.toContain('nit_PENDINGSECRETVALUE');
});
