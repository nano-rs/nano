// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, beforeAll, beforeEach, describe, expect, test, vi } from 'vitest';
import {
  ParsersForgeApi,
  type ForgeCompileIrResponse,
  type ForgeParserIr,
  type ForgeStatusResponse,
  type ForgeVerificationReport,
} from '@/lib/api/parsers-forge';
import { LogSourcesApi } from '@/lib/api/log-sources';

const parsersForge = vi.hoisted(() => ({
  status: vi.fn(),
  profile: vi.fn(),
  synth: vi.fn(),
  validate: vi.fn(),
  repair: vi.fn(),
  promote: vi.fn(),
  revisions: vi.fn(),
  rollback: vi.fn(),
  updateStatus: vi.fn(),
  deleteParser: vi.fn(),
  listProfiles: vi.fn(),
  syncProfiles: vi.fn(),
  compileIr: vi.fn(),
  schemaCatalog: vi.fn(),
  classSchema: vi.fn(),
}));
const toast = vi.hoisted(() => vi.fn());
const perms = vi.hoisted(() => ({
  list: ['parsers:view', 'parsers:create', 'parsers:edit', 'search:execute'] as string[],
  airGap: false,
}));

vi.mock('@/lib/api', () => ({ api: { parsersForge } }));
vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast }) }));
vi.mock('@/hooks/use-air-gap', () => ({ useAirGap: () => perms.airGap }));
vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasPermission: (p: string) => perms.list.includes(p) }),
}));

import {
  EasyModeParserEditor,
  buildSimpleTransform,
  buildStarterIr,
  inspectTransform,
} from './EasyModeParserEditor';
import { OcsfForgePanel } from './OcsfForgePanel';

const passingVerification: ForgeVerificationReport = {
  passed: true,
  gate1_compile_ok: true,
  gate2_runtime_ok: true,
  gate3_contract_ok: true,
  gate4_linter_ok: true,
  gate5_coverage_ok: true,
  samples_tested: 1,
  samples_parsed_ok: 1,
  garbage_routed_to_base: true,
  compile_us: 180,
  entity_coverage_score: 0.92,
  unmapped_ratio: 0.1,
  class_uid_distribution: { '3002': 1 },
  errors: [],
  warnings: [],
  counterexample_diff: '',
};

const sampleIr: ForgeParserIr = {
  parser_name: 'acme_vpn_ocsf',
  source_type: 'acme_vpn',
  vendor_name: 'Acme',
  product_name: 'VPN',
  ocsf_version: '1.10.0',
  framing: { envelope: 'none', format: { kind: 'json' }, regex_templates: [] },
  router: {
    discriminator_path: null,
    branches: [
      {
        name: 'default',
        match_values: [],
        class_uid: 3002,
        class_name: 'Authentication',
        category_uid: 3,
        category_name: 'Identity & Access Management',
        activity: { kind: 'constant', activity_id: 1, activity_name: 'Logon' },
        time: { op: 'parse_timestamp', input: { op: 'path', segments: ['ts'] }, format_hint: null },
        status: null,
        severity_source: null,
        bindings: [
          {
            target_path: 'actor.user.name',
            transform: { op: 'path', segments: ['user'] },
            omit_if_empty: true,
          },
          {
            target_path: 'src_endpoint.ip',
            transform: { op: 'ip_guard', input: { op: 'path', segments: ['src_ip'] } },
            omit_if_empty: true,
          },
        ],
        explicit_profiles: [],
      },
    ],
  },
  golden_samples: [],
};

const baseStatus: ForgeStatusResponse = {
  mode: 'in_process',
  active_backend: 'deterministic_offline',
  via_melod: false,
  active_provider: null,
  active_model: null,
  ocsf_version: '1.10.0',
  registry_generation: 1,
  total_parsers_loaded: 20,
  quarantined_fingerprints: 0,
  quarantined_events: 0,
  quarantined_entries: [],
  auto_forged_parsers: [],
  drift_telemetry: [],
};

beforeAll(() => {
  if (!window.matchMedia) {
    Object.defineProperty(window, 'matchMedia', {
      writable: true,
      value: (query: string) => ({
        matches: false,
        media: query,
        onchange: null,
        addEventListener: () => {},
        removeEventListener: () => {},
        addListener: () => {},
        removeListener: () => {},
        dispatchEvent: () => false,
      }),
    });
  }
});

beforeEach(() => {
  vi.clearAllMocks();
  perms.list = ['parsers:view', 'parsers:create', 'parsers:edit', 'search:execute'];
  parsersForge.schemaCatalog.mockResolvedValue({
    ocsf_version: '1.10.0',
    classes: [
      {
        class_uid: 3002,
        class_name: 'Authentication',
        category_uid: 3,
        category_name: 'Identity & Access Management',
        activities: [
          { id: 1, name: 'Logon' },
          { id: 2, name: 'Logoff' },
        ],
      },
      {
        class_uid: 4001,
        class_name: 'Network Activity',
        category_uid: 4,
        category_name: 'Network Activity',
        activities: [{ id: 6, name: 'Traffic' }],
      },
    ],
    envelopes: ['none', 'syslog_prefix'],
    formats: ['json', 'key_value'],
    transforms: ['path', 'lowercase', 'ip_guard'],
  });
  parsersForge.classSchema.mockResolvedValue({
    ocsf_version: '1.10.0',
    class_uid: 3002,
    class_name: 'Authentication',
    category_uid: 3,
    category_name: 'Identity & Access Management',
    activities: [
      { id: 1, name: 'Logon' },
      { id: 2, name: 'Logoff' },
    ],
    required_attributes: ['activity_id', 'class_uid', 'metadata', 'severity_id', 'time', 'type_uid'],
    fields: [
      { path: 'actor.user.name', type_name: 'string_t', requirement: 'recommended', is_array: false, profiles: [] },
      { path: 'src_endpoint.ip', type_name: 'ip_t', requirement: 'recommended', is_array: false, profiles: [] },
      { path: 'service.name', type_name: 'string_t', requirement: 'recommended', is_array: false, profiles: [] },
    ],
  });
});

afterEach(cleanup);

function renderWithQuery(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

describe('EasyModeParserEditor helpers', () => {
  test('buildStarterIr infers bindings and timestamp from sample JSON keys', () => {
    const ir = buildStarterIr({
      sourceHint: 'Acme VPN',
      samples: ['{"ts":"2026-12-18T12:00:00Z","user":"alice","src_ip":"10.0.0.5","service":"vpn"}'],
    });
    expect(ir.parser_name).toBe('acme_vpn_ocsf');
    expect(ir.source_type).toBe('acme_vpn');
    expect(ir.router.branches[0].time).toEqual({
      op: 'parse_timestamp',
      input: { op: 'path', segments: ['ts'] },
      format_hint: null,
    });
    const targets = ir.router.branches[0].bindings.map((b) => b.target_path);
    expect(targets).toContain('user.name');
    expect(targets).toContain('src_endpoint.ip');
    expect(targets).toContain('service.name');
  });

  test('inspectTransform and buildSimpleTransform round-trip simple ops and preserve complex ops', () => {
    const ipOp = buildSimpleTransform('ip_guard', 'net.src_ip');
    expect(inspectTransform(ipOp)).toEqual({ kind: 'ip_guard', sourceExpr: 'net.src_ip' });

    const portOp = buildSimpleTransform('split_host_port_port', 'peer');
    expect(inspectTransform(portOp)).toEqual({ kind: 'split_host_port_port', sourceExpr: 'peer' });

    const complex = inspectTransform({
      op: 'coalesce',
      paths: [['src_ip'], ['client_ip']],
    });
    expect(complex.kind).toBe('complex');
    expect(complex.summary).toContain('coalesce(src_ip | client_ip)');
  });
});

describe('EasyModeParserEditor UI', () => {
  test('renders tabs, edits mappings, shows compiled VRL, and displays normalized preview badges', async () => {
    const onIrChange = vi.fn();
    const onCompileFromIr = vi.fn();
    const onCompileFromRecipeYaml = vi.fn();
    const onRecipeYamlChange = vi.fn();
    const onAutoNormalizeChange = vi.fn();
    const onParserYamlChange = vi.fn();

    renderWithQuery(
      <EasyModeParserEditor
        ir={sampleIr}
        recipeYaml={'parser: acme_vpn_ocsf\nclass: 3002\n'}
        compiledVrl={'.class_uid = 3002\n.activity_id = 1\n'}
        parserYaml={'name: acme_vpn_ocsf\nocsf_auto_normalize: true\n'}
        autoNormalize={true}
        samples={['{"ts":"2026-12-18T12:00:00Z","user":"alice","src_ip":"10.0.0.5","extra":"ok"}']}
        profiledFieldPaths={['ts', 'user', 'src_ip', 'extra']}
        verification={passingVerification}
        previews={[
          {
            raw: '{"ts":"2026-12-18T12:00:00Z","user":"alice","src_ip":"10.0.0.5","extra":"ok"}',
            ocsf: {
              class_uid: 3002,
              class_name: 'Authentication',
              activity_id: 1,
              activity_name: 'Logon',
              actor: { user: { name: 'alice' } },
              unmapped: { extra: 'ok' },
            },
            normalization: {
              derived_fields: ['class_name', 'activity_name', 'type_uid'],
              cast_fields: ['src_endpoint.port'],
              spilled_to_unmapped: ['extra'],
              added_profiles: ['security_control'],
              dropped_sentinels: [],
            },
            error: null,
          },
        ]}
        compiling={false}
        compileError={null}
        onIrChange={onIrChange}
        onRecipeYamlChange={onRecipeYamlChange}
        onAutoNormalizeChange={onAutoNormalizeChange}
        onParserYamlChange={onParserYamlChange}
        onCompileFromIr={onCompileFromIr}
        onCompileFromRecipeYaml={onCompileFromRecipeYaml}
      />,
    );

    // Visual mapper renders bindings and preview normalization badges
    expect(screen.getByTestId('easy-mode-bindings-table')).toBeTruthy();
    const badges = screen.getByTestId('easy-mode-norm-badges');
    expect(badges.textContent).toContain('+3 derived');
    expect(badges.textContent).toContain('~1 cast');
    expect(badges.textContent).toContain('1 -> unmapped');
    expect(screen.getByTestId('easy-mode-preview-ocsf').textContent).toContain('"Authentication"');

    // Add a mapping row
    fireEvent.click(screen.getByTestId('easy-mode-add-binding'));
    expect(onIrChange).toHaveBeenCalledTimes(1);
    const updatedIr = onIrChange.mock.calls[0][0] as ForgeParserIr;
    expect(updatedIr.router.branches[0].bindings).toHaveLength(3);

    // Compile button in visual tab calls onCompileFromIr
    fireEvent.click(screen.getByTestId('easy-mode-compile-btn'));
    expect(onCompileFromIr).toHaveBeenCalledTimes(1);

    // Switch to Recipe YAML tab and compile from recipe
    fireEvent.click(screen.getByRole('tab', { name: /Recipe YAML/i }));
    const recipeArea = screen.getByRole('textbox', { name: /Recipe YAML/i }) as HTMLTextAreaElement;
    expect(recipeArea.value).toContain('parser: acme_vpn_ocsf');
    fireEvent.click(screen.getByTestId('easy-mode-compile-btn'));
    expect(onCompileFromRecipeYaml).toHaveBeenCalledTimes(1);

    // Switch to Compiled VRL tab and detach raw parser.yaml
    fireEvent.click(screen.getByRole('tab', { name: /Compiled/i }));
    expect(screen.getByTestId('easy-mode-compiled-vrl').textContent).toContain('.class_uid = 3002');
    fireEvent.click(screen.getByRole('button', { name: /Detach & edit raw parser\.yaml/i }));
    expect((screen.getByRole('textbox', { name: 'Parser YAML' }) as HTMLTextAreaElement).value).toContain('ocsf_auto_normalize: true');
  });

  test('Format and OCSF class pickers write the chosen value back to the IR', async () => {
    window.HTMLElement.prototype.scrollIntoView = vi.fn();
    const onIrChange = vi.fn();
    const noop = vi.fn();
    renderWithQuery(
      <EasyModeParserEditor
        ir={sampleIr}
        recipeYaml=""
        compiledVrl=""
        parserYaml=""
        autoNormalize
        samples={[]}
        profiledFieldPaths={[]}
        verification={null}
        previews={[]}
        compiling={false}
        compileError={null}
        onIrChange={onIrChange}
        onRecipeYamlChange={noop}
        onAutoNormalizeChange={noop}
        onParserYamlChange={noop}
        onCompileFromIr={noop}
        onCompileFromRecipeYaml={noop}
      />,
    );
    const pick = async (label: string, option: RegExp) => {
      fireEvent.keyDown(screen.getByRole('combobox', { name: label }), { key: 'Enter' });
      fireEvent.keyDown(await screen.findByRole('option', { name: option }), { key: 'Enter' });
      return onIrChange.mock.lastCall?.[0] as ForgeParserIr;
    };
    expect((await pick('Format', /^csv$/)).framing.format).toEqual({ kind: 'csv', headers: [] });
    expect((await pick('OCSF class', /^4001 /)).router.branches[0].class_uid).toBe(4001);
  });

  test('Source and OCSF target field inputs offer themed SuggestionInput options with descriptions (NAN-6258)', async () => {
    const onIrChange = vi.fn();
    const noop = vi.fn();
    const blankRowIr: ForgeParserIr = {
      ...sampleIr,
      router: {
        ...sampleIr.router,
        branches: [
          {
            ...sampleIr.router.branches[0],
            bindings: [
              {
                target_path: '',
                transform: { op: 'path', segments: [] },
                omit_if_empty: true,
              },
            ],
          },
        ],
      },
    };
    renderWithQuery(
      <EasyModeParserEditor
        ir={blankRowIr}
        recipeYaml=""
        compiledVrl=""
        parserYaml=""
        autoNormalize
        samples={['{"ts":"2026-12-18T12:00:00Z","client_ip":"10.0.0.5"}']}
        profiledFieldPaths={['ts', 'client_ip']}
        verification={null}
        previews={[]}
        compiling={false}
        compileError={null}
        onIrChange={onIrChange}
        onRecipeYamlChange={noop}
        onAutoNormalizeChange={noop}
        onParserYamlChange={noop}
        onCompileFromIr={noop}
        onCompileFromRecipeYaml={noop}
      />,
    );

    // Source field suggestions include profiled/sample keys.
    const srcInput = screen.getByLabelText('Source field row 1');
    fireEvent.focus(srcInput);
    const clientIpOpt = await screen.findByRole('option', { name: 'client_ip' });
    fireEvent.click(clientIpOpt);
    expect(onIrChange).toHaveBeenCalled();

    // OCSF target suggestions preserve type_name + requirement descriptions.
    const targetInput = screen.getByLabelText('OCSF target row 1');
    fireEvent.focus(targetInput);
    const targetOpt = await screen.findByRole('option', { name: /src_endpoint\.ip/ });
    expect(targetOpt.textContent).toContain('ip_t (recommended)');
    fireEvent.click(targetOpt);
    const lastIr = onIrChange.mock.lastCall?.[0] as ForgeParserIr;
    expect(lastIr.router.branches[0].bindings[0].target_path).toBe('src_endpoint.ip');
  });

  test('OcsfForgePanel opens Easy Mode, compiles via /compile-ir, and promotes compiled parser.yaml', async () => {
    parsersForge.status.mockResolvedValue(baseStatus);
    const compileResp: ForgeCompileIrResponse = {
      ir: sampleIr,
      recipe_yaml: 'parser: acme_vpn_ocsf\n',
      parser_vrl: '.class_uid = 3002\n',
      parser_yaml: 'name: acme_vpn_ocsf\nocsf_auto_normalize: true\nparser_vrl: ".class_uid = 3002"\n',
      ocsf_auto_normalize: true,
      ocsf_version: '1.10.0',
      verification: passingVerification,
      previews: [
        {
          raw: '{"ts":"2026-12-18T12:00:00Z","user":"alice","src_ip":"10.0.0.5"}',
          ocsf: { class_uid: 3002, class_name: 'Authentication' },
          normalization: {
            derived_fields: ['class_name'],
            cast_fields: [],
            spilled_to_unmapped: [],
            added_profiles: [],
            dropped_sentinels: [],
          },
          error: null,
        },
      ],
    };
    parsersForge.compileIr.mockResolvedValue(compileResp);
    parsersForge.promote.mockResolvedValue({
      promoted: true,
      persisted: true,
      revision: 1,
      status: 'active',
      parser_name: 'acme_vpn_ocsf',
      generation: 2,
      hotswap_us: 150,
      verification: passingVerification,
    });

    renderWithQuery(<OcsfForgePanel />);
    await screen.findByTestId('forge-workbench');

    fireEvent.change(screen.getByLabelText('Source hint'), { target: { value: 'acme_vpn' } });
    fireEvent.change(screen.getByLabelText('Raw log samples'), {
      target: { value: '{"ts":"2026-12-18T12:00:00Z","user":"alice","src_ip":"10.0.0.5"}' },
    });

    const moreBtn = screen.getByTestId('forge-more-actions');
    fireEvent.pointerDown(moreBtn, { button: 0, ctrlKey: false });
    fireEvent.click(await screen.findByTestId('forge-easy-mode-btn'));
    await waitFor(() => expect(parsersForge.compileIr).toHaveBeenCalledTimes(1));
    expect(await screen.findByTestId('easy-mode-parser-editor')).toBeTruthy();

    const publishBtn = await screen.findByRole('button', { name: 'Publish' });
    fireEvent.click(publishBtn);

    await waitFor(() =>
      expect(parsersForge.promote).toHaveBeenCalledWith(
        expect.objectContaining({
          yaml: compileResp.parser_yaml,
        }),
      ),
    );
  });

  test('API clients serialize compileIr, schema queries, and testLogSourceVrl ocsf_auto_normalize', async () => {
    const request = vi.fn().mockResolvedValue({});
    const forgeClient = new ParsersForgeApi(request);
    await forgeClient.compileIr({
      recipe_yaml: 'parser: demo_ocsf\n',
      samples: ['{"a":1}'],
      ocsf_auto_normalize: true,
    });
    expect(request).toHaveBeenNthCalledWith(
      1,
      '/api/parsers/forge/compile-ir',
      expect.objectContaining({ method: 'POST' }),
    );
    const compileBody = JSON.parse((request.mock.calls[0][1] as RequestInit).body as string);
    expect(compileBody).toEqual({
      recipe_yaml: 'parser: demo_ocsf\n',
      samples: ['{"a":1}'],
      ocsf_auto_normalize: true,
    });

    await forgeClient.schemaCatalog();
    expect(request).toHaveBeenNthCalledWith(2, '/api/parsers/forge/schema');

    await forgeClient.classSchema(3002);
    expect(request).toHaveBeenNthCalledWith(3, '/api/parsers/forge/schema?class_uid=3002');

    const logSources = new LogSourcesApi(request);
    await logSources.testLogSourceVrl('.class_uid = 3002', '{"user":"alice"}', undefined, undefined, true);
    const testBody = JSON.parse((request.mock.calls[3][1] as RequestInit).body as string);
    expect(testBody.ocsf_auto_normalize).toBe(true);
    expect(testBody.validate_ocsf).toBe(true);
  });
});
