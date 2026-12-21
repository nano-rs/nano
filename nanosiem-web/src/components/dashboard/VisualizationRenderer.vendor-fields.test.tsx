// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { VisualizationRenderer, seriesDisplayName } from './VisualizationRenderer';
import { applyDrilldownTemplate, buildSearchUrl, constructFilterQuery } from './drilldown';
import { RankedBarChart } from '@/components/search/RankedBarChart';
import { FlowVisualization } from '@/components/search/FlowVisualization';
import { TransactionCards } from '@/components/search/TransactionCards';
import { TreeVisualization } from '@/components/search/TreeVisualization';
import { StatsView } from '@/components/search/StatsView';
import { TimechartView } from '@/components/search/TimechartView';
import { FunnelView } from '@/components/search/FunnelView';
import { SequenceView } from '@/components/search/SequenceView';
import { SCHEMA_FIELDS_QUERY_KEY } from '@/hooks/useSchemaFieldMap';

function makeQueryClient(schema: 'ocsf' | 'udm' = 'ocsf', fieldNames: string[] = []): QueryClient {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: Infinity } },
  });
  qc.setQueryData(SCHEMA_FIELDS_QUERY_KEY, {
    schema,
    fields: fieldNames.map((name) => ({ name })),
  });
  return qc;
}

describe('Dashboard & search visualization vendor field labels', () => {
  beforeEach(() => {
    if (typeof globalThis.IntersectionObserver === 'undefined') {
      globalThis.IntersectionObserver = class {
        observe() {}
        unobserve() {}
        disconnect() {}
      } as unknown as typeof IntersectionObserver;
    }
    if (typeof globalThis.ResizeObserver === 'undefined') {
      globalThis.ResizeObserver = class {
        observe() {}
        unobserve() {}
        disconnect() {}
      } as unknown as typeof ResizeObserver;
    }
  });

  afterEach(cleanup);

  it('hides unmapped. with raw badges in Dashboard Table headers and preserves colliding & custom labels', () => {
    render(
      <VisualizationRenderer
        type="table"
        config={{}}
        data={[
          {
            'unmapped.gcp_resource_type': 'gce_instance',
            'unmapped.gcp_severity': 'WARNING',
            'unmapped.change_type': 'permission_change',
            'actor.user.name': 'alice@corp.io',
            count: 7,
          },
        ]}
        columnOrder={[
          'unmapped.gcp_resource_type',
          'unmapped.gcp_severity',
          'unmapped.change_type',
          'actor.user.name',
          'count',
        ]}
      />,
    );

    const headers = screen.getAllByRole('columnheader');
    expect(headers).toHaveLength(5);

    // Non-colliding vendor fields: bare name + raw badge
    expect(within(headers[0]).getByText('gcp_resource_type')).toBeTruthy();
    expect(within(headers[0]).queryByText('unmapped.gcp_resource_type')).toBeNull();
    expect(within(headers[0]).getByTestId('vendor-field-badge').textContent).toBe('raw');
    expect(within(headers[0]).getByTestId('vendor-field-badge').getAttribute('data-collides')).toBe('false');

    expect(within(headers[1]).getByText('gcp_severity')).toBeTruthy();
    expect(within(headers[1]).getByTestId('vendor-field-badge').textContent).toBe('raw');

    // Colliding vendor field: preserves unmapped. prefix + raw badge
    expect(within(headers[2]).getByText('unmapped.change_type')).toBeTruthy();
    expect(within(headers[2]).getByTestId('vendor-field-badge').getAttribute('data-collides')).toBe('true');

    // Standard OCSF + aggregate columns: no raw badge
    expect(within(headers[3]).getByText('actor.user.name')).toBeTruthy();
    expect(within(headers[3]).queryByTestId('vendor-field-badge')).toBeNull();
    expect(within(headers[4]).getByText('count')).toBeTruthy();
    expect(within(headers[4]).queryByTestId('vendor-field-badge')).toBeNull();
  });

  it('preserves explicit custom column labels and treats whitespace-only labels as unset', () => {
    render(
      <VisualizationRenderer
        type="table"
        config={{
          columns: [
            { field: 'unmapped.gcp_resource_type', label: 'GCP Resource', sortable: true },
            { field: 'unmapped.gcp_severity', label: 'unmapped.gcp_severity', sortable: true },
            { field: 'unmapped.aws_region', label: '   ', sortable: true },
          ],
        }}
        data={[
          {
            'unmapped.gcp_resource_type': 'gce_instance',
            'unmapped.gcp_severity': 'NOTICE',
            'unmapped.aws_region': 'us-east-1',
          },
        ]}
      />,
    );

    const headers = screen.getAllByRole('columnheader');
    expect(headers[0].textContent).toBe('GCP Resource');
    expect(within(headers[0]).queryByTestId('vendor-field-badge')).toBeNull();
    // Persisted default label equal to field still renders FieldName
    expect(within(headers[1]).getByText('gcp_severity')).toBeTruthy();
    expect(within(headers[1]).getByTestId('vendor-field-badge').textContent).toBe('raw');
    // Whitespace-only label falls back to FieldName
    expect(within(headers[2]).getByText('aws_region')).toBeTruthy();
    expect(within(headers[2]).getByTestId('vendor-field-badge').textContent).toBe('raw');
  });

  it('preserves UDM ext.* column headers untouched when active schema is UDM', () => {
    const qc = makeQueryClient('udm');
    render(
      <QueryClientProvider client={qc}>
        <VisualizationRenderer
          type="table"
          config={{}}
          data={[{ 'ext.custom_tag': 'prod', 'ext.partner_id': 'p-1', count: 4 }]}
          columnOrder={['ext.custom_tag', 'ext.partner_id', 'count']}
        />
      </QueryClientProvider>,
    );

    const headers = screen.getAllByRole('columnheader');
    expect(within(headers[0]).getByText('ext.custom_tag')).toBeTruthy();
    expect(within(headers[0]).queryByText('custom_tag')).toBeNull();
    expect(within(headers[0]).getByTestId('vendor-field-badge').getAttribute('aria-label')).toContain(
      'stored in the ext payload.',
    );
    expect(within(headers[1]).getByText('ext.partner_id')).toBeTruthy();
    expect(within(headers[1]).queryByText('partner_id')).toBeNull();
  });

  it('formats non-split chart series names without corrupting split-by data values', () => {
    // Split-by series keys are raw data values (domains, labels, hostnames) — never strip prefixes
    expect(seriesDisplayName('ext.partner.io', true)).toBe('ext.partner.io');
    expect(seriesDisplayName('ext.api.example.com', true)).toBe('ext.api.example.com');
    expect(seriesDisplayName('unmapped.literal_value', true)).toBe('unmapped.literal_value');

    // Non-split series keys are field names — hide unmapped. unless colliding
    expect(seriesDisplayName('unmapped.latency_ms', false)).toBe('latency_ms');
    expect(seriesDisplayName('unmapped.status', false)).toBe('unmapped.status');
    expect(
      seriesDisplayName('unmapped.custom_metric', false, {
        knownSchemaFields: new Set(['custom_metric']),
      }),
    ).toBe('unmapped.custom_metric');
    expect(seriesDisplayName('ext.latency_ms', false, { isOcsf: false })).toBe('ext.latency_ms');
  });

  it('hides unmapped. with raw badges in RankedBarChart header and table header', () => {
    render(
      <RankedBarChart
        results={[
          {
            id: '0',
            timestamp: new Date(),
            source: 'dashboard',
            fields: {
              'unmapped.gcp_resource_type': 'gce_instance',
              'unmapped.status': 'OVERRIDE',
              count: 15,
            },
          },
        ]}
      />,
    );

    // Header + table header both render gcp_resource_type bare & unmapped.status preserved
    expect(screen.getAllByText('gcp_resource_type')).toHaveLength(2);
    expect(screen.queryByText('unmapped.gcp_resource_type')).toBeNull();
    expect(screen.getAllByText('unmapped.status')).toHaveLength(2);
    expect(screen.getAllByTestId('vendor-field-badge')).toHaveLength(4);
  });

  it('hides unmapped. with raw badges in FlowVisualization sequence group and expanded step fields', () => {
    render(
      <FlowVisualization
        mode="sequence"
        results={[
          {
            id: '0',
            timestamp: new Date(),
            source: 'search',
            fields: {
              'unmapped.gcp_resource_type': 'gce_instance',
              sequence_count: 3,
              sequence_duration_seconds: 12,
              step1_time: '2026-12-16T03:30:00Z',
              'step1_unmapped.gcp_severity': 'WARNING',
            },
          },
        ]}
      />,
    );

    expect(screen.getByText('gcp_resource_type:')).toBeTruthy();
    expect(screen.queryByText('unmapped.gcp_resource_type:')).toBeNull();
    expect(screen.getAllByTestId('vendor-field-badge')).toHaveLength(1);

    // Click the sequence card header to expand step details and verify captured step field
    fireEvent.click(screen.getByText('gce_instance'));
    expect(screen.getByText('gcp_severity:')).toBeTruthy();
    expect(screen.queryByText('unmapped.gcp_severity:')).toBeNull();
    expect(screen.getAllByTestId('vendor-field-badge')).toHaveLength(2);
  });

  it('formats vendor field headers cleanly in TransactionCards and TreeVisualization', () => {
    const qc = makeQueryClient('ocsf');
    render(
      <QueryClientProvider client={qc}>
        <TransactionCards
          query="class_uid=6003 | transaction unmapped.gcp_resource_type, unmapped.status maxspan=5m"
          results={[
            {
              id: 'tx-1',
              timestamp: new Date('2026-12-16T03:30:00Z'),
              source: 'search',
              fields: {
                'unmapped.gcp_resource_type': 'gce_instance',
                'unmapped.status': 'OK',
                event_count: 2,
                duration: 4.5,
                start_time: '2026-12-16T03:30:00Z',
                end_time: '2026-12-16T03:30:04Z',
              },
            },
          ]}
        />
        <TreeVisualization
          config={{
            parent_field: 'unmapped.parent_aid',
            child_field: 'unmapped.child_aid',
            label_field: 'process.name',
            prevalence_field: 'unmapped.status',
          }}
          nodes={[
            {
              id: 'root',
              label: 'init.exe',
              children: [],
            },
          ]}
        />
      </QueryClientProvider>,
    );

    expect(screen.getByText('by gcp_resource_type, unmapped.status')).toBeTruthy();
    expect(screen.getByText('parent_aid')).toBeTruthy();
    expect(screen.getByText('child_aid')).toBeTruthy();
    expect(screen.getByText('unmapped.status')).toBeTruthy();
    expect(screen.queryByText('unmapped.parent_aid')).toBeNull();
    expect(screen.queryByText('unmapped.child_aid')).toBeNull();
  });

  it('formats vendor fields in StatsView, TimechartView, FunnelView, and SequenceView headers', () => {
    const qc = makeQueryClient('ocsf', ['custom_promoted_col']);
    render(
      <QueryClientProvider client={qc}>
        <StatsView
          query="class_uid=6003 | stats count by unmapped.gcp_resource_type, unmapped.custom_promoted_col"
          results={[
            {
              fields: {
                'unmapped.gcp_resource_type': 'gce_instance',
                'unmapped.custom_promoted_col': 'prod',
                count: 9,
              },
            },
          ]}
          columnOrder={['unmapped.gcp_resource_type', 'unmapped.custom_promoted_col', 'count']}
        />
        <TimechartView
          query="class_uid=6003 | timechart span=1h percentile(unmapped.latency_ms, 95) by unmapped.k8s~1app"
          results={[
            {
              id: 'tc-1',
              timestamp: new Date('2026-12-16T03:00:00Z'),
              source: 'search',
              fields: {
                time_bucket: '2026-12-16T03:00:00Z',
                'unmapped.k8s~1app': 'api-gw',
                p95_latency: 42,
              },
            },
          ]}
        />
        <FunnelView
          query="class_uid=6003 | funnel by unmapped.k8s~1app [event_id=1] [event_id=2]"
          results={[
            {
              id: 'fn-1',
              timestamp: new Date('2026-12-16T03:00:00Z'),
              source: 'search',
              fields: {
                funnel_level: 1,
                count: 100,
                dropper_count: 40,
                dropper_top_attrs: [{ field: 'unmapped.gcp_severity', value: 'WARNING', pct: 80 }],
              },
            },
            {
              id: 'fn-2',
              timestamp: new Date('2026-12-16T03:01:00Z'),
              source: 'search',
              fields: {
                funnel_level: 2,
                count: 60,
              },
            },
          ]}
        />
        <SequenceView
          query="class_uid=6003 | sequence by unmapped.gcp_resource_type [event_id=1] [event_id=2]"
          results={[
            {
              id: 'sq-1',
              timestamp: new Date('2026-12-16T03:00:00Z'),
              source: 'search',
              fields: {
                'unmapped.gcp_resource_type': 'gce_instance',
                step1_time: '2026-12-16T03:00:00Z',
                'step1_unmapped.gcp_severity': 'WARNING',
                'step1_unmapped.gcp_zone': 'us-central1-a',
                sequence_count: 1,
                sequence_duration_seconds: 5,
              },
            },
          ]}
        />
      </QueryClientProvider>,
    );

    // StatsView header & dynamic knownSchemaFields collision preservation
    expect(screen.getByText('count by gcp_resource_type, unmapped.custom_promoted_col')).toBeTruthy();
    expect(screen.getByText('unmapped.custom_promoted_col')).toBeTruthy();

    // TimechartView header hides unmapped. on multi-arg agg field and RFC 6901 by field
    expect(screen.getByText('percentile(latency_ms, 95) by k8s~1app')).toBeTruthy();

    // FunnelView header hides unmapped. on RFC 6901 by field & dropper attribution uses FieldName
    expect(screen.getByText('by k8s~1app')).toBeTruthy();
    fireEvent.click(screen.getByText('Inspect droppers'));
    expect(screen.getByText('gcp_severity')).toBeTruthy();
    expect(screen.queryByText('unmapped.gcp_severity')).toBeNull();

    // SequenceView header, matrix header badge, and captured step detail hide unmapped.
    expect(screen.getByText('by gcp_resource_type')).toBeTruthy();
    expect(screen.getByText(/gcp_severity=WARNING/)).toBeTruthy();
    expect(screen.queryByText(/by unmapped\.gcp_resource_type/)).toBeNull();
  });

  it('normalizes dashboard drilldown filters safely across bare, colliding, UDM, RFC 6901, and crafted template values', () => {
    expect(
      constructFilterQuery([
        { field: 'unmapped.gcp_resource_type', value: 'gce_instance' },
        { field: 'unmapped.status', value: 'INTERNAL_OVERRIDE' },
        { field: 'actor.user.name', value: 'alice@corp.io' },
      ]),
    ).toBe('gcp_resource_type="gce_instance" unmapped.status="INTERNAL_OVERRIDE" actor.user.name="alice@corp.io"');

    // Dynamic knownSchemaFields preserves collision prefix
    expect(
      constructFilterQuery(
        [{ field: 'unmapped.gcp_resource_type', value: 'gce_instance' }],
        { knownSchemaFields: new Set(['gcp_resource_type']) },
      ),
    ).toBe('unmapped.gcp_resource_type="gce_instance"');

    // RFC 6901 escaped slash (~1) and tilde (~0) keys emit bare unquoted field refs;
    // raw non-identifier keys stay prefixed and glued-quoted to block clause injection
    expect(
      constructFilterQuery([{ field: 'unmapped.k8s~1app~0v1', value: 'web' }]),
    ).toBe('k8s~1app~0v1="web"');
    expect(
      constructFilterQuery([{ field: 'unmapped.k8s/app', value: 'web' }]),
    ).toBe('unmapped."k8s/app"="web"');

    // UDM preserves ext.* untouched
    expect(
      constructFilterQuery(
        [{ field: 'ext.custom_tag', value: 'prod' }],
        { isOcsf: false },
      ),
    ).toBe('ext.custom_tag="prod"');

    // Template $field also normalizes bare non-colliding vendor fields
    expect(
      applyDrilldownTemplate('$field="$value"', {
        field: 'unmapped.gcp_resource_type',
        value: 'project',
      }),
    ).toBe('gcp_resource_type="project"');

    // Single-pass template replacement: $field inside $value is NOT re-expanded,
    // and JS replacement tokens ($&, $$) stay literal
    expect(
      applyDrilldownTemplate('$field="$value"', {
        field: 'unmapped.a OR class_uid=1007',
        value: 'prefix $field svc$& a$$b',
      }),
    ).toBe('unmapped."a OR class_uid=1007"="prefix $field svc$& a$$b"');

    const url = buildSearchUrl(
      [{ field: 'unmapped.gcp_resource_type', value: 'gce_instance' }],
      { baseQuery: 'class_uid=6003' },
    );
    expect(decodeURIComponent(url)).toContain('q=class_uid=6003+gcp_resource_type="gce_instance"');

    // RC3 P0-2: constructFilterQuery uses lossless exact equality/inequality
    // (single quotes for `"`, IN/NOT IN for `*`/`?`, anchored regex for mixed quotes/newlines).
    expect(
      constructFilterQuery([
        { field: 'process.cmd_line', value: 'cmd.exe /c "whoami"' },
        { field: 'http_request.url.url_string', value: 'https://e.com/?q=1&x=*' },
        { field: 'actor.user.name', value: '*', operator: '!=' },
      ]),
    ).toBe(
      `process.cmd_line='cmd.exe /c "whoami"' http_request.url.url_string IN ("https://e.com/?q=1&x=*") actor.user.name NOT IN ("*")`,
    );

    const orUrl = buildSearchUrl(
      [{ field: 'class_uid', value: '3002' }],
      { baseQuery: 'actor.user.name="alice" OR user.name="alice"' },
    );
    expect(decodeURIComponent(orUrl)).toContain(
      'q=(actor.user.name="alice"+OR+user.name="alice")+class_uid="3002"',
    );
  });
});
