// @vitest-environment jsdom

// SPDX-License-Identifier: AGPL-3.0-or-later

// Regression tests for vendor `unmapped` rendering in EventViewer (shared by
// Alerts `/alerts/:id` and Detection Matches `/matches`):
// - Multi-element object arrays inside `unmapped` group without `[0]`/`[1]`
//   indices so non-colliding fields strip `unmapped.` and show `raw` badges.
// - Empty `unmapped: "{}"` / `"[]"` / `{}` containers are omitted completely.
// - Top-level OCSF raw `event` objects / JSON strings unwrap at root with
//   promoted top-level keys winning, so `event.unmapped.*` becomes `unmapped.*`.
// - Non-vendor multi-element object arrays (`enrichments`) preserve `[i]` indexing.

import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { EventViewer } from './EventViewer';
import { MAX_FLATTENED_LEAVES, MAX_JSON_PARSE_CHARS } from '@/lib/vendor-fields';

const schemaState = vi.hoisted(() => ({ profile: 'ocsf' as 'ocsf' | 'udm' }));

vi.mock('@/hooks/useSchemaFieldMap', async () => {
  const { schemaFieldMap } = await import('@/lib/schema-fields');
  return {
    useSchemaFieldMap: () => ({
      ...schemaFieldMap(schemaState.profile),
      ready: true,
      unresolved: false,
      error: false,
      unresolvedReason: null,
      retry: () => {},
      guard: <A extends unknown[]>(fn: (...a: A) => void) => fn,
    }),
  };
});

vi.mock('@/hooks/use-toast', () => ({ useToast: () => ({ toast: vi.fn() }) }));

function renderViewer(
  events: Record<string, unknown>[],
  extra: Partial<React.ComponentProps<typeof EventViewer>> = {},
) {
  return render(
    <EventViewer
      events={events}
      matchDetectedAt={new Date('2026-12-16T23:00:00Z')}
      hoveredId={null}
      onHover={() => {}}
      {...extra}
    />,
  );
}

describe('EventViewer unmapped vendor field handling', () => {
  afterEach(() => {
    cleanup();
    schemaState.profile = 'ocsf';
    vi.restoreAllMocks();
  });

  it('groups multi-element GCP authorization_info arrays cleanly without [0]/[1] brackets or unmapped. leaks', () => {
    const authInfo = [
      {
        granted: true,
        permission: 'compute.firewalls.delete',
        permissionType: 'ADMIN_WRITE',
        resource: 'projects/prod-net/global/firewalls/allow-ssh',
        resourceAttributes: {
          name: 'projects/prod-net/global/firewalls/allow-ssh',
          service: 'compute',
          type: 'compute.firewalls',
        },
      },
      {
        granted: true,
        permission: 'compute.networks.updatePolicy',
        permissionType: 'ADMIN_WRITE',
        resource: 'projects/prod-net/global/networks/default',
        resourceAttributes: {
          name: 'projects/prod-net/global/networks/default',
          service: 'compute',
          type: 'compute.networks',
        },
      },
    ];

    const unmappedNative = {
      authorization_info: JSON.stringify(authInfo),
      request_details: {
        '@type': 'type.googleapis.com/compute.firewalls.delete',
      },
      response_details: {
        '@type': 'type.googleapis.com/operation',
        operationType: 'delete',
      },
      resource: {
        labels: {
          forwarding_rule_name: 'edge-lb-fwd',
        },
      },
      trace: 'projects/prod-net/traces/abc123',
      origin_source_types: ['gcp_audit'],
    };

    // Test both object-form `unmapped` (with JSON-string authorization_info) and
    // fully JSON-encoded `unmapped` string.
    for (const unmapped of [unmappedNative, JSON.stringify({ ...unmappedNative, authorization_info: authInfo })]) {
      cleanup();
      const { container } = renderViewer([
        {
          id: 'alert_3awpye22tx9gvs8cjmgccc0sa9',
          time: 1797461000000,
          'api.operation': 'v1.compute.firewalls.delete',
          'actor.user.email_addr': 'ops@example.com',
          unmapped,
        },
      ]);

      const grid = container.querySelector('.grid') as HTMLElement;
      expect(grid).toBeTruthy();
      const g = within(grid);

      // Zero [0]/[1] array index brackets and zero leaked unmapped.authorization_info* keys.
      expect(grid.textContent).not.toMatch(/authorization_info\[\d+\]/);
      expect(grid.textContent).not.toContain('unmapped.authorization_info');

      // Non-colliding authorization_info leaves render bare with grouped values and raw badges.
      expect(g.getByText('authorization_info.permission:')).toBeTruthy();
      expect(g.getByText('compute.firewalls.delete, compute.networks.updatePolicy')).toBeTruthy();
      expect(g.getByText('authorization_info.granted:')).toBeTruthy();
      expect(g.getByText('true, true')).toBeTruthy();
      expect(g.getByText('authorization_info.permissionType:')).toBeTruthy();
      expect(g.getByText('ADMIN_WRITE, ADMIN_WRITE')).toBeTruthy();
      expect(g.getByText('authorization_info.resource:')).toBeTruthy();
      expect(g.getByText('authorization_info.resourceAttributes.name:')).toBeTruthy();
      expect(
        g.getAllByText(
          'projects/prod-net/global/firewalls/allow-ssh, projects/prod-net/global/networks/default',
        ),
      ).toHaveLength(2);
      expect(g.getByText('authorization_info.resourceAttributes.service:')).toBeTruthy();
      expect(g.getByText('authorization_info.resourceAttributes.type:')).toBeTruthy();
      expect(g.getByText('response_details.operationType:')).toBeTruthy();

      // Special-character @type keys keep unmapped. prefix and carry accurate special-char tooltip.
      const reqTypeLabel = g.getByText('unmapped.request_details.@type:');
      expect(reqTypeLabel.getAttribute('title')).toContain('contains special characters');
      expect(reqTypeLabel.getAttribute('title')).toContain('unmapped."request_details.@type"');
      expect(reqTypeLabel.getAttribute('title')).not.toContain('collides with a standard OCSF field');

      const respTypeLabel = g.getByText('unmapped.response_details.@type:');
      expect(respTypeLabel.getAttribute('title')).toContain('unmapped."response_details.@type"');

      // Genuine OCSF root collisions keep explicit unmapped. prefix with collision tooltip.
      const fwdLabel = g.getByText('unmapped.resource.labels.forwarding_rule_name:');
      expect(fwdLabel.getAttribute('title')).toContain('collides with a standard OCSF field');
      const traceLabel = g.getByText('unmapped.trace:');
      expect(traceLabel.getAttribute('title')).toContain('collides with a standard OCSF field');

      // Internal bookkeeping key stays hidden from grid (still in Raw JSON once opened).
      expect(g.queryByText(/origin_source_types/)).toBeNull();
      expect(container.querySelector('pre')).toBeNull();
      fireEvent.click(screen.getByText('Raw JSON'));
      const rawJson = container.querySelector('pre')?.textContent ?? '';
      expect(rawJson).toContain('origin_source_types');
    }
  });

  it('omits empty unmapped: "{}" and empty JSON container strings while preserving raw message text', () => {
    const { container } = renderViewer([
      {
        id: 'ev_empty_unmapped',
        time: 1797461000000,
        'actor.user.name': 'alice',
        unmapped: '{}',
        ext: '[]',
        metadata: '{}',
        message: '{}',
      },
    ]);

    const previewRow = container.querySelector('button') as HTMLElement;
    expect(previewRow.textContent).not.toContain('unmapped');
    expect(previewRow.textContent).not.toContain('ext:');

    const grid = container.querySelector('.grid') as HTMLElement;
    const g = within(grid);
    expect(g.queryByText(/^unmapped:?$/)).toBeNull();
    expect(g.queryByText(/^ext:?$/)).toBeNull();
    expect(g.queryByText(/^metadata:?$/)).toBeNull();
    // Raw message text is preserved even if literally "{}".
    expect(g.getByText('message:')).toBeTruthy();
  });

  it('unwraps top-level OCSF event JSON strings and objects at root so nested unmapped strips cleanly', () => {
    const nestedEventObj = {
      actor: { user: { name: 'nested_shadow', uid: 'u-42' } },
      class_name: 'API Activity',
      unmapped: {
        custom_key: 'custom-val',
        authorization_info: [
          { permission: 'iam.roles.get' },
          { permission: 'iam.roles.update' },
        ],
      },
    };

    for (const rawEvent of [JSON.stringify(nestedEventObj), nestedEventObj]) {
      cleanup();
      const { container } = renderViewer([
        {
          id: 'ev_wrapped',
          time: 1797461000000,
          'actor.user.name': 'promoted_alice',
          unmapped: '{}',
          event: rawEvent,
        },
      ]);

      const grid = container.querySelector('.grid') as HTMLElement;
      const g = within(grid);

      // Promoted top-level key wins over nested event duplicate.
      expect(g.getByText('actor.user.name:')).toBeTruthy();
      expect(g.getByText('promoted_alice')).toBeTruthy();
      expect(g.queryByText('nested_shadow')).toBeNull();

      // Non-duplicated nested OCSF fields and unwrapped unmapped fields surface cleanly.
      expect(g.getByText('actor.user.uid:')).toBeTruthy();
      expect(g.getByText('u-42')).toBeTruthy();
      expect(g.getByText('class_name:')).toBeTruthy();
      expect(g.getByText('custom_key:')).toBeTruthy();
      expect(g.getByText('custom-val')).toBeTruthy();
      expect(g.getByText('authorization_info.permission:')).toBeTruthy();
      expect(g.getByText('iam.roles.get, iam.roles.update')).toBeTruthy();

      // Never emits `event.unmapped.*`.
      expect(grid.textContent).not.toContain('event.unmapped');
    }
  });

  it('preserves indexed flattening for non-unmapped multi-element enrichments arrays', () => {
    const { container } = renderViewer([
      {
        id: 'ev_multi_enrich',
        time: 1797461000000,
        enrichments: [
          { name: 'ioc_1', provider: 'threatfox' },
          { name: 'ioc_2', provider: 'abusech' },
        ],
      },
    ]);

    const grid = container.querySelector('.grid') as HTMLElement;
    const g = within(grid);
    expect(g.getByText('enrichments[0].provider:')).toBeTruthy();
    expect(g.getByText('threatfox')).toBeTruthy();
    expect(g.getByText('enrichments[1].provider:')).toBeTruthy();
    expect(g.getByText('abusech')).toBeTruthy();
  });

  it('preserves UDM event and ext semantics when schema profile is UDM', () => {
    schemaState.profile = 'udm';
    const { container } = renderViewer([
      {
        id: 'ev_udm',
        time: 1797461000000,
        event: { nested_code: '4624' },
        ext: {
          items: [{ tag: 'alpha' }, { tag: 'beta' }],
        },
      },
    ]);

    const grid = container.querySelector('.grid') as HTMLElement;
    const g = within(grid);
    // UDM must NOT unwrap top-level `event`.
    expect(g.getByText('event.nested_code:')).toBeTruthy();
    expect(g.queryByText('nested_code:')).toBeNull();
    // UDM keeps indexed `ext.items[0].tag` / `ext.items[1].tag` with `ext.` prefix.
    expect(g.getByText('ext.items[0].tag:')).toBeTruthy();
    expect(g.getByText('ext.items[1].tag:')).toBeTruthy();
  });

  it('does not unwrap top-level event on aggregate rows', () => {
    const { container } = renderViewer(
      [
        {
          _match_kind: 'aggregate',
          count: 5,
          event: { summary_code: 'denied' },
        },
      ],
      { isAggregate: true },
    );

    const grid = container.querySelector('.grid') as HTMLElement;
    const g = within(grid);
    expect(g.getByText('event.summary_code:')).toBeTruthy();
    expect(g.queryByText('summary_code:')).toBeNull();
  });

  it('canonically deduplicates OCSF ext.foo against unmapped.foo and lets flat keys beat container blobs', () => {
    const { container } = renderViewer([
      {
        id: 'ev_dedupe',
        time: 1797461000000,
        ext: { shared_key: 'from_ext_container', only_ext: 'ext_val' },
        unmapped: { shared_key: 'from_unmapped_container', flat_wins: 'from_container' },
        'unmapped.flat_wins': 'from_flat_key',
      },
    ]);

    const grid = container.querySelector('.grid') as HTMLElement;
    const g = within(grid);
    // Flat key wins over deferred container.
    expect(g.getAllByText('flat_wins:')).toHaveLength(1);
    expect(g.getByText('from_flat_key')).toBeTruthy();
    expect(g.queryByText('from_container')).toBeNull();
    // Canonical `unmapped` container wins over legacy OCSF `ext` container and renders once.
    expect(g.getAllByText('shared_key:')).toHaveLength(1);
    expect(g.getByText('from_unmapped_container')).toBeTruthy();
    expect(g.queryByText('from_ext_container')).toBeNull();
    expect(g.getByText('only_ext:')).toBeTruthy();
  });

  it('bounds oversized JSON strings and very wide unmapped objects safely', () => {
    const hugeJson = `{"k":"${'a'.repeat(MAX_JSON_PARSE_CHARS + 16)}"}`;
    const wideUnmapped: Record<string, string> = {};
    for (let i = 0; i < MAX_FLATTENED_LEAVES + 150; i++) {
      wideUnmapped[`field_${i}`] = `val_${i}`;
    }

    const { container } = renderViewer([
      {
        id: 'ev_bounded',
        time: 1797461000000,
        huge_payload: hugeJson,
        unmapped: wideUnmapped,
      },
    ]);

    const grid = container.querySelector('.grid') as HTMLElement;
    const rows = grid.querySelectorAll(':scope > div');
    // Oversized JSON string is not parsed into `huge_payload.k`, and total leaves stay capped.
    expect(within(grid).queryByText('huge_payload.k:')).toBeNull();
    expect(within(grid).getByText('huge_payload:')).toBeTruthy();
    expect(rows.length).toBeLessThanOrEqual(MAX_FLATTENED_LEAVES);
  });
});
