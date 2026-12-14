import { describe, expect, it } from 'vitest';
import { matchSearchUrl } from './search-window';
import { buildMatchView } from './helpers';
import { entityFilterClause, groupFields, isUnresolvedEntity, ruleMatchSearchQuery as pivot } from './search-query';
import { parseNplFlow } from '@/lib/npl-flow-parser';
const entity = { raw: 'iad2-jobs', type: 'user' };
const prefix = 'metadata.log_source=ops_shared_apps | eval failed=if(status="error",1,0) | where failed=1';
const query = `${prefix} | stats count, sum(failed) as failures by metadata.product.name, metadata.tenant_uid | where failures>2 | risk score=50 | table metadata.product.name`;
describe('rule-aware pivot', () => {
  it('retains the ops filter pipeline and all group values instead of the guessed user', () => {
    expect(pivot(query, [{ 'metadata.product.name': 'iad2-jobs', 'metadata.tenant_uid': 'ops' }], entity))
      .toBe(`${prefix} | where (metadata.product.name="iad2-jobs" AND metadata.tenant_uid="ops")`);
  });
  it('carries the exact group query and contributing event window into the Matches URL', () => {
    const view = buildMatchView({ id: 'm', detected_at: '2026-10-17T12:30:00Z', severity: 'high', status: 'open', event_count: 1,
      events: [{ 'metadata.product.name': 'iad2-jobs', 'metadata.tenant_uid': 'ops', first_seen: '2026-10-17T12:00:00Z', last_seen: '2026-10-17T12:20:00Z' }] });
    const url = new URL(matchSearchUrl(pivot(query, view.events, view.entity), view, 15), 'https://nano.example');
    expect(new URLSearchParams(url.hash.slice(1)).get('q')).toBe(`${prefix} | where (metadata.product.name="iad2-jobs" AND metadata.tenant_uid="ops")`);
    expect(new URLSearchParams(url.hash.slice(1)).get('start')).toBe('2026-10-17T11:45:00.000Z');
    expect(new URLSearchParams(url.hash.slice(1)).get('end')).toBe('2026-10-17T12:21:00.000Z');
  });
  it('retains non-aggregate transforms and OCSF entity filtering', () => {
    expect(pivot('* | eval x=1 | where x=1', [], { raw: 'alice', type: 'user' }))
      .toBe('* | eval x=1 | where x=1 | where (actor.user.name="alice" OR actor.user.email_addr="alice" OR actor.user.uid="alice" OR user.name="alice" OR user.email_addr="alice" OR user.uid="alice")');
  });
  it('uses nested OCSF grouping fields', () => {
    expect(pivot('* | stats count by actor.user.uid', [{ actor: { user: { uid: 'alice' } } }], entity))
      .toBe('(*) ((actor.user.uid="alice"))');
  });
  it('keeps multi-row tuples paired and retains numeric/boolean values', () => {
    expect(pivot('* | stats count by product, code, allowed', [{ product: 'a', code: 0, allowed: false }, { product: 'b', code: 1, allowed: true }], entity))
      .toBe('(*) ((product="a" AND code=0 AND allowed=false) OR (product="b" AND code=1 AND allowed=true))');
  });
  it('does not guess an entity if grouped columns were not captured', () => {
    expect(pivot(query, [{ 'metadata.product.name': 'iad2-jobs' }], entity)).toBe(prefix);
  });
  it.each(['stats', 'eventstats', 'streamstats', 'timechart', 'chart'])('stops before %s', command => {
    expect(pivot(`* | eval x=1 | ${command} count by x | where count>10`, [{ x: 1 }], entity))
      .toBe('* | eval x=1 | where (x=1)');
  });
  it('preserves literal/regex pipes and ignores by inside aggregate functions', () => {
    expect(pivot('name=/a|b/ | eval s="x|y" | stats count(eval(s=" by ")) by product', [{ product: 'x|y' }], entity))
      .toBe('name=/a|b/ | eval s="x|y" | where (product="x|y")');
  });
  it('preserves source OR precedence and safely quotes group values', () => {
    expect(pivot('source=a OR source=b | stats count by product', [{ product: 'a" | stats count' }], entity))
      .toBe('(source=a OR source=b) ((product="a | stats count"))');
  });
  it('keeps the legacy schema heuristic for ungrouped rules', () => {
    expect(pivot('source=a', [], { raw: 'alice', type: 'user' }, false)).toBe('(source=a) (user="alice")');
  });
  it.each(['top', 'rare'])('stops before %s and reads its listed fields', command => {
    expect(pivot(`* | eval x=1 | ${command} limit=5 x | where count>10`, [{ x: 1, count: 20 }], entity))
      .toBe('* | eval x=1 | where (x=1)');
  });
});

describe('pivot entity guards and OCSF identities', () => {
  it('never searches the unresolved "unknown" placeholder', () => {
    const unknown = { id: 'unknown', label: 'unknown', type: 'other' };
    expect(isUnresolvedEntity(unknown)).toBe(true);
    expect(isUnresolvedEntity({ raw: 'Unknown', type: 'other' })).toBe(true);
    expect(isUnresolvedEntity({ raw: 'unknown', type: 'user' })).toBe(false);
    expect(entityFilterClause(unknown)).toBeNull();
    expect(pivot('source=a | eval x=1', [], unknown)).toBe('source=a | eval x=1');
    expect(pivot('source=a', [], { raw: 'unknown', type: 'other' })).toBe('source=a');
  });
  it('matches an OCSF ARN on uid or name, and the legacy schema on user_identity.arn', () => {
    const arn = 'arn:aws:iam::123456789012:user/alice';
    expect(entityFilterClause({ raw: arn, type: 'role' }))
      .toBe(`(actor.user.uid="${arn}" OR actor.user.name="${arn}")`);
    expect(entityFilterClause({ raw: arn, type: 'user' }, false)).toBe(`user_identity.arn="${arn}"`);
  });
  it('includes email_addr and uid for OCSF users', () => {
    const clause = entityFilterClause({ raw: 'dev@example.org', type: 'user' })!;
    for (const col of ['actor.user.name', 'actor.user.email_addr', 'actor.user.uid', 'user.name', 'user.email_addr', 'user.uid']) {
      expect(clause).toContain(`${col}="dev@example.org"`);
    }
  });
});

describe('pivot dataset and trailing stages', () => {
  it('keeps a non-logs rule dataset on the pivot and on the URL', () => {
    expect(pivot('entity_type="user" | where score_24h>50', [], { raw: 'alice', type: 'user' }, true, 'risk'))
      .toMatch(/^dataset=risk entity_type="user" \| where score_24h>50 \| where \(actor\.user\.name="alice"/);
    expect(pivot('* | stats count by x', [{ x: 'a' }], null, true, 'logs')).toBe('(*) ((x="a"))');
    expect(pivot('dataset=spans service.name="api" | stats count by x', [{ x: 'a' }], null)).toBe('dataset=spans (service.name="api") ((x="a"))');
    const url = new URL(matchSearchUrl('* | head 5', null, undefined, 'metrics'), 'https://nano.example');
    expect(new URLSearchParams(url.hash.slice(1)).get('q')).toBe('dataset=metrics * | head 5');
    const logs = new URL(matchSearchUrl('* | head 5', null, undefined, 'logs'), 'https://nano.example');
    expect(new URLSearchParams(logs.hash.slice(1)).get('q')).toBe('* | head 5');
  });
  it.each(['table actor.user.name', 'fields a, b', 'sort -time', 'head 10', 'tail 5', 'risk score=50'])(
    'drops a trailing `%s` before appending the entity filter',
    (stage) => {
      expect(pivot(`src=a | eval x=1 | ${stage}`, [], { raw: '10.0.0.1', type: 'ip' }))
        .toBe('src=a | eval x=1 | where (src_endpoint.ip="10.0.0.1" OR dst_endpoint.ip="10.0.0.1")');
    },
  );
  it('drops a run of trailing output stages and wraps a bare source', () => {
    expect(pivot('src=a | table x | head 3', [], { raw: 'h1', type: 'host' }))
      .toBe('(src=a) ((device.hostname="h1" OR src_endpoint.hostname="h1" OR dst_endpoint.hostname="h1"))');
  });
});

describe('groupFields', () => {
  const stage = (q: string) => parseNplFlow(`* | ${q}`).stages[1];
  it('ignores span= and other options after by', () => {
    const s = stage('stats count by actor.user.name span=5m');
    expect(groupFields(s.rawText, s.command)).toEqual(['actor.user.name']);
    const t = stage('timechart span=1h count by severity');
    expect(groupFields(t.rawText, t.command)).toEqual(['severity']);
  });
  it('reads top / rare field lists and their by fields', () => {
    const s = stage('top limit=10 process.name by device.hostname');
    expect(groupFields(s.rawText, s.command)).toEqual(['process.name', 'device.hostname']);
    const r = stage('rare user.name');
    expect(groupFields(r.rawText, r.command)).toEqual(['user.name']);
  });
  it('a stats without by has no group fields', () => {
    const s = stage('stats count');
    expect(groupFields(s.rawText, s.command)).toEqual([]);
  });
});

describe('unquoted URLs survive the pivot', () => {
  it('keeps // inside an unquoted URL and the pipeline after it', () => {
    expect(pivot('http_request.url.url_string=https://evil.example/x | stats count by src_endpoint.ip', [{ 'src_endpoint.ip': '1.2.3.4' }], null))
      .toBe('(http_request.url.url_string=https://evil.example/x) ((src_endpoint.ip="1.2.3.4"))');
  });
  it('still strips a real // comment', () => {
    expect(pivot('src=a // note\n| eval x=1', [], null)).toBe('src=a | eval x=1');
  });
});
