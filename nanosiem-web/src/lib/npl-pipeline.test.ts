// SPDX-License-Identifier: AGPL-3.0-or-later
/// <reference types="node" />

/**
 * NAN-2209: pipeline splitting and the one-click group-by builder.
 *
 * The emitted shapes here were verified against the live query planner
 * (`/api/search/explain` + execution) before being pinned: bare dotted OCSF
 * paths parse correctly, the quoted form is accepted in the same position, and
 * a `*` prefix is valid where the analyst had no base filters.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  addSearchFilter,
  appendBaseSearchFilter,
  buildGroupByQuery,
  endsWithLineComment,
  getBaseSearch,
  getPipeCommands,
  findFirstPipePosition,
  hasTopLevelOr,
  nplFieldRef,
  nplFilterFieldRef,
  nplSearchFieldRef,
  removeStage,
  setCloudArgs,
  GROUP_BY_ROW_LIMIT,
} from './npl-pipeline.ts';

// ---------------------------------------------------------------------------
// Pipeline splitting
// ---------------------------------------------------------------------------

test('splits on a top-level pipe', () => {
  assert.equal(getBaseSearch('src_ip=1.2.3.4 | stats count by user'), 'src_ip=1.2.3.4');
  assert.equal(getPipeCommands('src_ip=1.2.3.4 | stats count by user'), '| stats count by user');
});

test('a query with no pipeline is all base search', () => {
  assert.equal(getBaseSearch('src_ip=1.2.3.4'), 'src_ip=1.2.3.4');
  assert.equal(getPipeCommands('src_ip=1.2.3.4'), '');
  assert.equal(findFirstPipePosition('src_ip=1.2.3.4'), -1);
});

/**
 * The regression this module exists for. SearchResults previously carried a
 * quote-only splitter, so a pipe INSIDE a regex literal was mistaken for the
 * command separator. That does not error — the planner compiles the truncated
 * `user=/admin` to `lower("user") = '/admin'` (equality on a literal string)
 * instead of the intended alternation, silently dropping the analyst's filter.
 */
test('does not split inside a regex literal', () => {
  const q = 'user=/admin|root/ | stats count by src_ip';
  assert.equal(getBaseSearch(q), 'user=/admin|root/');
  assert.equal(getPipeCommands(q), '| stats count by src_ip');
});

test('does not split inside a quoted string', () => {
  const q = 'message="a | b" | stats count by user';
  assert.equal(getBaseSearch(q), 'message="a | b"');
});

test('handles a negated regex operator', () => {
  const q = 'user!=/svc|sys/ | head 10';
  assert.equal(getBaseSearch(q), 'user!=/svc|sys/');
});

test('a slash that is not a regex delimiter does not swallow the pipeline', () => {
  // No `=`/`!=` immediately before the slash, so it is a plain path character.
  const q = 'file_path="/var/log/auth.log" | stats count by user';
  assert.equal(getBaseSearch(q), 'file_path="/var/log/auth.log"');
});

// ---------------------------------------------------------------------------
// Group-by builder
// ---------------------------------------------------------------------------

test('keeps the base filters and appends the aggregation pipeline', () => {
  assert.equal(
    buildGroupByQuery('source_type=windows_sysmon', 'event_type'),
    `source_type=windows_sysmon | stats count by event_type | sort -count | head ${GROUP_BY_ROW_LIMIT}`
  );
});

test('drops whatever pipeline the analyst already had', () => {
  assert.equal(
    buildGroupByQuery('source_type=windows_sysmon | table user, src_ip | head 5', 'user'),
    `source_type=windows_sysmon | stats count by user | sort -count | head ${GROUP_BY_ROW_LIMIT}`
  );
});

test('preserves a regex filter instead of truncating it', () => {
  assert.equal(
    buildGroupByQuery('user=/admin|root/ | table user', 'src_ip'),
    `user=/admin|root/ | stats count by src_ip | sort -count | head ${GROUP_BY_ROW_LIMIT}`
  );
});

test('an empty or missing query becomes an explicit `*`', () => {
  // nPL needs a search term before the first pipe; a bare leading `|` is not
  // the shape we want to put in front of the analyst.
  const expected = `* | stats count by user | sort -count | head ${GROUP_BY_ROW_LIMIT}`;
  assert.equal(buildGroupByQuery('', 'user'), expected);
  assert.equal(buildGroupByQuery('   ', 'user'), expected);
  assert.equal(buildGroupByQuery(undefined, 'user'), expected);
});

test('a `*` base search is not doubled', () => {
  assert.equal(
    buildGroupByQuery('*', 'user'),
    `* | stats count by user | sort -count | head ${GROUP_BY_ROW_LIMIT}`
  );
});

test('dotted OCSF paths are emitted bare', () => {
  // Verified end-to-end: `| stats count by actor.process.name` returns grouped
  // rows and the planner quotes the column itself in the generated SQL.
  assert.equal(nplFieldRef('src_endpoint.ip'), 'src_endpoint.ip');
  assert.equal(nplFieldRef('actor.process.name'), 'actor.process.name');
  assert.equal(nplFieldRef('ext.custom_key'), 'ext.custom_key');
});

test('field names that are not plain identifiers are quoted', () => {
  // `ext.*` keys come from parsed log data, so they can carry anything.
  assert.equal(nplFieldRef('ext.some key'), '"ext.some key"');
  assert.equal(nplFieldRef('weird-name'), '"weird-name"');
  assert.equal(nplFieldRef('2starts_with_digit'), '"2starts_with_digit"');
});

test('a field name carrying a quote cannot break out of the literal', () => {
  // nPL has no `\\"` escape — the canonical handling is to strip the quote
  // (see nplQuotedBody). The result must stay a single well-formed reference.
  const emitted = buildGroupByQuery('*', 'ext.a" | delete_everything');
  assert.ok(!emitted.includes('a"'), `quote must not survive: ${emitted}`);
  assert.equal(
    emitted,
    `* | stats count by "ext.a | delete_everything" | sort -count | head ${GROUP_BY_ROW_LIMIT}`
  );
});

test('the base search is preserved verbatim, including quoted values', () => {
  assert.equal(
    buildGroupByQuery('src_host="web-01" dest_port=443', 'user'),
    `src_host="web-01" dest_port=443 | stats count by user | sort -count | head ${GROUP_BY_ROW_LIMIT}`
  );
});

test('RFC 6901 ~0/~1 escaped keys remain unquoted in nplFieldRef and nplFilterFieldRef', () => {
  assert.equal(nplFieldRef('labels.app~1kubernetes~1io'), 'labels.app~1kubernetes~1io');
  assert.equal(nplFilterFieldRef('labels.app~1kubernetes~1io'), 'labels.app~1kubernetes~1io');
  assert.equal(nplFilterFieldRef('unmapped.app~0tag'), 'unmapped.app~0tag');
  // Invalid tilde escape (~2) is NOT bare
  assert.equal(nplFilterFieldRef('unmapped.app~2bad'), 'unmapped."app~2bad"');
});

test('nplFilterFieldRef quotes non-identifier unmapped keys as a single glued LHS token', () => {
  assert.equal(
    nplFilterFieldRef('unmapped.foo="x" OR class_uid'),
    'unmapped."foo=\\"x\\" OR class_uid"'
  );
  assert.equal(
    nplFilterFieldRef('unmapped.a\\b="c"'),
    'unmapped."a\\\\b=\\"c\\""'
  );
  assert.equal(
    nplFilterFieldRef('ext.foo="x" OR class_uid'),
    '"ext.foo=x OR class_uid"'
  );
});

// ---------------------------------------------------------------------------
// RC3 P1-3: unified quote/regex/comment/NAN-1157 pipe scanner + top-level OR
// ---------------------------------------------------------------------------

test('does not split inside single-quoted string literals containing pipes or double quotes', () => {
  const q = `process.cmd_line='cmd.exe /c "dir | findstr foo"' | stats count by device.hostname`;
  assert.equal(getBaseSearch(q), `process.cmd_line='cmd.exe /c "dir | findstr foo"'`);
  assert.equal(getPipeCommands(q), '| stats count by device.hostname');
});

test('NAN-1157: trailing backslash in Windows path does not swallow closing quote or pipe', () => {
  const q = 'file.path="C:\\Windows\\System32\\" | stats count by process.name';
  assert.equal(getBaseSearch(q), 'file.path="C:\\Windows\\System32\\"');
  assert.equal(getPipeCommands(q), '| stats count by process.name');
});

test('handles glued unmapped."..." key segments with escaped quotes and pipes', () => {
  const q = 'unmapped."foo\\" | bar"="baz" | head 5';
  assert.equal(getBaseSearch(q), 'unmapped."foo\\" | bar"="baz"');
  assert.equal(getPipeCommands(q), '| head 5');
});

test('does not mistake || logical OR or comments for a pipeline separator', () => {
  assert.equal(getBaseSearch('a=1 || b=2 | stats count'), 'a=1 || b=2');
  assert.equal(getPipeCommands('a=1 || b=2 | stats count'), '| stats count');
  assert.equal(getBaseSearch('a=1 // comment | ignored\n| head 5'), 'a=1 // comment | ignored');
  assert.equal(getPipeCommands('a=1 /* block | ignored */ | head 5'), '| head 5');
});

test('unquoted Unix paths after = do not swallow a subsequent pipe', () => {
  assert.equal(getBaseSearch('uri_path=/admin | stats count'), 'uri_path=/admin');
  assert.equal(getPipeCommands('uri_path=/admin | stats count'), '| stats count');
  assert.equal(getBaseSearch('file.path=/var/log/auth.log | head 10'), 'file.path=/var/log/auth.log');
  assert.equal(getPipeCommands('file.path=/var/log/auth.log | head 10'), '| head 10');
});

test('hasTopLevelOr and appendBaseSearchFilter wrap top-level OR without double-wrapping', () => {
  assert.equal(hasTopLevelOr('actor.user.name="alice" OR user.name="alice"'), true);
  assert.equal(hasTopLevelOr('a=1 || b=2'), true);
  assert.equal(hasTopLevelOr('(actor.user.name="alice" OR user.name="alice")'), false);
  assert.equal(hasTopLevelOr('message="foo OR bar"'), false);
  assert.equal(hasTopLevelOr("message='foo OR bar'"), false);
  assert.equal(hasTopLevelOr('message=/foo OR bar/'), false);

  assert.equal(
    appendBaseSearchFilter('actor.user.name="alice" OR user.name="alice"', 'class_uid="3002"'),
    '(actor.user.name="alice" OR user.name="alice") class_uid="3002"',
  );
  assert.equal(
    appendBaseSearchFilter('(actor.user.name="alice" OR user.name="alice")', 'class_uid="3002"'),
    '(actor.user.name="alice" OR user.name="alice") class_uid="3002"',
  );
  assert.equal(
    appendBaseSearchFilter('class_uid=3002', 'status_id="2"'),
    'class_uid=3002 status_id="2"',
  );
});

test('trailing // line comments never swallow appended filters, closing parens, or pipes', () => {
  assert.equal(endsWithLineComment('a=1 // note'), true);
  assert.equal(endsWithLineComment('a=1 // note\nb=2'), false);
  assert.equal(endsWithLineComment('url="https://example.com"'), false);
  assert.equal(endsWithLineComment('a=1 /* block // inside */'), false);

  // Without OR: newline terminates the trailing comment before the clicked filter
  const qNoOr = 'a=1 // note\n| stats count';
  const baseNoOr = getBaseSearch(qNoOr);
  const pipeNoOr = getPipeCommands(qNoOr);
  const combinedNoOr = `${appendBaseSearchFilter(baseNoOr, 'user.name="x"')} ${pipeNoOr}`;
  assert.equal(combinedNoOr, 'a=1 // note\nuser.name="x" | stats count');

  // With OR: newline terminates the comment BEFORE the closing paren so `)` is not commented out
  assert.equal(
    appendBaseSearchFilter('a=1 OR b=2 // note', 'user.name="x"'),
    '(a=1 OR b=2 // note\n) user.name="x"',
  );

  // buildGroupByQuery also separates a trailing // comment from `| stats`
  assert.equal(
    buildGroupByQuery('a=1 // note', 'user.name'),
    `a=1 // note\n| stats count by user.name | sort -count | head ${GROUP_BY_ROW_LIMIT}`,
  );
});

test('does not split on pipes inside [...] subsearches', () => {
  const q = 'src_endpoint.ip IN [class_uid=4001 | table dst_endpoint.ip] | stats count by user.name';
  assert.equal(getBaseSearch(q), 'src_endpoint.ip IN [class_uid=4001 | table dst_endpoint.ip]');
  assert.equal(getPipeCommands(q), '| stats count by user.name');

  const nested = 'a IN [b IN [c=1 | fields x] | table y] | head 10';
  assert.equal(getBaseSearch(nested), 'a IN [b IN [c=1 | fields x] | table y]');
  assert.equal(getPipeCommands(nested), '| head 10');

  // Bracket inside a quoted string or regex character class does not unbalance bracketDepth.
  const regexClass = 'msg=/[a-z|0-9]+/ | stats count';
  assert.equal(getBaseSearch(regexClass), 'msg=/[a-z|0-9]+/');
  assert.equal(getPipeCommands(regexClass), '| stats count');
});

// NAN-6321: principals come from log data, and a `|` inside a quoted argument is
// not a stage boundary.
const HOSTILE_PRINCIPAL = 'a | delete x" | head 1';

test('setCloudArgs replaces a quoted principal whole, even when it holds a pipe', () => {
  const first = setCloudArgs('* | cloud by=service | head 5', { principal: HOSTILE_PRINCIPAL })!;
  assert.equal(first, `* | cloud by=service principal='${HOSTILE_PRINCIPAL}' | head 5`);
  assert.equal(setCloudArgs(first, { principal: 'bob' }), '* | cloud by=service principal=bob | head 5');
  assert.equal(
    setCloudArgs(first, { account: '1$&2' }),
    `* | cloud by=service principal='${HOSTILE_PRINCIPAL}' account="1$&2" | head 5`,
  );
  // A backslash does not escape the closing quote.
  assert.equal(
    setCloudArgs('* | cloud principal="C:\\" by=region', { principal: 'bob' }),
    '* | cloud principal=bob by=region',
  );
  assert.equal(setCloudArgs('user="x | cloud" | head 1', { principal: 'bob' }), null);
  assert.equal(setCloudArgs(undefined, { principal: 'bob' }), null);
});

test('removeStage drops the whole stage and nothing else', () => {
  assert.equal(removeStage(`a=1 | cloud principal='${HOSTILE_PRINCIPAL}'`, 'cloud'), 'a=1');
  assert.equal(removeStage('a=1 | cloud principal="x | y" | head 5', 'cloud'), 'a=1 | head 5');
  assert.equal(removeStage('a="p | cloud q" | head 5', 'cloud'), 'a="p | cloud q" | head 5');
  assert.equal(removeStage('| cloud', 'cloud'), '');
});

test('a stage after a line comment is removed without hiding what follows (NAN-6321)', () => {
  assert.equal(removeStage('a=1 // note\n| cloud | head 5', 'cloud'), 'a=1 // note\n| head 5');
  assert.equal(removeStage('a=1 // note\n| cloud', 'cloud'), 'a=1 // note');
  assert.equal(setCloudArgs('* | cloud by=service // n\n| head 5', { principal: 'bob' }), '* | cloud by=service principal=bob | head 5');
});

test('nplSearchFieldRef refuses a name that a search reads as fixed text (NAN-6321)', () => {
  assert.equal(nplSearchFieldRef('user.name'), 'user.name');
  assert.equal(nplSearchFieldRef('unmapped.User Agent'), 'unmapped."User Agent"');
  for (const field of ['p95 latency', 'count(*)', 'a=1 | head 1', 'NOT', '']) assert.equal(nplSearchFieldRef(field), null, field);
});

test('addSearchFilter puts the clause before the first real pipe', () => {
  assert.equal(addSearchFilter('a="x|y" | head 5', 'b=1'), 'a="x|y" b=1 | head 5');
  assert.equal(addSearchFilter('a=1 OR b=2 | head 5', 'c=3'), '(a=1 OR b=2) c=3 | head 5');
  assert.equal(addSearchFilter('* | head 5', 'c=3'), 'c=3 | head 5');
  assert.equal(addSearchFilter('', 'c=3'), 'c=3');
  assert.equal(addSearchFilter('a=1 // note\n| head 5', 'c=3 // n'), 'a=1 // note\nc=3 // n\n| head 5');
});
