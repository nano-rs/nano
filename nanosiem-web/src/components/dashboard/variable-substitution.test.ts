// SPDX-License-Identifier: AGPL-3.0-or-later

import { describe, expect, it } from 'vitest';
import {
  escapeSqlVariableValue,
  extractReferencedVariables,
  substituteSqlVariables,
  substituteVariables,
} from './variable-substitution';

describe('substituteVariables (nPL piped mode)', () => {
  it('substitutes unquoted equality clauses with nPL quoting and escaping', () => {
    expect(
      substituteVariables(
        'class_uid=3002 user.name=$u | stats count() by device.hostname',
        { u: 'alice' },
        ['u'],
      ),
    ).toBe('class_uid=3002 user.name="alice" | stats count() by device.hostname');

    // Backslashes doubled for round-trip UNC paths; double quotes & newlines stripped (DSH4/NAN-2184)
    expect(
      substituteVariables(
        'file.path=$p',
        { p: '\\\\fileserver\\share\\a"b\n| head 1' },
        ['p'],
      ),
    ).toBe('file.path="\\\\\\\\fileserver\\\\share\\\\ab| head 1"');
  });

  it('reduces empty ("") and wildcard ("*") values safely across boolean expressions', () => {
    for (const anyVal of ['', '*', '  ', ' * ']) {
      // OR group -> *
      expect(
        substituteVariables('(user.name=$u OR actor.user.name=$u)', { u: anyVal }, ['u']),
      ).toBe('*');

      // OR group before pipe -> * | stats ...
      expect(
        substituteVariables(
          '(user.name=$u OR actor.user.name=$u) | stats count() by class_name',
          { u: anyVal },
          ['u'],
        ),
      ).toBe('* | stats count() by class_name');

      // Explicit AND -> drops empty branch cleanly
      expect(
        substituteVariables('class_uid=3002 AND user.name=$u', { u: anyVal }, ['u']),
      ).toBe('class_uid=3002');

      // Explicit AND with grouped OR
      expect(
        substituteVariables(
          'class_uid=3002 AND (user.name=$u OR actor.user.name=$u) | stats count()',
          { u: anyVal },
          ['u'],
        ),
      ).toBe('class_uid=3002 | stats count()');

      // Implicit whitespace AND
      expect(
        substituteVariables('class_uid=3002 user.name=$u', { u: anyVal }, ['u']),
      ).toBe('class_uid=3002');

      // Piped `| where` whose entire condition becomes empty -> stage removed cleanly
      expect(
        substituteVariables('class_uid=3002 | where user.name=$u', { u: anyVal }, ['u']),
      ).toBe('class_uid=3002');

      expect(
        substituteVariables(
          'class_uid=3002 | where user.name=$u | stats count()',
          { u: anyVal },
          ['u'],
        ),
      ).toBe('class_uid=3002 | stats count()');

      // Piped `| where` with sibling condition -> keeps sibling condition
      expect(
        substituteVariables(
          'class_uid=3002 | where status_id=2 AND user.name=$u | stats count()',
          { u: anyVal },
          ['u'],
        ),
      ).toBe('class_uid=3002 | where status_id=2 | stats count()');

      // NOT clause with empty variable drops the exclusion instead of inverting to FALSE
      expect(
        substituteVariables('class_uid=3002 NOT user.name=$u', { u: anyVal }, ['u']),
      ).toBe('class_uid=3002');

      expect(
        substituteVariables('class_uid=3002 AND NOT user.name=$u', { u: anyVal }, ['u']),
      ).toBe('class_uid=3002');

      expect(
        substituteVariables('NOT user.name=$u | stats count()', { u: anyVal }, ['u']),
      ).toBe('* | stats count()');
    }
  });

  it('preserves prefix wildcards like "admin*" as concrete filters', () => {
    expect(
      substituteVariables(
        '(user.name=$u OR actor.user.name=$u) | stats count()',
        { u: 'admin*' },
        ['u'],
      ),
    ).toBe('(user.name="admin*" OR actor.user.name="admin*") | stats count()');
  });

  it('handles legacy pivt quoted "$var" and "$var"="*" patterns safely for declared variables', () => {
    const legacy =
      'metadata.log_source=windows_security | where user.name="$user" OR actor.user.name="$user" OR "$user"="*" | stats count() by activity_name';

    // Concrete value filters strictly to alice ("alice"="*" evaluates FALSE in nPL)
    expect(substituteVariables(legacy, { user: 'alice' }, ['user'])).toBe(
      'metadata.log_source=windows_security | where user.name="alice" OR actor.user.name="alice" OR "alice"="*" | stats count() by activity_name',
    );

    // Empty or "*" Any value collapses the entire legacy where clause cleanly
    expect(substituteVariables(legacy, { user: '' }, ['user'])).toBe(
      'metadata.log_source=windows_security | stats count() by activity_name',
    );
    expect(substituteVariables(legacy, { user: '*' }, ['user'])).toBe(
      'metadata.log_source=windows_security | stats count() by activity_name',
    );

    // Injection attempt inside quoted "$user" cannot break out of quotes
    expect(
      substituteVariables(legacy, { user: 'alice" OR class_uid=1007 | head 1' }, ['user']),
    ).toBe(
      'metadata.log_source=windows_security | where user.name="alice OR class_uid=1007 | head 1" OR actor.user.name="alice OR class_uid=1007 | head 1" OR "alice OR class_uid=1007 | head 1"="*" | stats count() by activity_name',
    );
  });

  it('never touches hunting literals or undefined $tokens inside quotes (DSH3)', () => {
    const q = 'file.path="$RECYCLE.BIN" process.cmd_line="$PSHome" message="*$user*" other=$unknown user.name=$user';
    expect(substituteVariables(q, { user: 'alice' }, ['user'])).toBe(
      'file.path="$RECYCLE.BIN" process.cmd_line="$PSHome" message="*$user*" other=$unknown user.name="alice"',
    );
  });

  it('preserves spacing inside quoted literals while collapsing outside (DSH20)', () => {
    expect(
      substituteVariables(
        'message="two  spaces"   AND   user.name=$u',
        { u: '' },
        ['u'],
      ),
    ).toBe('message="two  spaces"');
  });

  it('preserves regex literals containing pipes and arithmetic expressions', () => {
    expect(
      substituteVariables(
        'user.name=/admin|root/ AND src_endpoint.ip=$ip | where (last_seen - first_seen) >= 300 AND status_id=$st | stats count()',
        { ip: '', st: '' },
        ['ip', 'st'],
      ),
    ).toBe('user.name=/admin|root/ | where (last_seen - first_seen) >= 300 | stats count()');

    // Division `a / b` is not confused with a regex literal
    expect(
      substituteVariables(
        'class_uid=4001 | where bytes_out / bytes_in > 2 AND src_endpoint.ip=$ip',
        { ip: '' },
        ['ip'],
      ),
    ).toBe('class_uid=4001 | where bytes_out / bytes_in > 2');
  });

  it('handles IN lists, word comparators, relational operators, and subsearches', () => {
    expect(
      substituteVariables(
        'class_uid IN (3002, 3003) AND user.name=$u',
        { u: '' },
        ['u'],
      ),
    ).toBe('class_uid IN (3002, 3003)');

    expect(
      substituteVariables(
        'class_uid=3002 AND user.name CONTAINS $u',
        { u: '' },
        ['u'],
      ),
    ).toBe('class_uid=3002');

    // Strict numeric allowlist: non-numeric values are safely quoted instead of stripped
    expect(
      substituteVariables(
        'class_uid=3002 | where count > $min AND score >= $neg',
        { min: '10', neg: '-3.5' },
        ['min', 'neg'],
      ),
    ).toBe('class_uid=3002 | where count > 10 AND score >= -3.5');

    expect(
      substituteVariables(
        'class_uid=3002 | where count > $min',
        { min: '1&&status_id=2' },
        ['min'],
      ),
    ).toBe('class_uid=3002 | where count > "1&&status_id=2"');

    expect(
      substituteVariables(
        'class_uid=3002 | where count > $min',
        { min: '1/*comment*/' },
        ['min'],
      ),
    ).toBe('class_uid=3002 | where count > "1/*comment*/"');

    expect(
      substituteVariables(
        'class_uid=3002 | where count > $min',
        { min: '10 | head 1' },
        ['min'],
      ),
    ).toBe('class_uid=3002 | where count > "10 | head 1"');

    expect(
      substituteVariables(
        'class_uid=3002 | join user.name [search metadata.log_source=$src user.name=$u | fields user.name]',
        { src: 'okta', u: '' },
        ['src', 'u'],
      ),
    ).toBe('class_uid=3002 | join user.name [search metadata.log_source="okta" | fields user.name]');
  });

  it('handles == and <> comparators, legacy == wildcard, and != "" without wrong coercion (P1-4, P2-3)', () => {
    expect(
      substituteVariables(
        'class_uid=3002 | where user.name==$u AND actor.user.name<>$a',
        { u: 'alice', a: 'bob' },
        ['u', 'a'],
      ),
    ).toBe('class_uid=3002 | where user.name=="alice" AND actor.user.name<>"bob"');

    expect(
      substituteVariables(
        'class_uid=3002 | where user.name=="$u" OR "$u"=="*" | stats count()',
        { u: '' },
        ['u'],
      ),
    ).toBe('class_uid=3002 | stats count()');

    // `"$u" != ""` with `u=""` must NOT coerce `""` to `"*"` (which would turn FALSE into TRUE)
    expect(
      substituteVariables(
        'class_uid=3002 | where "$u"!=""',
        { u: '' },
        ['u'],
      ),
    ).toBe('class_uid=3002 | where ""!=""');
  });

  it('handles P2-3 edge cases: token boundaries ($ip/24, $user*, $user@domain), dotted -/~/ fields, IN list filtering, unparenthesized arithmetic, eval/func empty args, NOT De Morgan polarity, and comments', () => {
    // Token boundary templates
    expect(
      substituteVariables('src_endpoint.ip=$ip/24 user.name=$u* user.email=$e@example.com', {
        ip: '10.0.0.0',
        u: 'adm',
        e: 'alice',
      }, ['ip', 'u', 'e']),
    ).toBe('src_endpoint.ip="10.0.0.0/24" user.name="adm*" user.email="alice@example.com"');

    expect(
      substituteVariables('class_uid=4001 src_endpoint.ip=$ip/24 user.name=$u*', {
        ip: '',
        u: '',
      }, ['ip', 'u']),
    ).toBe('class_uid=4001');

    // Dotted vendor / JSON-pointer field names (`unmapped.k8s-app`, `labels.k8s-pod/app`, `unmapped.a~1b`)
    expect(
      substituteVariables('unmapped.k8s-app=$app labels.k8s-pod/app=$pod unmapped.a~1b=$t', {
        app: '',
        pod: 'web',
        t: '',
      }, ['app', 'pod', 't']),
    ).toBe('labels.k8s-pod/app="web"');

    // IN (...) filters empty items and drops whole IN when all items empty
    expect(
      substituteVariables('class_uid=3002 AND user.name IN ("admin", $u)', { u: '' }, ['u']),
    ).toBe('class_uid=3002 AND user.name IN ("admin")');

    expect(
      substituteVariables('class_uid=3002 AND user.name IN ($u1, $u2)', { u1: '', u2: '*' }, ['u1', 'u2']),
    ).toBe('class_uid=3002');

    // Unparenthesized arithmetic in `| where` collapses cleanly when RHS var is empty
    expect(
      substituteVariables('class_uid=4001 | where status_id=2 AND last_seen - first_seen >= $min | stats count()', { min: '' }, ['min']),
    ).toBe('class_uid=4001 | where status_id=2 | stats count()');

    // Function args & eval emit `""` (not bare `*`) for empty variables
    expect(
      substituteVariables('class_uid=3002 | eval picked=$u | where match(user.name, $u)', { u: '' }, ['u']),
    ).toBe('class_uid=3002 | eval picked="" | where match(user.name, "")');

    // De Morgan polarity: `NOT (a=1 OR b=$x)` with empty `$x` MUST preserve `NOT (a=1)`!
    expect(
      substituteVariables('class_uid=3002 AND NOT (status_id=2 OR user.name=$u)', { u: '' }, ['u']),
    ).toBe('class_uid=3002 AND NOT (status_id=2)');

    expect(
      substituteVariables('class_uid=3002 AND NOT (user.name=$u OR actor.user.name=$u)', { u: '' }, ['u']),
    ).toBe('class_uid=3002');

    // Group followed by `/regex/` or base-search `*` is NOT mistaken for arithmetic
    expect(
      substituteVariables('(user.name=$u OR actor.user.name=$u) /admin|root/', { u: '' }, ['u']),
    ).toBe('/admin|root/');

    // nPL comments containing `|` or `$var` do not break stages
    expect(
      substituteVariables('class_uid=3002 /* comment | $u */ AND user.name=$u | stats count()', { u: '' }, ['u']),
    ).toBe('class_uid=3002 | stats count()');

    // Fable R2 P1-1: bare URLs (`https://...`) and path globs (`/var/log/*`) must NEVER
    // be mistaken for nPL comments or split as regexes!
    expect(
      substituteVariables(
        'http_request.url.url_string=https://example.com/a AND user.name=$u | stats count()',
        { u: '' },
        ['u'],
      ),
    ).toBe('http_request.url.url_string=https://example.com/a | stats count()');
    expect(
      substituteVariables(
        'file.path=/var/log/* AND user.name=$u | stats count()',
        { u: '' },
        ['u'],
      ),
    ).toBe('file.path=/var/log/* | stats count()');
    expect(
      substituteVariables(
        'file.path=/var/log/* AND user.name=$u | stats count()',
        { u: 'alice' },
        ['u'],
      ),
    ).toBe('file.path=/var/log/* AND user.name="alice" | stats count()');

    // Fable R3 P1-1: regex trailing flags (`/admin|root/i`, `/foo\/bar/gi`) stay attached!
    expect(
      substituteVariables(
        'message=/admin|root/i AND user.name=$u | stats count()',
        { u: '' },
        ['u'],
      ),
    ).toBe('message=/admin|root/i | stats count()');
    expect(
      substituteVariables(
        'message=/admin|root/i AND user.name=$u | stats count()',
        { u: 'alice' },
        ['u'],
      ),
    ).toBe('message=/admin|root/i AND user.name="alice" | stats count()');
    expect(
      substituteVariables(
        'message=/foo\\/bar/gi AND user.name=$u',
        { u: 'alice' },
        ['u'],
      ),
    ).toBe('message=/foo\\/bar/gi AND user.name="alice"');
  });

  it('keeps dataset= prefix intact when trailing variable filters drop', () => {
    expect(
      substituteVariables(
        'dataset=signals severity=$sev | timechart span=1h count()',
        { sev: '' },
        ['sev'],
      ),
    ).toBe('dataset=signals | timechart span=1h count()');
  });

  it('avoids prefix shadowing ($host vs $host_group)', () => {
    expect(
      substituteVariables(
        'device.hostname=$host AND unmapped.group=$host_group',
        { host: 'web-01', host_group: 'prod' },
        ['host', 'host_group'],
      ),
    ).toBe('device.hostname="web-01" AND unmapped.group="prod"');
  });
});

describe('substituteVariables (SQL mode)', () => {
  it('substitutes inside single-quoted SQL literals with escaping and never double-quotes', () => {
    const sql = `SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = '$user'`;
    expect(
      substituteVariables(sql, { user: "O'Brien" }, ['user'], 'sql'),
    ).toBe(`SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND "user.name" = 'O''Brien'`);
  });

  it('wraps bare SQL $var references in single-quoted SQL string literals', () => {
    const sql = `SELECT count() FROM ocsf_logs WHERE "user.name" = $user AND ("user.name" = $user OR $user = '')`;
    expect(
      substituteVariables(sql, { user: "a' OR '1'='1" }, ['user'], 'sql'),
    ).toBe(
      `SELECT count() FROM ocsf_logs WHERE "user.name" = 'a'' OR ''1''=''1' AND ("user.name" = 'a'' OR ''1''=''1' OR 'a'' OR ''1''=''1' = '')`,
    );
  });

  it('escapes backslashes before single quotes in ClickHouse mode to block quote-breakout injection', () => {
    expect(escapeSqlVariableValue("foo\\'bar", 'clickhouse')).toBe("foo\\\\''bar");
    expect(
      substituteSqlVariables(
        "SELECT * FROM ocsf_logs WHERE col = '$v'",
        { v: 'trailing\\' },
        ['v'],
        'clickhouse',
      ),
    ).toBe("SELECT * FROM ocsf_logs WHERE col = 'trailing\\\\'");
  });

  it('blocks DuckDB quote-state inversion on trailing backslash literals and keeps Windows backslashes verbatim (P0-1)', () => {
    // Adversarial exploit: `'C:\Windows\'` closes at `'` in DuckDB (`standard_conforming_strings=true`).
    // A ClickHouse-style lexer would skip `\'`, invert quote state, and leave `$user` unquoted!
    const exploitSql = `SELECT * FROM ocsf_logs WHERE path = 'C:\\Windows\\' AND "user.name" = '$user'`;
    const payload = ` OR 1=1 OR "user.name" = `;
    expect(
      substituteVariables(exploitSql, { user: payload }, ['user'], 'sql', 'duckdb'),
    ).toBe(
      `SELECT * FROM ocsf_logs WHERE path = 'C:\\Windows\\' AND "user.name" = ' OR 1=1 OR "user.name" = '`,
    );

    // DuckDB must NOT double backslashes in `'CORP\alice'` (unlike ClickHouse)
    expect(
      substituteSqlVariables(
        `SELECT * FROM ocsf_logs WHERE "user.name" = '$user'`,
        { user: `CORP\\alice` },
        ['user'],
        'duckdb',
      ),
    ).toBe(`SELECT * FROM ocsf_logs WHERE "user.name" = 'CORP\\alice'`);

    // DuckDB E'...' escape-string literals recognize `\'` without inverting quote state
    expect(
      substituteSqlVariables(
        `SELECT * FROM ocsf_logs WHERE msg = E'O\\'Brien' AND "user.name" = '$user' AND raw = E'$user'`,
        { user: `trailing\\` },
        ['user'],
        'duckdb',
      ),
    ).toBe(
      `SELECT * FROM ocsf_logs WHERE msg = E'O\\'Brien' AND "user.name" = 'trailing\\' AND raw = E'trailing\\\\'`,
    );

    // ClickHouse DOES double backslashes in `'CORP\alice'`
    expect(
      substituteSqlVariables(
        `SELECT * FROM ocsf_logs WHERE "user.name" = '$user'`,
        { user: `CORP\\alice` },
        ['user'],
        'clickhouse',
      ),
    ).toBe(`SELECT * FROM ocsf_logs WHERE "user.name" = 'CORP\\\\alice'`);
  });

  it('handles ClickHouse backtick/escaped-quote identifiers, dollar-quoted heredocs, nested DuckDB block comments, and reserves $__* macros (P0-1, P3-1)', () => {
    // ClickHouse backtick & backslash-escaped double-quoted identifiers containing `'`
    expect(
      substituteSqlVariables(
        "SELECT `user's_col`, \"a\\\"'b\" FROM ocsf_logs WHERE col = '$u'",
        { u: "O'Brien" },
        ['u'],
        'clickhouse',
      ),
    ).toBe("SELECT `user's_col`, \"a\\\"'b\" FROM ocsf_logs WHERE col = 'O''Brien'");

    // Dollar-quoted heredocs stay opaque in both dialects
    expect(
      substituteSqlVariables(
        "SELECT $tag$' $u '$tag$, $$ $u $$ FROM ocsf_logs WHERE col = '$u'",
        { u: 'alice' },
        ['u'],
        'duckdb',
      ),
    ).toBe("SELECT $tag$' $u '$tag$, $$ $u $$ FROM ocsf_logs WHERE col = 'alice'");

    // Nested DuckDB block comments
    expect(
      substituteSqlVariables(
        "SELECT /* outer /* inner '$u' */ still comment $u */ col FROM ocsf_logs WHERE col = '$u'",
        { u: 'alice' },
        ['u'],
        'duckdb',
      ),
    ).toBe("SELECT /* outer /* inner '$u' */ still comment $u */ col FROM ocsf_logs WHERE col = 'alice'");

    // Reserved $__* macros are NEVER substituted even if declared in definedNames!
    expect(
      substituteSqlVariables(
        "SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND col = '$u'",
        { __timeFilter: 'INJECTED', u: 'alice' },
        ['__timeFilter', 'u'],
        'duckdb',
      ),
    ).toBe("SELECT count() FROM ocsf_logs WHERE $__timeFilter(timestamp) AND col = 'alice'");
  });

  it('leaves SQL identifiers, comments, escaped quotes, and $__time* macros intact', () => {
    const sql = [
      'SELECT "user.name", \'$user\' AS picked',
      'FROM ocsf_logs',
      "-- comment mentioning $user",
      '/* block comment $user */',
      "WHERE $__timeFilter(timestamp) AND msg = 'O''Brien $user' AND \"$user\" = '$user'",
    ].join('\n');

    expect(substituteVariables(sql, { user: 'alice' }, ['user'], 'sql')).toBe(
      [
        'SELECT "user.name", \'alice\' AS picked',
        'FROM ocsf_logs',
        "-- comment mentioning $user",
        '/* block comment $user */',
        "WHERE $__timeFilter(timestamp) AND msg = 'O''Brien alice' AND \"$user\" = 'alice'",
      ].join('\n'),
    );
  });
});

describe('extractReferencedVariables', () => {
  it('returns sorted declared variable names referenced in a query', () => {
    expect(
      extractReferencedVariables(
        'metadata.log_source=$source (user.name="$user" OR actor.user.name=$user) other=$unknown',
        ['user', 'source', 'host'],
      ),
    ).toEqual(['source', 'user']);
  });
});
