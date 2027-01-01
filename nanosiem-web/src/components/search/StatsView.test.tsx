// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { StatsView } from './StatsView';

vi.mock('./SearchResults', () => ({
  FieldValueMenu: ({ children }: { children: React.ReactNode }) => <>{children}</>,
}));

afterEach(cleanup);

const joinQuery =
  'source_type="proc" | stats count AS launches by device.hostname | join device.hostname [search source_type="auth" | stats count AS logons by device.hostname]';

describe('StatsView', () => {
  it('shows a column added after stats by a join (NAN-5702)', () => {
    const results = [
      { fields: { 'device.hostname': 'ws-1', launches: 4, logons: 9 } },
      { fields: { 'device.hostname': 'ws-2', launches: 2, logons: 1 } },
    ];
    render(<StatsView results={results} query={joinQuery} columnOrder={['device.hostname', 'launches']} />);
    const headers = screen.getAllByRole('columnheader').map((th) => th.textContent?.trim());
    expect(headers).toEqual(expect.arrayContaining(['device.hostname', 'launches', 'logons']));
    expect(screen.getByText('9')).toBeTruthy();
  });

  it('says when only the first page of rows is loaded and loads the rest (NAN-5701)', () => {
    const results = Array.from({ length: 50 }, (_, i) => ({ fields: { user: `u${i}`, count: 100 - i } }));
    const onLoadAll = vi.fn();
    render(
      <StatsView
        results={results}
        query="* | stats count by user"
        columnOrder={['user', 'count']}
        totalCount={120}
        onLoadAll={onLoadAll}
      />,
    );
    const notice = screen.getByTestId('stats-partial-notice');
    expect(notice.textContent).toContain('50');
    expect(notice.textContent).toContain('120');
    fireEvent.click(screen.getByText('Load all 120'));
    expect(onLoadAll).toHaveBeenCalledWith(120);
  });

  it('shows no notice when every row is loaded', () => {
    render(
      <StatsView
        results={[{ fields: { user: 'a', count: 1 } }]}
        query="* | stats count by user"
        totalCount={1}
      />,
    );
    expect(screen.queryByTestId('stats-partial-notice')).toBeNull();
  });

  it('keeps a renamed by field as the group key (review P2)', () => {
    const results = [
      { fields: { actor: 'alice', count: 100 } },
      { fields: { actor: 'bob', count: 20 } },
    ];
    render(
      <StatsView
        results={results}
        query="* | stats count by user | rename user as actor"
        columnOrder={['user', 'count']}
      />,
    );
    const headers = screen.getAllByRole('columnheader').map((th) => th.textContent?.trim());
    expect(headers.indexOf('actor')).toBeLessThan(headers.indexOf('count'));
    // Default sort is the numeric aggregate, descending: 100 before 20.
    const cells = screen.getAllByRole('row').slice(1).map((tr) => tr.textContent ?? '');
    expect(cells[0]).toContain('alice');
    expect(cells[1]).toContain('bob');
  });

  it('sorts a text column added after stats as text (review P2)', () => {
    const results = [
      { fields: { user: 'a', count: 3, dept: 'Sales' } },
      { fields: { user: 'b', count: 2, dept: 'Engineering' } },
      { fields: { user: 'c', count: 1, dept: 'Ops' } },
    ];
    render(<StatsView results={results} query="* | stats count by user | join user [search x]" columnOrder={['user', 'count']} />);
    fireEvent.click(screen.getByRole('columnheader', { name: /dept/i }));
    const order = screen.getAllByRole('row').slice(1).map((tr) => (tr.textContent ?? '').match(/Engineering|Ops|Sales/)?.[0]);
    expect(order).toEqual(['Engineering', 'Ops', 'Sales']);
  });

  it('changes rows per page via the styled Radix select and resets to page 1 (NAN-6258)', async () => {
    window.HTMLElement.prototype.scrollIntoView = vi.fn();
    const results = Array.from({ length: 25 }, (_, i) => ({ fields: { user: `u${i}`, count: 100 - i } }));
    render(<StatsView results={results} query="* | stats count by user" columnOrder={['user', 'count']} />);

    // Default pageSize is 20 -> 2 pages. Go to page 2 first.
    expect(screen.getByText('Page 1 of 2')).toBeTruthy();
    fireEvent.click(screen.getByTitle('Next page'));
    expect(screen.getByText('Page 2 of 2')).toBeTruthy();

    const trigger = screen.getByRole('combobox', { name: 'Rows per page' });
    fireEvent.keyDown(trigger, { key: 'Enter' });
    fireEvent.click(await screen.findByRole('option', { name: '50' }));

    expect(screen.getByText('Page 1 of 1')).toBeTruthy();
    expect(screen.getAllByRole('row').slice(1)).toHaveLength(25);
  });
});


describe('StatsView cell formatting (NAN-6140)', () => {
  it('renders time columns as UTC date-times without bars, joins arrays, hides _time_bucket_ms', () => {
    const first = Date.UTC(2026, 11, 1, 8, 0, 0);
    const results = [
      { fields: { 'device.hostname': 'ws-1', count: 5, first_seen: first, users: ['alice', 'bob'], _time_bucket_ms: first } },
      { fields: { 'device.hostname': 'ws-2', count: 2, first_seen: first + 1000, users: ['carol'], _time_bucket_ms: first } },
    ];
    const { container } = render(
      <StatsView results={results} query="* | stats count, min(_time) as first_seen, values(actor.user.name) as users by device.hostname" />,
    );
    const headers = screen.getAllByRole('columnheader').map((th) => th.textContent?.trim());
    expect(headers).not.toContain('_time_bucket_ms');
    expect(screen.getByText('2026-12-01 08:00:00 UTC')).toBeTruthy();
    expect(screen.getByText('alice, bob')).toBeTruthy();
    expect(container.textContent).not.toContain('["alice","bob"]');
    // The epoch number is not shown as a locale number.
    expect(container.textContent).not.toContain(first.toLocaleString());
  });

  it('keeps count and duration columns (times_seen, hosts_seen, response_time, elapsed_time) numeric for sorting and charts (NAN-6251)', () => {
    const results = [
      { fields: { service: 'auth', times_seen: 2, hosts_seen: 1, response_time: 120, elapsed_time: 50 } },
      { fields: { service: 'api', times_seen: 10, hosts_seen: 4, response_time: 450, elapsed_time: 90 } },
      { fields: { service: 'edge', times_seen: 3, hosts_seen: 2, response_time: 80, elapsed_time: 20 } },
    ];
    render(
      <StatsView
        results={results}
        query="* | stats count as times_seen, dc(device.hostname) as hosts_seen, avg(duration) as response_time, max(elapsed) as elapsed_time by service"
        columnOrder={['service', 'times_seen', 'hosts_seen', 'response_time', 'elapsed_time']}
      />,
    );

    // Numeric descending sort puts 10 before 3 before 2 (lexicographic sort would put "3" before "10").
    const rowLabels = screen.getAllByRole('row').slice(1).map((tr) => (tr.textContent ?? '').match(/api|edge|auth/)?.[0]);
    expect(rowLabels).toEqual(['api', 'edge', 'auth']);

    // Chart view button is available because numericCols is non-empty.
    expect(screen.getByRole('button', { name: /chart/i })).toBeTruthy();

    // Clicking response_time header sorts numerically descending (450, 120, 80 — not lexicographic "80", "450", "120"),
    // and clicking a second time sorts numerically ascending (80, 120, 450).
    const responseTimeHeader = screen.getByRole('columnheader', { name: /response_time/i });
    fireEvent.click(responseTimeHeader);
    const descLabels = screen.getAllByRole('row').slice(1).map((tr) => (tr.textContent ?? '').match(/api|edge|auth/)?.[0]);
    expect(descLabels).toEqual(['api', 'auth', 'edge']);
    fireEvent.click(responseTimeHeader);
    const ascLabels = screen.getAllByRole('row').slice(1).map((tr) => (tr.textContent ?? '').match(/api|edge|auth/)?.[0]);
    expect(ascLabels).toEqual(['edge', 'auth', 'api']);
  });

  it('prevents break-all column crushing on by-columns and keeps column headers on a single line (NAN-6509)', () => {
    const results = [
      {
        fields: {
          'process.name': 'Certify.exe',
          'process.cmd_line': 'Certify.exe find /vulnerable /quiet /domain:corp.example.local',
          count: 12,
        },
      },
    ];
    render(
      <StatsView
        results={results}
        query="* | stats count by process.name, process.cmd_line"
        columnOrder={['process.name', 'process.cmd_line', 'count']}
      />,
    );

    for (const th of screen.getAllByRole('columnheader')) {
      expect(th.className).toContain('whitespace-nowrap');
    }

    const rowCells = screen.getAllByRole('row')[1].querySelectorAll('td');
    for (const ci of [0, 1]) {
      const cls = rowCells[ci].className;
      expect(cls).toContain('px-3');
      expect(cls).toContain('min-w-[140px]');
      expect(cls).toContain('break-words');
      expect(cls).toContain('[overflow-wrap:anywhere]');
      expect(cls).not.toContain('break-all');
    }
  });
});
