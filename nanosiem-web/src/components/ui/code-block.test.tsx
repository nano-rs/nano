// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { act, cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, test, vi } from 'vitest';
import { CodeBlock } from './code-block';
import { detectCodeLanguage } from '@/lib/code-highlight';

vi.mock('@/lib/clipboard', () => ({
  copyText: vi.fn().mockResolvedValue(true),
}));

import { copyText } from '@/lib/clipboard';

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.mocked(copyText).mockReset().mockResolvedValue(true);
});

describe('CodeBlock', () => {
  test('highlights JSON properties, strings, numbers, booleans, and null using --syntax-* tokens', () => {
    const payload = {
      case_id: 'case_01',
      count: 42,
      investigated: false,
      error: null,
    };

    const { container } = render(
      <CodeBlock language="json" value={payload} data-testid="json-block" />,
    );

    const pre = screen.getByTestId('json-block');
    expect(pre.textContent).toBe(JSON.stringify(payload, null, 2));

    const propSpan = container.querySelector('[data-syntax-token="property"]');
    expect(propSpan?.textContent).toBe('"case_id"');
    expect(propSpan?.getAttribute('style')).toContain('var(--syntax-field)');

    const strSpan = container.querySelector('[data-syntax-token="string"]');
    expect(strSpan?.textContent).toBe('"case_01"');
    expect(strSpan?.getAttribute('style')).toContain('var(--syntax-string)');

    const numSpan = container.querySelector('[data-syntax-token="number"]');
    expect(numSpan?.textContent).toBe('42');
    expect(numSpan?.getAttribute('style')).toContain('var(--syntax-number)');

    const boolSpan = container.querySelector('[data-syntax-token="boolean"]');
    expect(boolSpan?.textContent).toBe('false');
    expect(boolSpan?.getAttribute('style')).toContain('var(--syntax-boolean');

    const nullSpan = container.querySelector('[data-syntax-token="null"]');
    expect(nullSpan?.textContent).toBe('null');
    expect(nullSpan?.getAttribute('style')).toContain('var(--syntax-keyword)');
  });

  test('highlights YAML keys, strings, numbers, booleans, templates, and comments', () => {
    const yaml = [
      '# ActionPack config',
      'version: 1',
      'enabled: true',
      "url: '{{config.base_url}}/api/v1'",
      'timeout: null',
    ].join('\n');

    const { container } = render(
      <CodeBlock language="yaml" code={yaml} data-testid="yaml-block" />,
    );

    expect(screen.getByTestId('yaml-block').textContent).toBe(yaml);
    expect(container.querySelector('[data-syntax-token="comment"]')?.textContent).toBe('# ActionPack config');
    expect(container.querySelector('[data-syntax-token="property"]')?.textContent).toBe('version');
    expect(container.querySelector('[data-syntax-token="number"]')?.textContent).toBe('1');
    expect(container.querySelector('[data-syntax-token="boolean"]')?.textContent).toBe('true');
    expect(container.querySelector('[data-syntax-token="wildcard"]')?.textContent).toBe('{{config.base_url}}');
    expect(container.querySelector('[data-syntax-token="null"]')?.textContent).toBe('null');
  });

  test('highlights nPL queries using the shared query tokenizer', () => {
    const query = 'class_uid=3002 AND user.name="alice" | stats count by src_endpoint.ip';
    const { container } = render(
      <CodeBlock language="npl" code={query} data-testid="npl-block" />,
    );

    expect(screen.getByTestId('npl-block').textContent).toBe(query);
    expect(container.querySelector('[data-syntax-token="keyword"]')?.textContent).toBe('AND');
    expect(container.querySelector('[data-syntax-token="string"]')?.textContent).toBe('"alice"');
    expect(container.querySelector('[data-syntax-token="pipe"]')?.textContent).toBe('|');
    expect(container.querySelector('[data-syntax-token="function"]')?.textContent).toBe('stats');
  });

  test('highlights SQL and VRL without throwing or dropping characters', () => {
    const sql = 'SELECT count(*) FROM ocsf_logs WHERE class_uid = 3002';
    const { container: sqlContainer } = render(
      <CodeBlock language="sql" code={sql} data-testid="sql-block" />,
    );
    expect(screen.getByTestId('sql-block').textContent).toBe(sql);
    expect(sqlContainer.querySelector('[data-syntax-token="keyword"]')?.textContent).toBe('SELECT');

    const vrl = '# parse\n.user.name = downcase!(.raw_user)';
    const { container: vrlContainer } = render(
      <CodeBlock language="vrl" code={vrl} data-testid="vrl-block" />,
    );
    expect(screen.getByTestId('vrl-block').textContent).toBe(vrl);
    expect(vrlContainer.querySelector('[data-syntax-token="comment"]')?.textContent).toBe('# parse');
    expect(vrlContainer.querySelector('[data-syntax-token="function"]')?.textContent).toBe('downcase!');
  });

  test('highlights markdown fenced code blocks with info strings without breaking subsequent text (Fable P3)', () => {
    const md = [
      '# Parser bundle',
      '```yaml title=parser.yaml',
      'name: okta_ocsf',
      '```',
      '# Next heading',
    ].join('\n');
    const { container } = render(
      <CodeBlock language="markdown" code={md} data-testid="md-block" />,
    );
    expect(screen.getByTestId('md-block').textContent).toBe(md);
    expect(container.querySelector('[data-syntax-token="property"]')?.textContent).toBe('name');
    const headings = Array.from(container.querySelectorAll('[data-syntax-token="keyword"]')).map(
      (n) => n.textContent?.trim(),
    );
    expect(headings).toEqual(['# Parser bundle', '# Next heading']);
  });

  test('escapes untrusted HTML/script payloads as plain React text nodes (XSS safe)', () => {
    const xssPayload = {
      note: '<script>window.__xss = 1</script><img src=x onerror=alert(1)>',
    };

    const { container } = render(
      <CodeBlock language="json" value={xssPayload} data-testid="xss-block" />,
    );

    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByTestId('xss-block').textContent).toContain('<script>window.__xss = 1</script>');
  });

  test('copy button copies raw text and displays 1.5s Copied feedback', async () => {
    vi.useFakeTimers();
    const text = '{"status": "ok"}';

    render(<CodeBlock language="json" code={text} copyable />);

    const btn = screen.getByRole('button', { name: 'Copy' });
    await act(async () => {
      fireEvent.click(btn);
    });

    expect(copyText).toHaveBeenCalledWith(text);
    expect(screen.getByRole('button', { name: 'Copied' })).toBeTruthy();

    act(() => {
      vi.advanceTimersByTime(1500);
    });

    expect(screen.getByRole('button', { name: 'Copy' })).toBeTruthy();
  });

  test('collapsible renders a closed disclosure by default and opens on click', () => {
    render(
      <CodeBlock
        language="json"
        value={{ status: 'skipped' }}
        collapsible
        summaryLabel="Raw JSON"
        copyable
        data-testid="raw-disclosure"
      />,
    );

    const details = screen.getByTestId('raw-disclosure') as HTMLDetailsElement;
    expect(details.tagName).toBe('DETAILS');
    expect(details.open).toBe(false);

    fireEvent.click(screen.getByText('Raw JSON'));
    expect(details.open).toBe(true);
    expect(details.textContent).toContain('"status"');
    expect(details.textContent).toContain('"skipped"');
  });

  test('detectCodeLanguage distinguishes JSON, header/YAML text, and plain text', () => {
    expect(detectCodeLanguage('{"ok": true}')).toBe('json');
    expect(detectCodeLanguage('POST https://example.test\nx-nano-run: abc123')).toBe('yaml');
    expect(detectCodeLanguage('Not sent yet.')).toBe('text');
  });
});
