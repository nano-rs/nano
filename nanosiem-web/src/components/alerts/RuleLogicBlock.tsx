// SPDX-License-Identifier: AGPL-3.0-or-later

// Line-numbered syntax-highlighted nPL block shared by Rule Matches and Alert Detail.
// Uses `tokenizeQuery` with pure React elements (no dangerouslySetInnerHTML) and
// semantic `--syntax-*` CSS variables so it respects all 11 light/dark themes.

import { useMemo, type CSSProperties } from 'react';
import { tokenizeQuery, type Token } from '@/lib/syntax-highlight';
import { cn } from '@/lib/utils';
import { CopyTextActionButton } from './CopyInlineButton';

interface RuleLogicBlockProps {
  code: string;
  /** Show a copy button for the raw nPL query (default: true). */
  copyable?: boolean;
  className?: string;
}

function tokenStyle(token: Token): CSSProperties | undefined {
  switch (token.type) {
    case 'text':
      return undefined;
    case 'comment':
      return { color: 'var(--syntax-comment)', fontStyle: 'italic' };
    case 'string':
      return { color: 'var(--syntax-string)' };
    case 'regex':
    case 'regex-content':
      return { color: 'var(--syntax-regex)', fontWeight: 500 };
    case 'regex-delim':
      return { color: 'var(--syntax-regex-delim, var(--syntax-operator))', fontWeight: 600 };
    case 'wildcard':
      return { color: 'var(--syntax-wildcard)', fontWeight: 500 };
    case 'keyword':
      return { color: 'var(--syntax-keyword)', fontWeight: 600 };
    case 'function':
      return { color: 'var(--syntax-function)', fontWeight: 500 };
    case 'eval-function':
      return { color: 'var(--syntax-eval-function)', fontWeight: 500 };
    case 'udm-field':
      return { color: 'var(--syntax-udm-field)' };
    case 'field':
      return { color: 'var(--syntax-field)' };
    case 'operator':
      return token.value === '|'
        ? { color: 'var(--syntax-pipe)', fontWeight: 600 }
        : { color: 'var(--syntax-operator)' };
    case 'arithmetic':
      return { color: 'var(--syntax-arithmetic)' };
    case 'number':
      return { color: 'var(--syntax-number)' };
    case 'param':
      return { color: 'var(--syntax-param, var(--syntax-field))' };
    case 'time-window':
      return { color: 'var(--syntax-time-window, var(--syntax-number))' };
    case 'boolean':
      return { color: 'var(--syntax-boolean, var(--syntax-keyword))', fontWeight: 600 };
    default:
      return undefined;
  }
}

/**
 * Format a single-line piped nPL query across readable lines at top-level `|`
 * operators while preserving multi-line queries verbatim.
 */
function formatDisplayLines(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  if (trimmed.includes('\n')) {
    return trimmed.split('\n');
  }
  const lines: string[] = [];
  let buf = '';
  let inDouble = false;
  let inSingle = false;
  let depth = 0;

  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i];
    const prev = i > 0 ? trimmed[i - 1] : '';
    if (ch === '"' && !inSingle && prev !== '\\') {
      inDouble = !inDouble;
      buf += ch;
      continue;
    }
    if (ch === "'" && !inDouble && prev !== '\\') {
      inSingle = !inSingle;
      buf += ch;
      continue;
    }
    if (!inDouble && !inSingle) {
      if (ch === '(' || ch === '[') depth += 1;
      else if ((ch === ')' || ch === ']') && depth > 0) depth -= 1;
      else if (ch === '|' && depth === 0 && buf.trim().length > 0) {
        lines.push(buf.trimEnd());
        buf = '|';
        continue;
      }
    }
    buf += ch;
  }
  if (buf.trim().length > 0) {
    lines.push(buf.trimEnd());
  }
  return lines;
}

export function RuleLogicBlock({ code, copyable = true, className }: RuleLogicBlockProps) {
  const tokenizedLines = useMemo(() => {
    const lines = formatDisplayLines(code);
    return lines.map((line) => tokenizeQuery(line));
  }, [code]);

  if (tokenizedLines.length === 0) {
    return (
      <p className="text-[13px] text-muted-foreground">No query logic available.</p>
    );
  }

  return (
    <div
      data-testid="rule-logic-block"
      className={cn(
        'group/logic relative rounded-md border border-border bg-card/40 px-3 py-2.5 font-mono text-[12px] leading-[22px] text-foreground',
        copyable && 'pr-32',
        className,
      )}
    >
      {copyable && (
        <div className="absolute right-2 top-2 z-10">
          <CopyTextActionButton
            value={code.trim()}
            label="Copy query"
            copiedLabel="Copied"
            variant="outline"
            size="xs"
            data-testid="copy-rule-query"
          />
        </div>
      )}
      {tokenizedLines.map((tokens, idx) => (
        <div key={idx} className="flex items-start gap-4">
          <span
            aria-hidden="true"
            className="w-5 shrink-0 select-none text-right tabular-nums text-muted-foreground/70"
          >
            {idx + 1}
          </span>
          <code className="min-w-0 flex-1 whitespace-pre-wrap break-words font-mono">
            {tokens.map((token, tIdx) => {
              const style = tokenStyle(token);
              if (!style) return <span key={tIdx}>{token.value}</span>;
              return (
                <span key={tIdx} style={style}>
                  {token.value}
                </span>
              );
            })}
          </code>
        </div>
      ))}
    </div>
  );
}
