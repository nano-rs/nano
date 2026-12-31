// SPDX-License-Identifier: AGPL-3.0-or-later

// Wave 1.8 deslop-ui lint guards (CLAUDE.md "## UI conventions").
//
// Rules exported by this plugin:
//   - `nano/no-animate-ping`: bans `animate-ping` pulsing indicators everywhere.
//   - `nano/no-sparkle-icons`: bans decorative Sparkles / Sparkle icon imports
//     and namespace usages (mirroring eslint-rules/info-tip.mjs).
//   - `nano/no-colored-left-accent`: bans decorative colored left-border accents
//     (`border-l-2`, `border-l-4`, `border-l-[...]` paired with a color class).
//     Neutral borders (`border-border`, `border-l-transparent`) and explicit
//     tree/reply indent comments (`/* deslop-allow: indent */`) are allowed.
//     Accepts an optional `{ maxPerFile }` ratchet map for untouched legacy
//     files so counts can only fall.
//   - `nano/no-raw-button`: use <Button> from @/components/ui/button. Existing
//     raw `<button>`s are capped per file (NAN-6262). Whole-row click targets,
//     menu rows and tree toggles may opt out with a comment:
//     `{/* deslop-allow: raw-button - <why> */}`.
//   - `nano/no-raw-table`: use <Table> from @/components/ui/table so rows keep
//     guaranteed 12px outer edge padding on hover/selection (NAN-6290). Existing
//     raw `<table>`s are capped per file; `src/components/ui/table.tsx` and
//     `src/components/search/**` are exempt. Specialized grids may opt out with
//     `{/* deslop-allow: raw-table - <why> */}`.
//   - `nano/no-fixed-palette-color`: fixed Tailwind colors (`violet-500`) skip
//     the theme engine; use theme tokens. Existing uses are capped per file.
//   - `nano/no-mid-dot-separator`: warns on bare JSX middle-dot (`>·<` / `{'·'}`)
//     separators — use layout gaps or <MetaRow> instead.
//   - `nano/no-uppercase-eyebrow`: warns on `uppercase` paired with `tracking-*`
//     letter-spacing — use sentence-case <SectionLabel> instead.

const ANIMATE_PING_RE = /\banimate-ping\b/;

const SPARKLE_ICONS = new Set([
  'Sparkles',
  'SparklesIcon',
  'LucideSparkles',
  'IconSparkles',
  'Sparkle',
  'SparkleIcon',
  'LucideSparkle',
  'IconSparkle',
]);

const ICON_PACKAGE_RE =
  /^(?:lucide-react(?:\/.*)?|@tabler\/icons-react|@radix-ui\/react-icons|@heroicons\/.*|@\/components\/icons(?:\/.*)?)$/;

// Left-border thickness tokens (border-l-2, border-l-4, border-l-8, border-l-[2px], etc.).
const LEFT_BORDER_WIDTH_RE =
  /\bborder-l-(?:2|4|8|\[(?:\d+(?:\.\d+)?(?:px|rem|em))\])(?![\w-])/;

// Non-neutral border color classes (Tailwind palette, semantic tokens, or
// arbitrary color values on border-l-[...]). Neutral border-border /
// border-l-transparent / border-input / border-muted are intentionally excluded.
const COLORED_BORDER_RE =
  /\bborder-(?:l-)?(?:(?:red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-\d{2,3}|primary|destructive|warning|success|danger|warn|good|ai|brand|accent-(?:purple|green|blue|orange|cyan|yellow|light-blue)|chart-\d+)(?:\/\d+)?(?![\w-])|\bborder-l-\[(?:var\(--(?!border\b|border-2\b|input\b|input-border\b|ring\b|muted\b|card\b|background\b)|#|rgb|hsl|oklch|color-mix)/;

// Template interpolation names that inject an accent/tone border color class
// directly next to `border-l-2`/`border-l-4` (e.g. `border-l-2 ${accentClass}`).
const DYNAMIC_ACCENT_EXPR_RE = /(?:accent|tone|sev|severity|color|status|border)/i;

const UPPERCASE_RE = /\buppercase\b/;
const TRACKING_RE = /\btracking-(?:\[[^\]]+\]|[\w-]+)(?![\w-])/;

// Any color utility that names a fixed Tailwind palette step, with optional
// variants and opacity: `text-red-500`, `dark:hover:bg-violet-500/10`.
const PALETTE_COLOR_RE =
  /(?<![\w-])(?:bg|text|border(?:-[xytrblse])?|ring(?:-offset)?|outline|divide|fill|stroke|from|via|to|decoration|accent|caret|shadow|placeholder)-(?:slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose)-(?:50|[1-9]00|950)(?![\w-])/g;

const ALLOW_RAW_BUTTON_RE = /deslop-allow:\s*raw-button\b/;
const ALLOW_RAW_TABLE_RE = /deslop-allow:\s*raw-table\b/;
const ALLOW_PALETTE_RE = /deslop-allow:\s*palette\b/;
const ALLOW_INDENT_RE = /deslop-allow:\s*indent\b/;
const ALLOW_MID_DOT_RE = /deslop-allow:\s*mid-dot\b/;
const ALLOW_UPPERCASE_RE = /deslop-allow:\s*uppercase\b/;

function importedName(spec) {
  return spec.imported.type === 'Identifier' ? spec.imported.name : String(spec.imported.value);
}

function isModuleSpecifier(node) {
  const parent = node.parent;
  if (!parent) return false;
  return (
    (parent.type === 'ImportDeclaration' ||
      parent.type === 'ExportNamedDeclaration' ||
      parent.type === 'ExportAllDeclaration') &&
    parent.source === node
  );
}

function isInsideClassNameAttribute(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (p.type === 'JSXAttribute' && p.name && p.name.type === 'JSXIdentifier' && p.name.name === 'className') {
      return true;
    }
  }
  return false;
}

function isInsideTemplateLiteral(node) {
  for (let p = node.parent; p; p = p.parent) {
    if (p.type === 'TemplateLiteral') return true;
  }
  return false;
}

function collectClassStrings(node, out = []) {
  if (!node) return out;
  switch (node.type) {
    case 'Literal':
      if (typeof node.value === 'string') out.push(node.value);
      break;
    case 'TemplateLiteral':
      for (const q of node.quasis) out.push(q.value.cooked ?? q.value.raw);
      for (const expr of node.expressions) collectClassStrings(expr, out);
      break;
    case 'JSXExpressionContainer':
      collectClassStrings(node.expression, out);
      break;
    case 'CallExpression':
      for (const arg of node.arguments) collectClassStrings(arg, out);
      break;
    case 'ConditionalExpression':
      collectClassStrings(node.consequent, out);
      collectClassStrings(node.alternate, out);
      break;
    case 'LogicalExpression':
      collectClassStrings(node.left, out);
      collectClassStrings(node.right, out);
      break;
    case 'BinaryExpression':
      if (node.operator === '+') {
        collectClassStrings(node.left, out);
        collectClassStrings(node.right, out);
      }
      break;
    case 'ArrayExpression':
      for (const el of node.elements) collectClassStrings(el, out);
      break;
    case 'ObjectExpression':
      for (const prop of node.properties) {
        if (prop.type === 'Property') {
          if (prop.key.type === 'Literal' && typeof prop.key.value === 'string') {
            out.push(prop.key.value);
          } else if (prop.key.type === 'Identifier' && !prop.computed) {
            out.push(prop.key.name);
          }
        }
      }
      break;
    default:
      break;
  }
  return out;
}

function hasDynamicAccentInTemplate(node, sourceCode) {
  if (!node) return false;
  if (node.type === 'TemplateLiteral') {
    const raw = node.quasis.map((q) => q.value.cooked ?? q.value.raw).join(' ');
    if (LEFT_BORDER_WIDTH_RE.test(raw)) {
      for (const expr of node.expressions) {
        if (DYNAMIC_ACCENT_EXPR_RE.test(sourceCode.getText(expr))) return true;
      }
    }
    return false;
  }
  if (node.type === 'JSXExpressionContainer') {
    return hasDynamicAccentInTemplate(node.expression, sourceCode);
  }
  if (node.type === 'CallExpression') {
    return node.arguments.some((arg) => hasDynamicAccentInTemplate(arg, sourceCode));
  }
  if (node.type === 'ConditionalExpression') {
    return (
      hasDynamicAccentInTemplate(node.consequent, sourceCode) ||
      hasDynamicAccentInTemplate(node.alternate, sourceCode)
    );
  }
  if (node.type === 'LogicalExpression') {
    return (
      hasDynamicAccentInTemplate(node.left, sourceCode) ||
      hasDynamicAccentInTemplate(node.right, sourceCode)
    );
  }
  return false;
}

function hasAllowComment(sourceCode, node, pattern) {
  const loc = node.loc;
  if (!loc) return false;
  let anchorStartLine = loc.start.line;
  if (
    node.type === 'JSXAttribute' &&
    node.parent &&
    node.parent.type === 'JSXOpeningElement' &&
    node.parent.loc
  ) {
    anchorStartLine = Math.min(anchorStartLine, node.parent.loc.start.line);
  }
  const startLine = Math.max(1, anchorStartLine - 1);
  const endLine = loc.end.line;
  for (const comment of sourceCode.getAllComments()) {
    if (!comment.loc) continue;
    if (comment.loc.end.line >= startLine && comment.loc.start.line <= endLine) {
      if (pattern.test(comment.value)) return true;
    }
  }
  return false;
}

function normalizeRelativeSrcPath(filename) {
  if (!filename) return '';
  const posix = String(filename).replace(/\\/g, '/');
  const idx = posix.lastIndexOf('/src/');
  if (idx !== -1) return posix.slice(idx + 1);
  if (posix.startsWith('src/')) return posix;
  return posix;
}

const RATCHET_SCHEMA = [
  {
    type: 'object',
    properties: {
      maxPerFile: {
        type: 'object',
        additionalProperties: { type: 'integer', minimum: 0 },
      },
    },
    additionalProperties: false,
  },
];

/** Allowed legacy count for this file; files not in the map get zero. */
function ratchetLimit(context) {
  const maxPerFile = context.options[0]?.maxPerFile ?? {};
  const relPath = normalizeRelativeSrcPath(context.filename);
  return Object.hasOwn(maxPerFile, relPath) ? maxPerFile[relPath] : 0;
}

/**
 * Report everything past the cap. The message carries the total, so one report
 * is enough to work out the file's current count (scripts/ui-ratchet.mjs).
 */
function reportOverLimit(context, violations, messageId) {
  const max = ratchetLimit(context);
  for (const { node, name } of violations.slice(max)) {
    context.report({
      node,
      messageId,
      data: { count: String(violations.length), max: String(max), name: name ?? '' },
    });
  }
}

const noRawButton = {
  meta: {
    type: 'problem',
    docs: { description: 'Use the shared <Button> instead of a raw <button>.' },
    schema: RATCHET_SCHEMA,
    messages: {
      noRawButton:
        'Use <Button> from @/components/ui/button (sizes xs, icon-xs, compact, icon-compact and inline cover dense toolbars and links). This file has {{count}} raw <button>, the cap is {{max}}. For a row, menu item or tree toggle add `deslop-allow: raw-button`.',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;
    const violations = [];
    return {
      JSXOpeningElement(node) {
        if (node.name.type !== 'JSXIdentifier' || node.name.name !== 'button') return;
        if (hasAllowComment(sourceCode, node, ALLOW_RAW_BUTTON_RE)) return;
        violations.push({ node });
      },
      'Program:exit'() {
        reportOverLimit(context, violations, 'noRawButton');
      },
    };
  },
};

const noRawTable = {
  meta: {
    type: 'problem',
    docs: { description: 'Use the shared <Table> from @/components/ui/table instead of a raw <table>.' },
    schema: RATCHET_SCHEMA,
    messages: {
      noRawTable:
        'Use <Table> from @/components/ui/table (`density="comfortable"` or `"compact"` with optional `bleed`) so rows keep 12px outer edge padding on hover/selection. This file has {{count}} raw <table>, the cap is {{max}}. For specialized spreadsheet/markdown tables add `deslop-allow: raw-table`.',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;
    const violations = [];
    return {
      JSXOpeningElement(node) {
        if (node.name.type !== 'JSXIdentifier' || node.name.name !== 'table') return;
        if (hasAllowComment(sourceCode, node, ALLOW_RAW_TABLE_RE)) return;
        violations.push({ node });
      },
      'Program:exit'() {
        reportOverLimit(context, violations, 'noRawTable');
      },
    };
  },
};

const noFixedPaletteColor = {
  meta: {
    type: 'problem',
    docs: { description: 'Use theme tokens instead of fixed Tailwind palette colors.' },
    schema: RATCHET_SCHEMA,
    messages: {
      noFixedPaletteColor:
        '`{{name}}` ignores the active theme. Use a theme token (text-success, bg-warning/10, text-ai, ...). This file has {{count}} fixed palette colors, the cap is {{max}}.',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;
    const violations = [];
    // Count each class, not each string, so one long string cannot hide more.
    function check(node, text) {
      const matches = text.match(PALETTE_COLOR_RE);
      if (!matches || hasAllowComment(sourceCode, node, ALLOW_PALETTE_RE)) return;
      for (const name of matches) violations.push({ node, name });
    }
    return {
      Literal(node) {
        if (typeof node.value === 'string' && !isModuleSpecifier(node)) check(node, node.value);
      },
      TemplateElement(node) {
        check(node, node.value.cooked ?? node.value.raw);
      },
      'Program:exit'() {
        reportOverLimit(context, violations, 'noFixedPaletteColor');
      },
    };
  },
};

const noAnimatePing = {
  meta: {
    type: 'problem',
    docs: { description: 'Ban animate-ping pulsing dots in UI source files.' },
    schema: [],
    messages: {
      noPing:
        'Avoid `animate-ping` pulsing dots — use a static indicator dot plus text (<StatusText> from @/components/ui/status-text).',
    },
  },
  create(context) {
    return {
      Literal(node) {
        if (typeof node.value !== 'string' || isModuleSpecifier(node)) return;
        if (ANIMATE_PING_RE.test(node.value)) {
          context.report({ node, messageId: 'noPing' });
        }
      },
      TemplateElement(node) {
        const text = node.value.cooked ?? node.value.raw;
        if (ANIMATE_PING_RE.test(text)) {
          context.report({ node, messageId: 'noPing' });
        }
      },
    };
  },
};

const noSparkleIcons = {
  meta: {
    type: 'problem',
    docs: { description: 'Ban decorative sparkle icon imports and usages.' },
    schema: [],
    messages: {
      noSparkle:
        'Do not import or render decorative sparkle icon `{{name}}` — see CLAUDE.md UI conventions.',
    },
  },
  create(context) {
    const iconNamespaces = new Set();

    return {
      ImportDeclaration(node) {
        const source = String(node.source.value);
        const fromIconPkg = ICON_PACKAGE_RE.test(source);
        for (const spec of node.specifiers) {
          if (spec.type === 'ImportNamespaceSpecifier') {
            if (fromIconPkg) iconNamespaces.add(spec.local.name);
            continue;
          }
          if (spec.type === 'ImportDefaultSpecifier') {
            if (fromIconPkg && SPARKLE_ICONS.has(spec.local.name)) {
              context.report({ node: spec, messageId: 'noSparkle', data: { name: spec.local.name } });
            }
            continue;
          }
          if (spec.type === 'ImportSpecifier') {
            const imported = importedName(spec);
            if (SPARKLE_ICONS.has(imported)) {
              context.report({ node: spec, messageId: 'noSparkle', data: { name: imported } });
            }
          }
        }
      },
      MemberExpression(node) {
        if (
          !node.computed &&
          node.object.type === 'Identifier' &&
          iconNamespaces.has(node.object.name) &&
          node.property.type === 'Identifier' &&
          SPARKLE_ICONS.has(node.property.name)
        ) {
          context.report({ node, messageId: 'noSparkle', data: { name: node.property.name } });
        }
      },
      JSXMemberExpression(node) {
        if (
          node.object.type === 'JSXIdentifier' &&
          iconNamespaces.has(node.object.name) &&
          SPARKLE_ICONS.has(node.property.name)
        ) {
          context.report({ node, messageId: 'noSparkle', data: { name: node.property.name } });
        }
      },
    };
  },
};

const noColoredLeftAccent = {
  meta: {
    type: 'problem',
    docs: {
      description:
        'Ban decorative colored left-border accents (`border-l-2`/`border-l-4`/`border-l-[...]` paired with a color class).',
    },
    schema: [
      {
        type: 'object',
        properties: {
          maxPerFile: {
            type: 'object',
            additionalProperties: { type: 'integer', minimum: 0 },
          },
        },
        additionalProperties: false,
      },
    ],
    messages: {
      noLeftAccent:
        'Avoid decorative colored left-border accents — put state in text and selection in a background fill. For legitimate tree/reply indents, add `/* deslop-allow: indent */`.',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;
    const options = context.options[0] || {};
    const maxPerFile = options.maxPerFile || {};
    const relPath = normalizeRelativeSrcPath(context.filename);
    const limit = Object.prototype.hasOwnProperty.call(maxPerFile, relPath) ? maxPerFile[relPath] : 0;
    const violations = [];

    function checkCombinedText(node, text, dynamicAccent = false) {
      if (!LEFT_BORDER_WIDTH_RE.test(text)) return;
      if (!dynamicAccent && !COLORED_BORDER_RE.test(text)) return;
      if (hasAllowComment(sourceCode, node, ALLOW_INDENT_RE)) return;
      violations.push(node);
    }

    return {
      JSXAttribute(node) {
        if (node.name.type !== 'JSXIdentifier' || node.name.name !== 'className' || !node.value) return;
        const combined = collectClassStrings(node.value).join(' ');
        const dynamicAccent = hasDynamicAccentInTemplate(node.value, sourceCode);
        checkCombinedText(node, combined, dynamicAccent);
      },
      Literal(node) {
        if (typeof node.value !== 'string' || isModuleSpecifier(node)) return;
        if (isInsideClassNameAttribute(node) || isInsideTemplateLiteral(node)) return;
        checkCombinedText(node, node.value, false);
      },
      TemplateLiteral(node) {
        if (isInsideClassNameAttribute(node) || isInsideTemplateLiteral(node)) return;
        const combined = collectClassStrings(node).join(' ');
        const dynamicAccent = hasDynamicAccentInTemplate(node, sourceCode);
        checkCombinedText(node, combined, dynamicAccent);
      },
      'Program:exit'() {
        if (violations.length <= limit) return;
        for (const node of violations.slice(limit)) {
          context.report({ node, messageId: 'noLeftAccent' });
        }
      },
    };
  },
};

const noMidDotSeparator = {
  meta: {
    type: 'suggestion',
    docs: {
      description: 'Warn on bare JSX middle-dot (`·`) separators — use layout gaps or <MetaRow>.',
    },
    schema: [],
    messages: {
      noMidDot:
        'Avoid bare JSX middle-dot (`·`) separators — space facts with flex/grid gaps or <MetaRow> from @/components/ui/meta-row.',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;
    return {
      JSXText(node) {
        if (node.value.trim() !== '·') return;
        if (hasAllowComment(sourceCode, node, ALLOW_MID_DOT_RE)) return;
        context.report({ node, messageId: 'noMidDot' });
      },
      JSXExpressionContainer(node) {
        if (
          node.parent &&
          node.parent.type === 'JSXElement' &&
          node.expression.type === 'Literal' &&
          typeof node.expression.value === 'string' &&
          node.expression.value.trim() === '·'
        ) {
          if (hasAllowComment(sourceCode, node, ALLOW_MID_DOT_RE)) return;
          context.report({ node, messageId: 'noMidDot' });
        }
      },
    };
  },
};

const noUppercaseEyebrow = {
  meta: {
    type: 'suggestion',
    docs: {
      description:
        'Warn on `uppercase` paired with `tracking-*` letter-spacing — use sentence-case <SectionLabel>.',
    },
    schema: [],
    messages: {
      noUppercaseEyebrow:
        'Avoid all-caps tracked labels (`uppercase` + `tracking-*`) — use sentence-case <SectionLabel> from @/components/ui/section-label.',
    },
  },
  create(context) {
    const sourceCode = context.sourceCode;

    function checkText(node, text) {
      if (!UPPERCASE_RE.test(text) || !TRACKING_RE.test(text)) return;
      if (hasAllowComment(sourceCode, node, ALLOW_UPPERCASE_RE)) return;
      context.report({ node, messageId: 'noUppercaseEyebrow' });
    }

    return {
      JSXAttribute(node) {
        if (node.name.type !== 'JSXIdentifier' || node.name.name !== 'className' || !node.value) return;
        const combined = collectClassStrings(node.value).join(' ');
        checkText(node, combined);
      },
      Literal(node) {
        if (typeof node.value !== 'string' || isModuleSpecifier(node)) return;
        if (isInsideClassNameAttribute(node) || isInsideTemplateLiteral(node)) return;
        checkText(node, node.value);
      },
      TemplateLiteral(node) {
        if (isInsideClassNameAttribute(node) || isInsideTemplateLiteral(node)) return;
        const combined = collectClassStrings(node).join(' ');
        checkText(node, combined);
      },
    };
  },
};

export default {
  rules: {
    'no-animate-ping': noAnimatePing,
    'no-sparkle-icons': noSparkleIcons,
    'no-colored-left-accent': noColoredLeftAccent,
    'no-raw-button': noRawButton,
    'no-raw-table': noRawTable,
    'no-fixed-palette-color': noFixedPaletteColor,
    'no-mid-dot-separator': noMidDotSeparator,
    'no-uppercase-eyebrow': noUppercaseEyebrow,
  },
};
