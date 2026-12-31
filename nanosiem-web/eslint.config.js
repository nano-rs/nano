import js from '@eslint/js';
import globals from 'globals';
import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import tseslint from 'typescript-eslint';

import infoTipPlugin from './eslint-rules/info-tip.mjs';
import noUiSlopPlugin from './eslint-rules/no-ui-slop.mjs';
import { loadRatchet } from './eslint-rules/ui-ratchet.mjs';

const nanoPlugin = {
  rules: {
    ...infoTipPlugin.rules,
    ...noUiSlopPlugin.rules,
  },
};

// Untouched legacy colored left-border accent files ratcheted at their current
// counts so counts can only fall as Wave 3 cleanups land (Wave 1.8).
const LEGACY_LEFT_ACCENT_RATCHET = {
  'src/components/matches/MatchesList.tsx': 1,
  'src/components/pipelines/PipelineSteps.tsx': 1,
  'src/components/rule-editor/TestDrawer.tsx': 1,
  'src/components/search/TreeVisualization.tsx': 1,
  'src/enterprise/components/detection/editor/AiTriageHintsEditor.tsx': 1,
  'src/enterprise/components/notebook/NotebookShareDialog.tsx': 1,
  'src/enterprise/pages/TuningDashboard.tsx': 1,
};

const UI_RATCHET = loadRatchet();

export default tseslint.config(
  { ignores: ['dist'] },
  {
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    files: ['**/*.{ts,tsx}'],
    languageOptions: {
      ecmaVersion: 2020,
      globals: globals.browser,
    },
    plugins: {
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      'react-refresh/only-export-components': [
        'warn',
        { allowConstantExport: true },
      ],
    },
  },
  {
    // NAN-3591: a bare <input type="checkbox"> renders the OS-native widget,
    // which clashes with the dense design system. Use
    // `@/components/ui/checkbox` instead. A deliberately styled custom
    // checkbox (visually hidden input + styled sibling) may opt out with an
    // inline `eslint-disable-next-line no-restricted-syntax` and a reason.
    files: ['src/**/*.tsx'],
    ignores: ['src/components/ui/**'],
    rules: {
      'no-restricted-syntax': [
        'error',
        {
          selector:
            "JSXOpeningElement[name.name='input']:has(JSXAttribute[name.name='type']:matches([value.value='checkbox'], [value.expression.value='checkbox']))",
          message:
            'Native checkboxes render with the OS style. Use <Checkbox> from @/components/ui/checkbox.',
        },
      ],
    },
  },
  {
    // NAN-5796: help tips go through the shared <InfoTip>, and an InfoTip
    // never sits inside a heading or label. See eslint-rules/info-tip.mjs.
    files: ['src/**/*.tsx'],
    ignores: ['src/components/ui/info-tip.tsx'],
    plugins: { nano: nanoPlugin },
    rules: {
      'nano/no-hand-built-info-tip': 'error',
    },
  },
  {
    // Wave 1.8 deslop-ui guard: hard bans on pulsing `animate-ping`, decorative
    // sparkle icons, and new colored left-border accents; warnings on bare JSX
    // middle-dot separators and all-caps tracked eyebrows. See
    // eslint-rules/no-ui-slop.mjs and CLAUDE.md "## UI conventions".
    files: ['src/**/*.{ts,tsx}'],
    ignores: ['**/*.test.{ts,tsx}', '**/*.spec.{ts,tsx}', '**/__tests__/**'],
    plugins: { nano: nanoPlugin },
    rules: {
      'nano/no-animate-ping': 'error',
      'nano/no-sparkle-icons': 'error',
      'nano/no-colored-left-accent': [
        'error',
        { maxPerFile: LEGACY_LEFT_ACCENT_RATCHET },
      ],
      'nano/no-fixed-palette-color': [
        'error',
        { maxPerFile: UI_RATCHET['no-fixed-palette-color'] },
      ],
      'nano/no-mid-dot-separator': 'warn',
      'nano/no-uppercase-eyebrow': 'warn',
    },
  },
  {
    // NAN-6262: new buttons use the shared <Button>. Legacy counts are capped
    // per file and only fall; see eslint-rules/ui-ratchet.mjs.
    files: ['src/**/*.tsx'],
    ignores: ['src/components/ui/**', '**/*.test.tsx', '**/*.spec.tsx', '**/__tests__/**'],
    plugins: { nano: nanoPlugin },
    rules: {
      'nano/no-raw-button': ['error', { maxPerFile: UI_RATCHET['no-raw-button'] }],
    },
  },
  {
    // NAN-6290: new tables use the shared <Table> from @/components/ui/table.
    // Legacy counts are capped per file and only fall; ui/table.tsx and
    // components/search/** are exempt. See eslint-rules/ui-ratchet.mjs.
    files: ['src/**/*.tsx'],
    ignores: [
      'src/components/ui/table.tsx',
      'src/components/search/**',
      '**/*.test.tsx',
      '**/*.spec.tsx',
      '**/__tests__/**',
    ],
    plugins: { nano: nanoPlugin },
    rules: {
      'nano/no-raw-table': ['error', { maxPerFile: UI_RATCHET['no-raw-table'] }],
    },
  }
);
