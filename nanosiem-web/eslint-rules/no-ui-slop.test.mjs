// SPDX-License-Identifier: AGPL-3.0-or-later

// Wave 1.8 deslop-ui lint rule tests (eslint-rules/no-ui-slop.mjs).
// Uses `node:test` so both `node --test` and `npm run test:node` run it directly.

import { after, describe, it } from 'node:test';
import { RuleTester } from 'eslint';
import plugin from './no-ui-slop.mjs';

RuleTester.describe = describe;
RuleTester.it = it;
RuleTester.afterAll = after;

const tester = new RuleTester({
  languageOptions: {
    ecmaVersion: 2022,
    sourceType: 'module',
    parserOptions: { ecmaFeatures: { jsx: true } },
  },
});

tester.run('no-animate-ping', plugin.rules['no-animate-ping'], {
  valid: [
    { code: 'const A = () => <span className="h-1.5 w-1.5 rounded-full bg-success" />;' },
    { code: 'const A = () => <span className="animate-spin h-3 w-3" />;' },
    { code: 'const A = () => <div className="animate-pulse bg-muted" />;' },
    { code: 'const ping = "status-ping-ok";' },
  ],
  invalid: [
    {
      code: 'const A = () => <span className="absolute inset-0 animate-ping rounded-full opacity-50" />;',
      errors: [{ messageId: 'noPing' }],
    },
    {
      code: 'const cls = cn("rounded-full", active && "animate-ping");',
      errors: [{ messageId: 'noPing' }],
    },
    {
      code: 'const A = () => <span className={`inline-flex ${live ? "animate-ping" : ""}`} />;',
      errors: [{ messageId: 'noPing' }],
    },
    {
      code: 'const A = () => <span className={`animate-ping ${tone}`} />;',
      errors: [{ messageId: 'noPing' }],
    },
  ],
});

tester.run('no-sparkle-icons', plugin.rules['no-sparkle-icons'], {
  valid: [
    { code: "import { Hammer, ShieldCheck } from 'lucide-react';\nconst A = () => <Hammer />;" },
    { code: "import * as Icons from 'lucide-react';\nconst A = () => <Icons.ShieldCheck />;" },
    { code: "import { PivtIcon } from '@/components/icons/PivtIcon';\nconst A = () => <PivtIcon />;" },
  ],
  invalid: [
    {
      code: "import { Sparkles } from 'lucide-react';\nconst A = () => <Sparkles />;",
      errors: [{ messageId: 'noSparkle', data: { name: 'Sparkles' } }],
    },
    {
      code: "import { Sparkle as Magic } from 'lucide-react';\nconst A = () => <Magic />;",
      errors: [{ messageId: 'noSparkle', data: { name: 'Sparkle' } }],
    },
    {
      code: "import { IconSparkles } from '@tabler/icons-react';\nconst A = () => <IconSparkles />;",
      errors: [{ messageId: 'noSparkle', data: { name: 'IconSparkles' } }],
    },
    {
      code: "import * as Icons from 'lucide-react';\nconst A = () => <Icons.Sparkles />;",
      errors: [{ messageId: 'noSparkle', data: { name: 'Sparkles' } }],
    },
    {
      code: "import * as Icons from 'lucide-react';\nconst Icon = Icons.Sparkle;",
      errors: [{ messageId: 'noSparkle', data: { name: 'Sparkle' } }],
    },
  ],
});

tester.run('no-colored-left-accent', plugin.rules['no-colored-left-accent'], {
  valid: [
    // Neutral border / tree indent is allowed.
    { code: 'const A = () => <p className="border-l-2 border-border pl-2 text-fg-3">quote</p>;' },
    { code: 'const A = () => <div className="border-l border-border pl-3" />;' },
    { code: 'const A = () => <button className="border-l-2 border-l-transparent hover:bg-muted" />;' },
    // Explicit tree/reply indent opt-out comment (single-line and multi-line JSX).
    {
      code: 'const A = () => (\n  /* deslop-allow: indent */\n  <div className="border-l-2 border-primary/40 pl-3" />\n);',
    },
    {
      code: 'const A = () => (\n  <div>\n    {/* deslop-allow: indent */}\n    <div\n      data-testid="reply"\n      className="border-l-2 border-primary/40 pl-3"\n    />\n  </div>\n);',
    },
    // Background fill for selection without left accent.
    { code: 'const A = () => <button className="bg-primary/10 text-foreground" />;' },
    // Legacy ratchet file at or below its baseline cap.
    {
      code: 'const A = () => <div className="border-l-2 border-primary bg-primary/10" />;',
      filename: '/repo/nanosiem-web/src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
    },
  ],
  invalid: [
    {
      code: 'const A = () => <div className="space-y-1 border-l-2 border-yellow-500/50 pl-3" />;',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    {
      code: 'const A = () => <div className="border-l-4 border-destructive bg-destructive/5" />;',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    {
      code: 'const A = () => <button className={cn("border-l-2 px-3", selected ? "border-l-primary bg-primary/5" : "border-l-transparent")} />;',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    {
      code: 'const A = () => <button className={cn("border-l-2", selected && "border-l-[var(--primary)]")} />;',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    {
      code: 'const A = () => <div className={`pl-2.5 border-l-2 ${accentClass}`} />;',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    {
      code: 'const CARD = "rounded-md border-l-2 border-amber-500 p-2";',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    // Literal inside a standalone template literal is reported once, not twice.
    {
      code: 'const cls = `${ok ? "border-l-2 border-primary" : ""}`;',
      errors: [{ messageId: 'noLeftAccent' }],
    },
    // Exceeding the legacy ratchet cap reports the new addition.
    {
      code: 'const A = () => (<><div className="border-l-2 border-primary" /><div className="border-l-2 border-destructive" /></>);',
      filename: '/repo/nanosiem-web/src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
      errors: [{ messageId: 'noLeftAccent' }],
    },
  ],
});

tester.run('no-mid-dot-separator', plugin.rules['no-mid-dot-separator'], {
  valid: [
    { code: 'const A = () => <div className="flex gap-3"><span>5 rows</span><span>2 cols</span></div>;' },
    { code: 'const A = () => <h2>etch · Auto-Parser</h2>;' },
    { code: 'const A = () => <span>—</span>;' },
    {
      code: 'const A = () => (\n  /* deslop-allow: mid-dot */\n  <span>·</span>\n);',
    },
  ],
  invalid: [
    {
      code: 'const A = () => <div><span>5 rows</span><span className="text-muted-foreground/50">·</span><span>2 cols</span></div>;',
      errors: [{ messageId: 'noMidDot' }],
    },
    {
      code: 'const A = () => <div><span>a</span><span>{"·"}</span><span>b</span></div>;',
      errors: [{ messageId: 'noMidDot' }],
    },
  ],
});

tester.run('no-uppercase-eyebrow', plugin.rules['no-uppercase-eyebrow'], {
  valid: [
    { code: 'const A = () => <h2 className="text-[11px] font-medium text-muted-foreground">Details</h2>;' },
    { code: 'const A = () => <span className="uppercase">UTC</span>;' },
    { code: 'const A = () => <h1 className="tracking-[-0.015em] text-[20px]">Alerts</h1>;' },
    {
      code: 'const A = () => (\n  /* deslop-allow: uppercase */\n  <span className="uppercase tracking-wider">Legacy</span>\n);',
    },
  ],
  invalid: [
    {
      code: 'const A = () => <p className="font-mono text-[10px] uppercase tracking-wider text-muted-foreground">Last run</p>;',
      errors: [{ messageId: 'noUppercaseEyebrow' }],
    },
    {
      code: 'const A = () => <h3 className={cn("text-[10px] uppercase", "tracking-[0.12em]")}>Field diff</h3>;',
      errors: [{ messageId: 'noUppercaseEyebrow' }],
    },
    {
      code: 'const LABEL = "text-[10px] uppercase tracking-widest text-muted-foreground";',
      errors: [{ messageId: 'noUppercaseEyebrow' }],
    },
  ],
});

tester.run('no-raw-button', plugin.rules['no-raw-button'], {
  valid: [
    { code: 'const A = () => <Button size="xs">Copy</Button>;' },
    { code: 'const A = () => <div>{/* deslop-allow: raw-button - whole row opens the case */}\n<button className="w-full" /></div>;' },
    {
      code: 'const A = () => <div><button /><button /></div>;',
      filename: 'src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 2 } }],
    },
  ],
  invalid: [
    { code: 'const A = () => <button type="button">Copy</button>;', errors: [{ messageId: 'noRawButton' }] },
    {
      code: 'const A = () => <div><button /><button /><button /></div>;',
      filename: '/repo/nanosiem-web/src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 2 } }],
      errors: [{ messageId: 'noRawButton', data: { count: '3', max: '2' } }],
    },
    {
      // A cap belongs to one file; it does not leak to others.
      code: 'const A = () => <button />;',
      filename: 'src/pages/New.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 2 } }],
      errors: [{ messageId: 'noRawButton' }],
    },
  ],
});

tester.run('no-raw-table', plugin.rules['no-raw-table'], {
  valid: [
    { code: 'const A = () => <Table density="compact"><TableBody /></Table>;' },
    { code: 'const A = () => <div>{/* deslop-allow: raw-table - spreadsheet cell grid */}\n<table className="w-full" /></div>;' },
    {
      code: 'const A = () => <div><table /></div>;',
      filename: 'src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
    },
  ],
  invalid: [
    { code: 'const A = () => <table className="w-full" />;', errors: [{ messageId: 'noRawTable' }] },
    {
      code: 'const A = () => <div><table /><table /></div>;',
      filename: '/repo/nanosiem-web/src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
      errors: [{ messageId: 'noRawTable', data: { count: '2', max: '1' } }],
    },
    {
      // A cap belongs to one file; it does not leak to others.
      code: 'const A = () => <table />;',
      filename: 'src/pages/New.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
      errors: [{ messageId: 'noRawTable' }],
    },
  ],
});

tester.run('no-fixed-palette-color', plugin.rules['no-fixed-palette-color'], {
  valid: [
    { code: 'const A = () => <span className="text-success bg-warning/10 border-border" />;' },
    { code: 'const A = () => <span className="text-accent-purple gap-500 z-50" />;' },
    { code: "import x from './text-red-500';" },
    { code: '/* deslop-allow: palette - brand logo */\nconst c = "text-red-500";' },
    {
      code: 'const c = "text-red-500";',
      filename: 'src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
    },
  ],
  invalid: [
    {
      code: 'const A = () => <span className="text-red-500 dark:hover:bg-violet-500/10" />;',
      errors: [
        { messageId: 'noFixedPaletteColor', data: { name: 'text-red-500', count: '2', max: '0' } },
        { messageId: 'noFixedPaletteColor', data: { name: 'bg-violet-500', count: '2', max: '0' } },
      ],
    },
    {
      code: 'const c = `border-l-sky-950 ${x}`;',
      errors: [{ messageId: 'noFixedPaletteColor' }],
    },
    {
      // Counted per class, so an allowed string cannot quietly grow.
      code: 'const c = "text-red-500 bg-red-50";',
      filename: 'src/pages/Legacy.tsx',
      options: [{ maxPerFile: { 'src/pages/Legacy.tsx': 1 } }],
      errors: [{ messageId: 'noFixedPaletteColor' }],
    },
  ],
});
