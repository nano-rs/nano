#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Opus 5.6 UI Surface, Redundancy & Dead-Control Audit Orchestrator.
//
// Stage 1: Crawls a live nano UI via `crawl.mjs` (or reuses `--bundle <dir>`) to
//          capture screenshots, interactive DOM control inventories, active tab-click
//          diffs, layout collisions, and cross-page API overlap graphs.
// Stage 2: Runs Claude Code on Opus 5.6 (`--model opus`) to visually inspect the
//          screenshots + verify React TSX handlers in `nanosiem-web/src/`:
//          - `--runner herdr`      : splits a sibling Herdr pane (`--no-focus`), launches
//                                    `claude --model opus`, and coordinates via `herdr agent`
//          - `--runner claude-cli` : runs headless `claude -p --model opus` per route group
//                                    plus a final cross-page synthesis pass (great for CI/overnight)

import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../..');

function parseArgs(argv) {
  const opts = {
    runner: 'auto', // auto | herdr | claude-cli | crawl-only
    model: 'opus', // resolves to claude-opus-5-6 in Claude Code CLI
    effort: 'high',
    edition: 'enterprise',
    group: null,
    routes: null,
    maxTabs: 10,
    concurrency: 2,
    timeoutMs: 900_000,
    maxBudgetUsd: null,
    closePane: false,
    bundle: null,
    baseUrl: null,
    credsFile: null,
    sessionFile: null,
    outDir: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!a.startsWith('--')) continue;
    const k = a.slice(2);
    if (k === 'close-pane') {
      opts.closePane = true;
      continue;
    }
    const v = argv[i + 1];
    i += 1;
    switch (k) {
      case 'runner':
        opts.runner = v;
        break;
      case 'model':
        opts.model = v;
        break;
      case 'effort':
        opts.effort = v;
        break;
      case 'base-url':
        opts.baseUrl = v;
        break;
      case 'bundle':
        opts.bundle = v;
        break;
      case 'out':
        opts.outDir = v;
        break;
      case 'creds-file':
        opts.credsFile = v;
        break;
      case 'session-file':
        opts.sessionFile = v;
        break;
      case 'edition':
        opts.edition = v;
        break;
      case 'group':
        opts.group = v;
        break;
      case 'routes':
        opts.routes = v;
        break;
      case 'max-tabs':
        opts.maxTabs = Number(v) || 10;
        break;
      case 'concurrency':
        opts.concurrency = Math.max(1, Math.min(4, Number(v) || 2));
        break;
      case 'timeout-ms':
        opts.timeoutMs = Math.max(60_000, Number(v) || 900_000);
        break;
      case 'max-budget-usd':
        opts.maxBudgetUsd = v;
        break;
      default:
        break;
    }
  }
  return opts;
}

function runSyncJson(cmd, args, extraOpts = {}) {
  const out = execFileSync(cmd, args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    ...extraOpts,
  });
  return JSON.parse(out);
}

function runProcess(cmd, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      stdio: options.captureStdout ? ['pipe', 'pipe', 'pipe'] : 'inherit',
      cwd: options.cwd || REPO_ROOT,
      env: { ...process.env, ...(options.env || {}) },
    });
    let stdout = '';
    let stderr = '';
    if (options.captureStdout) {
      child.stdout.on('data', (d) => {
        stdout += d.toString();
      });
      child.stderr.on('data', (d) => {
        stderr += d.toString();
      });
    }
    if (options.stdinText && child.stdin) {
      child.stdin.write(options.stdinText);
      child.stdin.end();
    }
    child.on('error', reject);
    child.on('close', (code) => {
      if (code === 0) resolve({ stdout, stderr });
      else reject(new Error(`${cmd} exited with code ${code}: ${stderr.slice(0, 500)}`));
    });
  });
}

function buildGroupPrompt(groupName, entries, outDir, rubricText) {
  const groupReportMd = path.join(outDir, 'groups', `${groupName}.md`);
  const groupReportJson = path.join(outDir, 'groups', `${groupName}.json`);
  const routeLines = entries
    .map(
      (e) =>
        `- Route \`${e.route}\` -> JSON: \`${path.join(outDir, e.file)}\`, Screenshot: \`${path.join(outDir, e.screenshot)}\` (tabs=${e.tabCount}, precheck_signals=${e.signalCount})`,
    )
    .join('\n');

  return [
    rubricText,
    '',
    `## Assignment: Domain Group \`${groupName}\``,
    '',
    `Repository root: \`${REPO_ROOT}\``,
    `Forensic bundle root: \`${outDir}\``,
    `Pre-check summary: \`${path.join(outDir, 'precheck-summary.md')}\``,
    `Cross-page overlap graph: \`${path.join(outDir, 'cross-page-graph.json')}\``,
    '',
    '### Routes in Your Group',
    routeLines,
    '',
    '### Instructions',
    '1. Read `precheck-summary.md` and each route JSON file listed above.',
    '2. Visually inspect EVERY route screenshot PNG (and tab screenshots referenced inside each route JSON) with the `Read` tool.',
    '3. Whenever you suspect a duplicate button, dead/no-op tab, redundant tab/page, toolbar clutter, or layout collision, verify the underlying React TSX code in `nanosiem-web/src/` using `Grep` and `Read`.',
    `4. Write your complete domain findings in Markdown to \`${groupReportMd}\` AND structured JSON array of findings to \`${groupReportJson}\`.`,
    '5. Do NOT edit any repository source files — this is a read-only audit writing only inside the output directory.',
  ].join('\n');
}

function buildSingleHerdrPrompt(manifest, outDir, pageRubric, synthRubric) {
  const reportMd = path.join(outDir, 'audit-report.md');
  const reportJson = path.join(outDir, 'audit-findings.json');
  const routeList = Object.entries(manifest.groups || {})
    .map(
      ([g, entries]) =>
        `### ${g}\n${entries
          .map(
            (e) =>
              `- \`${e.route}\` (signals=${e.signalCount}, tabs=${e.tabCount}) — JSON: \`${path.join(outDir, e.file)}\`, PNG: \`${path.join(outDir, e.screenshot)}\``,
          )
          .join('\n')}`,
    )
    .join('\n\n');

  return [
    pageRubric,
    '',
    '---',
    '',
    synthRubric,
    '',
    '## Live Audit Bundle to Analyze',
    `- Target: \`${manifest.baseUrl}\``,
    `- Bundle directory: \`${outDir}\``,
    `- Pre-check summary: \`${path.join(outDir, 'precheck-summary.md')}\``,
    `- Cross-page overlap graph: \`${path.join(outDir, 'cross-page-graph.json')}\``,
    '',
    routeList,
    '',
    '## Required Deliverables',
    `1. Write the full prioritized Markdown audit report to: \`${reportMd}\``,
    `2. Write the structured JSON findings report to: \`${reportJson}\``,
    '3. Do NOT modify any repository files outside the bundle directory.',
    '4. When finished writing both files, reply with a concise 5-line summary (counts by P0/P1/P2/P3 + top 3 delete/merge wins) and both output file paths.',
  ].join('\n');
}

function resolveCanonicalPath(p) {
  const abs = path.resolve(p);
  try {
    return fs.realpathSync(abs);
  } catch {
    return abs;
  }
}

function isPathInsideDir(targetPath, parentDir) {
  const rel = path.relative(resolveCanonicalPath(parentDir), resolveCanonicalPath(targetPath));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

async function runViaHerdr(manifest, outDir, opts, pageRubric, synthRubric) {
  if (process.env.HERDR_ENV !== '1') {
    throw new Error(
      'Cannot use --runner herdr outside a Herdr-managed pane (HERDR_ENV is not 1). Use --runner claude-cli instead.',
    );
  }

  // Decide split direction based on caller pane geometry (per herdr/SKILL.md).
  let direction = 'right';
  if (process.env.HERDR_PANE_ID) {
    try {
      const layout = runSyncJson('herdr', ['pane', 'layout', '--pane', process.env.HERDR_PANE_ID]);
      const rect = layout?.result?.pane?.rect || layout?.result?.rect;
      if (rect && rect.cols && rect.rows && rect.cols < rect.rows * 2) {
        direction = 'down';
      }
    } catch {
      direction = 'right';
    }
  }

  const split = runSyncJson('herdr', [
    'pane',
    'split',
    '--current',
    '--direction',
    direction,
    '--cwd',
    REPO_ROOT,
    '--no-focus',
  ]);
  const paneId = split?.result?.pane?.pane_id;
  if (!paneId) {
    throw new Error(`herdr pane split did not return pane_id: ${JSON.stringify(split)}`);
  }

  const agentName = `ui-audit-${Date.now().toString(36).slice(-6)}`;
  console.log(`[ui-audit:herdr] spawned pane ${paneId}; starting Claude (${opts.model}, effort=${opts.effort}) as "${agentName}"`);

  const outDirInsideRepo = isPathInsideDir(outDir, REPO_ROOT);
  const claudeArgs = [
    '--model',
    opts.model,
    '--effort',
    opts.effort,
    ...(outDirInsideRepo ? [] : ['--add-dir', outDir]),
    '--allowedTools',
    'Read,Glob,Grep,Write',
  ];
  runSyncJson('herdr', [
    'agent',
    'start',
    agentName,
    '--kind',
    'claude',
    '--pane',
    paneId,
    '--timeout',
    '45000',
    '--',
    ...claudeArgs,
  ]);

  // If outDir lives outside REPO_ROOT, `--add-dir` can trigger Claude Code's
  // "Adding a new directory" confirmation menu; confirm it automatically before prompting.
  if (!outDirInsideRepo) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
      try {
        const screen = execFileSync(
          'herdr',
          ['agent', 'read', agentName, '--source', 'recent-unwrapped', '--lines', '40'],
          { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] },
        );
        if (screen.includes('Adding a new directory')) {
          console.log(
            `[ui-audit:herdr] detected "--add-dir" confirmation prompt for "${agentName}"; sending down + enter`,
          );
          execFileSync('herdr', ['agent', 'send-keys', agentName, 'down'], { stdio: 'ignore' });
          await new Promise((r) => setTimeout(r, 150));
          execFileSync('herdr', ['agent', 'send-keys', agentName, 'enter'], { stdio: 'ignore' });
          await new Promise((r) => setTimeout(r, 1000));
          break;
        }
      } catch {
        break;
      }
      if (attempt < 2) {
        await new Promise((r) => setTimeout(r, 400));
      }
    }
  }

  // Write the full prompt to a file inside outDir and instruct Opus to read & execute it
  // (keeps bracketed paste short, clean, and reproducible!).
  const promptPath = path.join(outDir, 'opus-audit-prompt.md');
  fs.writeFileSync(promptPath, buildSingleHerdrPrompt(manifest, outDir, pageRubric, synthRubric));

  const shortPrompt = `Read and execute every instruction in ${promptPath}. Inspect the captured screenshots and JSON inventories in ${outDir}, verify suspicious buttons/tabs in nanosiem-web/src/, and write the final deliverables to ${path.join(outDir, 'audit-report.md')} and ${path.join(outDir, 'audit-findings.json')}.`;

  console.log(`[ui-audit:herdr] submitting audit prompt (${promptPath}) and waiting up to ${Math.round(opts.timeoutMs / 1000)}s...`);
  const waitRes = runSyncJson(
    'herdr',
    ['agent', 'prompt', agentName, shortPrompt, '--wait', '--timeout', String(opts.timeoutMs)],
    { timeout: opts.timeoutMs + 30_000 },
  );

  const state = waitRes?.result?.agent?.state || waitRes?.result?.state || 'unknown';
  console.log(`[ui-audit:herdr] agent "${agentName}" settled in state: ${state}`);
  if (state === 'blocked') {
    const tail = execFileSync('herdr', ['agent', 'read', agentName, '--source', 'recent-unwrapped', '--lines', '40'], {
      encoding: 'utf8',
    });
    console.warn(`[ui-audit:herdr] agent is blocked (needs approval/input in pane ${paneId}):\n${tail}`);
  }

  if (opts.closePane) {
    try {
      execFileSync('herdr', ['pane', 'close', '--pane', paneId], { stdio: 'ignore' });
    } catch {
      // non-fatal
    }
  }
}

async function runViaClaudeCli(manifest, outDir, opts, pageRubric, synthRubric) {
  const groupsDir = path.join(outDir, 'groups');
  fs.mkdirSync(groupsDir, { recursive: true });

  const groups = Object.entries(manifest.groups || {}).filter(([, entries]) => entries.length > 0);
  console.log(`[ui-audit:claude-cli] auditing ${groups.length} route groups with model=${opts.model} effort=${opts.effort} (concurrency=${opts.concurrency})`);

  const runOneGroup = async ([groupName, entries]) => {
    const prompt = buildGroupPrompt(groupName, entries, outDir, pageRubric);
    const args = [
      '-p',
      '--model',
      opts.model,
      '--effort',
      opts.effort,
      '--add-dir',
      outDir,
      '--allowedTools',
      'Read,Glob,Grep,Write',
      '--output-format',
      'json',
    ];
    if (opts.maxBudgetUsd) {
      args.push('--max-budget-usd', String(opts.maxBudgetUsd));
    }
    console.log(`[ui-audit:claude-cli] -> group "${groupName}" (${entries.length} routes)...`);
    const { stdout } = await runProcess('claude', args, {
      captureStdout: true,
      stdinText: prompt,
      cwd: REPO_ROOT,
    });
    fs.writeFileSync(path.join(groupsDir, `${groupName}.claude-meta.json`), stdout);
    console.log(`[ui-audit:claude-cli] <- group "${groupName}" done`);
  };

  // Bounded concurrency queue
  let cursor = 0;
  const workers = Array.from({ length: Math.min(opts.concurrency, groups.length) }, async () => {
    while (cursor < groups.length) {
      const idx = cursor;
      cursor += 1;
      await runOneGroup(groups[idx]);
    }
  });
  await Promise.all(workers);

  // Final cross-page synthesis pass
  const reportMd = path.join(outDir, 'audit-report.md');
  const reportJson = path.join(outDir, 'audit-findings.json');
  const groupFiles = groups
    .map(([g]) => `- \`${path.join(groupsDir, `${g}.md`)}\` & \`${path.join(groupsDir, `${g}.json`)}\``)
    .join('\n');

  const synthPrompt = [
    synthRubric,
    '',
    '## Inputs to Synthesize',
    `- Pre-check summary: \`${path.join(outDir, 'precheck-summary.md')}\``,
    `- Cross-page overlap graph: \`${path.join(outDir, 'cross-page-graph.json')}\``,
    '### Domain Reports',
    groupFiles,
    '',
    '## Output Files to Write',
    `- Markdown report: \`${reportMd}\``,
    `- JSON report: \`${reportJson}\``,
    '',
    'Do not modify any repository files outside the output directory.',
  ].join('\n');

  console.log('[ui-audit:claude-cli] -> running cross-page synthesis pass...');
  const synthArgs = [
    '-p',
    '--model',
    opts.model,
    '--effort',
    opts.effort,
    '--add-dir',
    outDir,
    '--allowedTools',
    'Read,Glob,Grep,Write',
    '--output-format',
    'json',
  ];
  if (opts.maxBudgetUsd) {
    synthArgs.push('--max-budget-usd', String(opts.maxBudgetUsd));
  }
  const { stdout } = await runProcess('claude', synthArgs, {
    captureStdout: true,
    stdinText: synthPrompt,
    cwd: REPO_ROOT,
  });
  fs.writeFileSync(path.join(outDir, 'synthesis.claude-meta.json'), stdout);
  console.log(`[ui-audit:claude-cli] DONE -> ${reportMd} & ${reportJson}`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (!opts.bundle && !opts.baseUrl) {
    console.error(
      'Usage: node e2e/ui-audit/run-audit.mjs (--base-url <url> --out <dir> | --bundle <dir>) [--creds-file <creds.json> | --session-file <session.json>] [--runner auto|herdr|claude-cli|crawl-only] [--model opus] [--effort high] [--group <group>] [--routes /a,/b]',
    );
    process.exit(2);
  }

  const outDir = path.resolve(opts.outDir || opts.bundle || `/tmp/nano-ui-audit-${Date.now()}`);
  fs.mkdirSync(outDir, { recursive: true });

  // Stage 1: Crawl unless reusing an existing forensic bundle
  if (!opts.bundle) {
    const crawlArgs = [path.join(__dirname, 'crawl.mjs'), '--base-url', opts.baseUrl, '--out', outDir, '--edition', opts.edition, '--max-tabs', String(opts.maxTabs)];
    if (opts.credsFile) crawlArgs.push('--creds-file', opts.credsFile);
    if (opts.sessionFile) crawlArgs.push('--session-file', opts.sessionFile);
    if (opts.group) crawlArgs.push('--group', opts.group);
    if (opts.routes) crawlArgs.push('--routes', opts.routes);
    await runProcess(process.execPath, crawlArgs, { cwd: REPO_ROOT });
  }

  if (opts.runner === 'crawl-only') {
    console.log(`[ui-audit] crawl-only complete: ${outDir}`);
    return;
  }

  const manifestPath = path.join(outDir, 'manifest.json');
  if (!fs.existsSync(manifestPath)) {
    throw new Error(`Missing manifest.json in ${outDir}`);
  }
  const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  const pageRubric = fs.readFileSync(path.join(__dirname, 'prompts/page-group-rubric.md'), 'utf8');
  const synthRubric = fs.readFileSync(path.join(__dirname, 'prompts/cross-page-synthesis-rubric.md'), 'utf8');

  const effectiveRunner =
    opts.runner === 'auto' ? (process.env.HERDR_ENV === '1' ? 'herdr' : 'claude-cli') : opts.runner;

  if (effectiveRunner === 'herdr') {
    await runViaHerdr(manifest, outDir, opts, pageRubric, synthRubric);
  } else if (effectiveRunner === 'claude-cli') {
    await runViaClaudeCli(manifest, outDir, opts, pageRubric, synthRubric);
  } else {
    throw new Error(`Unknown --runner "${effectiveRunner}" (expected auto|herdr|claude-cli|crawl-only)`);
  }
}

main().catch((err) => {
  console.error('[ui-audit] fatal:', err?.message || err);
  process.exit(1);
});
