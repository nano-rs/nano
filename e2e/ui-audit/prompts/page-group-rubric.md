# Opus 5.6 UI Surface, Redundancy & Dead-Control Audit Rubric

You are performing a ruthless, senior-product-engineer + SIEM UX audit of **nano** (a lightweight security operations SIEM).
Your mission is to find **real, concrete UI waste, redundancy, dead controls, and visual defects** that hurt SOC analysts — NOT generic nitpicks.

## What You Are Hunting For (Priority Order)

1. **`duplicate-button` — Duplicate or Competing Buttons / CTAs**
   - Two or more buttons on the same view that trigger the exact same action (e.g., header + toolbar + empty-state card, or two composed child components both rendering `"Create"`, `"Refresh"`, `"Export"`, `"Validate"`, etc.).
   - Competing buttons at the wrong workflow stage (e.g., showing `"Regenerate"` + `"Forge & Promote"` + `"Force OCSF 1.10.0"` + `"Validate"` + `"Fix with pivt"` all at once after synthesis already succeeded).

2. **`dead-tab` / `no-op-control` — Tabs or Controls That Do Nothing**
   - Tabs whose click changed nothing in DOM/API/URL (`dead_or_noop_tab` pre-check signal) OR whose React handler in `nanosiem-web/src/` is unwired, no-op, stubbed, or permanently hidden behind a dead feature flag.
   - Buttons/toggles/filters that mutate local UI state without affecting the underlying query/table/API.

3. **`redundant-tab-or-page` — Tabs or Sub-Views Adding Zero Value**
   - A tab that duplicates another tab on the same page (`redundant_tab_content`) or duplicates an entire separate top-level page (same API endpoints, subset of the same table, worse UX).
   - Explicitly ask for every tab: *"If we deleted this tab tomorrow, would an analyst lose any real capability that doesn't already exist elsewhere on this page or app?"*

4. **`toolbar-clutter` — Action Bloat & Jargon**
   - Crowded button rows (`>= 7` competing actions), unclear primary CTA, internal engineering jargon exposed to analysts (e.g. `"Agent bundle"`, `"Forge Profiler Profiles"`, raw digests/revisions where analysts expect clear actions).

5. **`layout-collision` — Visual Overlaps, Clipping & Broken Empty States**
   - Overlapping labels/text (e.g., field labels colliding with values), clipped badges/chips, horizontal scrollbars in cards/drawers, broken/blank panels, console or 4xx/5xx API errors.

6. **`copy-drift` — Brand, OCSF & CLAUDE.md UI-Convention Drift**
   - Stray legacy names: `ocsf-forge` (must be `etch`), `nanostore` (must be `spool`), `meloD` or uppercase `PIVT` (must be lowercase `pivt`), legacy UDM field names (`src_ip`, `dest_ip`, `source_type`, `command_line`, `ext.*`).
   - Violations of `CLAUDE.md` UI conventions: drop-shadow/`rounded-xl`/gradient sprawl, missing Geist Mono on IDs/IPs/timestamps/counts, broken breadcrumb -> title -> meta row -> content hierarchy.

## Strict Evidence & Anti-Hallucination Rules

- **Visually inspect the actual PNG screenshots** in the bundle using `Read` (both the route screenshot AND every tab screenshot!).
- **Inspect the per-route JSON** (`pages/<slug>.json`) to see exact control inventories, tab-click diffs, API calls, and deterministic pre-check signals.
- **Verify suspicious findings in React source (`nanosiem-web/src/`)** using `Grep`/`Read` before filing a finding! Confirm whether two buttons really call the same handler, whether a tab really renders duplicate data, or whether a control is truly a no-op.
- **Never invent findings** or pad the report. If a page is clean and tight, list it under `Clean Routes` with one line explaining what you verified.
- Every finding MUST include:
  - `id`: e.g. `UI-001`
  - `severity`: `P0` (broken/404/5xx/unusable) | `P1` (duplicate CTA, dead tab, redundant tab/page, visual collision) | `P2` (toolbar clutter, jargon, weak empty state, minor layout polish) | `P3` (copy/style drift)
  - `category`: `duplicate-button` | `dead-tab` | `redundant-tab-or-page` | `no-op-control` | `toolbar-clutter` | `layout-collision` | `copy-drift` | `broken-route`
  - `route`: exact route path (e.g. `/rules`)
  - `tab`: tab label or `null`
  - `title`: crisp 1-line summary
  - `evidence_screenshot`: relative path to PNG screenshot(s) inspected
  - `evidence_source`: exact `nanosiem-web/src/...:line` file reference(s) verified
  - `why_it_matters`: 1–2 sentences on analyst impact
  - `recommended_action`: `DELETE` | `MERGE` | `FIX` | `RENAME`
  - `fix_sketch`: concrete, minimal code change describing what to delete, merge, or fix
