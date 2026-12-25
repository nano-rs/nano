# nano Design System — Typography, Color & Surface Guide

> Single source of truth for `nanosiem-web` UI typography, semantic tokens, and restraint rules.
> Aligned with `CLAUDE.md` ("UI conventions") and `src/index.css` (all 11 themes: 3 light, 8 dark).

---

## Typography

### Font Families

| Role | Family | CSS Token | Use |
|---|---|---|---|
| Sans (UI text) | **Geist** | `--font-sans` | Page titles, section labels, table headers, body text, buttons, menus, descriptions, status text |
| Mono (literal data) | **Geist Mono** | `--font-mono` | Literal machine values only: IDs, IPs, hashes, rule names, timestamps, nPL/SQL queries, code, aligned table counts |

**Rules:**
- Never use `font-mono` for labels, buttons, menus, sentences, or counts inside prose.
- Operator ligatures are disabled globally (`font-variant-ligatures: none` in `src/index.css`) so `!=`, `<=`, `>=`, `==`, `=>` always render verbatim in nPL and log data.
- Use `tabular-nums` (`font-variant-numeric: tabular-nums`) on numeric table columns, timestamps, and counters so digits align vertically.

### Five-Step Type Scale

Every text element in the app maps to one of five steps:

| Step | Tailwind class | Line height | Typical weight | Context |
|---|---|---|---|---|
| **20px** | `text-[20px]` | `leading-tight` (1.25) | `font-semibold` (`tracking-tight`) | Page titles (`PageHeader` `h1`) |
| **13px** | `text-[13px]` | `leading-5` | `font-semibold` / `font-medium` | Dialog titles, primary row titles, emphasized prose (`DetailSheet` uses `14px` title) |
| **12px** | `text-[12px]` | `leading-[1.45]` | `font-normal` / `font-medium` | Standard body text, buttons, form controls, table cells, tabs |
| **11px** | `text-[11px]` | `leading-4` | `font-medium` / `font-normal` | Section labels (`SectionLabel`), table column headers (`TableHead`, `SortHeader`), field hints, status/severity text, meta rows (`MetaRow`) |
| **10.5px** | `text-[10.5px]` | `leading-4` | `font-normal` / `font-medium` | Compact mono literals (IDs, timestamps, counts), breadcrumbs, dense metadata |

### Sentence-Case Labels

All UI labels, section headings, table headers, tabs, and status indicators use **sentence-case Geist sans** (`text-[11px] font-medium text-muted-foreground` for headings/headers).

- **Do not** use `uppercase` with wide letter-spacing (`tracking-[0.12em]`) for section headers, field labels, or table columns.
- **Do not** add eyebrow labels above page titles or group headings.
- **Do not** join metadata facts with middle dots (`·`) or pipes (`|`) — space items with `MetaRow` (`gap-x-4 gap-y-1`).

---

## Color Tokens

`src/index.css` defines 11 themes (`:root` light, `.paper`, `.catppuccin-latte`, `.dark`, `.matte`, `.mono`, `.dark-pink`, `.dark-violet`, `.dark-emerald`, `.dark-amber`, `.catppuccin-mocha`) tested for token parity and WCAG AA contrast (`npm run test:theme-parity`, `npm run test:theme-tokens`).

Always use semantic tokens — **never** hardcode hex values or raw Tailwind palette colors (`bg-emerald-500`, `text-amber-700`, `border-red-500`) in UI components.

### Surface & Text Tokens

| Token | Tailwind utility | Usage |
|---|---|---|
| `--background` | `bg-background` | Page canvas |
| `--card` / `--panel` | `bg-card`, `bg-panel` | Content surfaces and panels |
| `--popover` | `bg-popover` | Overlays (dialogs, sheets, popovers, dropdowns, toasts) |
| `--muted` / `--accent` | `bg-muted`, `bg-accent` | Subtle fills, hover/selected backgrounds (**surface tokens only — never use as `text-*`**) |
| `--foreground` | `text-foreground` | Primary readable text |
| `--fg-2` | `text-fg-2` | Secondary emphasis text (e.g. medium severity, active metadata) |
| `--muted-foreground` | `text-muted-foreground` | Labels, hints, breadcrumbs, table headers, secondary metadata |
| `--border` / `--border-2` | `border-border`, `border-border-2` | Single `1px` hairlines and emphasized dividers |
| `--primary` / `--primary-foreground` | `bg-primary`, `text-primary`, `text-primary-foreground` | Primary button (one per view), active tab indicator, links, informational highlights |

### Semantic Status Tokens

| Meaning | Token | Tailwind utilities | Usage |
|---|---|---|---|
| Neutral / default | `--muted-foreground` | `text-muted-foreground` | Default/normal states (plain text, no badge box) |
| Healthy / success | `--success` (`--good`) | `text-success`, `bg-success` | Resolved, healthy, passing checks (`StatusText tone="success"`) |
| Warning / attention | `--warning` (`--warn`) | `text-warning`, `bg-warning` | Degraded, pending, high severity (`StatusText tone="warning"`) — verified ≥ 4.5:1 across all 11 themes |
| Danger / critical | `--destructive` (`--danger`) | `text-destructive`, `bg-destructive` | Failures, errors, critical severity (`StatusText tone="danger"`) |
| Info / active | `--primary` | `text-primary`, `bg-primary` | Active/in-progress state (`StatusText tone="info"`) |
| AI / pivt | `--ai`, `--ai-muted` | `text-ai`, `border-ai-border`, `bg-ai-bg-subtle` | Ambient AI assistant (pivt) controls and editors |

---

## Surfaces, Borders, Density & Motion

- **Row density**: `24–28px` compact rows in tables and lists.
- **Borders**: single `1px solid var(--border)`. Never nest bordered boxes inside bordered boxes. Never use a colored left border as a decorative or status accent.
- **Radius**: `rounded-md` (`5px`) for cards/inputs/buttons, `rounded-sm` (`3px`) for small badges/chips. Avoid `rounded-xl+` or `rounded-full` tab pills.
- **Shadows**: none on page surfaces, cards, buttons, badges, or tabs. Shadows are reserved exclusively for overlays (`Dialog`, `DetailSheet`, `Popover`, `DropdownMenu`, `Tooltip`, `Toast`).
- **Icons**: stroke-only (`24×24` viewBox, `strokeWidth={1.5}`). Never add decorative icons or sparkle icons.
- **Badges & color restraint**: show a badge or semantic color only for an exception the user needs to notice — never for normal/default states or plain metadata. Never repeat the same count in both KPI tiles and filter controls.
- **Motion**: no pulsing status dots (`animate-ping` / decorative `animate-pulse`), no scanlines, no decorative glows or gradients.
  - **Allowed exceptions**: skeleton shimmer (`Skeleton`), loading spinners (`LoadingIcon`), tree and reply indent lines, SOAR run-state hatch patterns, and editor lint markers.

---

## Shared UI Primitives

Build new views from these canonical primitives in `src/components/ui/`:

| Primitive | File | Purpose |
|---|---|---|
| `PageHeader`, `MetaRow` | `page-header.tsx` | Page `breadcrumb → title → optional gap-spaced meta → actions` |
| `SectionLabel` | `section-label.tsx` | Sentence-case `11px` medium muted section heading (`h2`/`h3`/`div`/`label`) |
| `StatusText` | `status-text.tsx` | Plain text + optional subtle static dot, using semantic tokens |
| `SeverityBadge` | `status-text.tsx` | Calm severity indicator: muted for `info`/`low`, subtle for `medium`, semantic `--warning`/`--destructive` only for `high`/`critical` |
| `SortHeader` | `sort-header.tsx` | Accessible sortable `<th>` (`aria-sort`, button, sentence-case, zero layout shift) |
| `Tabs` (`TabsList`, `TabsTrigger`) | `tabs.tsx` | Flat underlined active-indicator tabs (no pill boxes or shadows) |
| `Table` (`TableHead`, `TableCell`) | `table.tsx` | Compact SIEM table with sentence-case `11px` column heads |
| `DetailSheet`, `FormSheet` | `detail-sheet.tsx` | Canonical right-side flyouts (`sm`/`md`/`lg`/`xl` = `420`/`560`/`760`/`960`) |
| `ConfirmDialog` | `confirm-dialog.tsx` | Centered confirmation and destructive-action dialog |
| `InfoTip`, `Term`, `FieldName` | `info-tip.tsx`, `term.tsx`, `field-label.tsx` | Tooltips, glossary terms, and OCSF / `unmapped.*` field labels |
| `Skeleton` | `skeleton.tsx` | Neutral `bg-muted/60` loading placeholder |

---

## Syntax Highlighting (nPL & OCSF)

Syntax colors are defined per theme in `src/index.css` (`--syntax-*`) for OCSF field paths (`src_endpoint.ip`, `actor.user.name`, `class_uid`, `process.cmd_line`) and nPL piped queries.

| Role | CSS Token | Examples |
|---|---|---|
| Keywords | `--syntax-keyword` | `AND`, `OR`, `NOT`, `by`, `as` |
| Commands / Functions | `--syntax-function`, `--syntax-eval-function` | `stats`, `where`, `timechart`, `cidr_match` |
| Strings | `--syntax-string` | `"10.1.6.176"`, `"jdoe"` |
| OCSF fields | `--syntax-field` | `src_endpoint.ip`, `actor.user.name`, `class_uid` |
| Operators | `--syntax-operator`, `--syntax-arithmetic` | `=`, `!=`, `>`, `+` |
| Pipe character | `--syntax-pipe` | `\|` |
| Numbers | `--syntax-number` | `3002`, `100` |
| Regex / Wildcard | `--syntax-regex`, `--syntax-wildcard` | `/admin.*/`, `*.exe` |
| Comments | `--syntax-comment` | `// comment` (verified ≥ 4.5:1 contrast across all 11 themes) |

---

## SIEM Severity Mapping

Rendered through `SeverityBadge` (never all-caps, never relying on color alone):

| Severity | Label | Visual treatment |
|---|---|---|
| `critical` | Critical | Semantic `--destructive` emphasis (`text-destructive`, static dot; optional `prominent` tinted border on headers) |
| `high` | High | Semantic `--warning` emphasis (`text-warning`, static dot; optional `prominent` tinted border on headers) |
| `medium` | Medium | Subtle text (`text-fg-2`), no box |
| `low` | Low | Plain muted text (`text-muted-foreground`), no box |
| `info` | Info | Plain muted text (`text-muted-foreground`), no box |
