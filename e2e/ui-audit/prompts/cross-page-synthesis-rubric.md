# Opus 5.6 Cross-Page UI Redundancy Synthesis Rubric

You have completed (or received) per-domain UI audit reports for **nano** plus `cross-page-graph.json` and `precheck-summary.md`.

Your job in this final synthesis pass is to:
1. **Hunt Cross-Page Redundancies**: Inspect `cross-page-graph.json` (`sharedEndpoints` and `overlapPairs`) and verify in `nanosiem-web/src/` whether any top-level page or tab duplicates another page's functionality and should be **merged or deleted** (e.g., two different nav entries or tabs serving the exact same `/api/...` resource without a distinct analyst job-to-be-done).
2. **Deduplicate & Rank Findings**: Merge duplicate findings across domain reports, assign sequential IDs (`UI-001`, `UI-002`, ...), and sort strictly by severity (`P0` -> `P1` -> `P2` -> `P3`).
3. **Write BOTH Deliverables** to the exact output paths requested:
   - **`audit-report.md`**:
     - Executive summary with counts by severity & category (`DELETE` / `MERGE` / `FIX` / `RENAME` breakdown)
     - **Top Quick Wins (Delete/Merge Candidates)** — the highest-impact clutter/redundancy removals Dan can ship immediately
     - Full findings grouped by severity (`P0`, `P1`, `P2`, `P3`), each citing screenshot path, React `nanosiem-web/src/...:line`, and concrete fix sketch
     - **Cross-Page Overlap Verdict** (which overlapping routes/tabs are legitimately distinct vs redundant)
     - **Clean Routes Verified** (1-line summary of routes audited with zero issues)
   - **`audit-findings.json`**:
     ```json
     {
       "schemaVersion": 1,
       "model": "claude-opus-5-6",
       "generatedAt": "ISO-8601",
       "summary": { "total": 0, "p0": 0, "p1": 0, "p2": 0, "p3": 0, "byCategory": {}, "byAction": {} },
       "findings": [
         {
           "id": "UI-001",
           "severity": "P1",
           "category": "duplicate-button",
           "route": "/example",
           "tab": null,
           "title": "...",
           "evidence_screenshot": ["screenshots/example.png"],
           "evidence_source": ["nanosiem-web/src/pages/Example.tsx:42"],
           "why_it_matters": "...",
           "recommended_action": "DELETE",
           "fix_sketch": "..."
         }
       ],
       "cleanRoutes": ["/"]
     }
     ```
