// SPDX-License-Identifier: AGPL-3.0-or-later

/**
 * NAN-5321: Deploy renders the ACTIVE (published) version, never the editor's
 * working draft (NAN-2293 / NAN-2304). Only a source that has never been
 * published deploys its working copy. The dialog must say which one ships.
 */
export function deployDialogDescription(
  name: string,
  activeVersion: number | null | undefined,
  hasDraft: boolean,
): string {
  if (!activeVersion) {
    return `Deploy "${name}" to the ingest pipeline. Incoming logs matching this source type will be parsed using the current VRL.`;
  }
  const base = `Redeploy "${name}" to the ingest pipeline using the published version (v${activeVersion}).`;
  return hasDraft ? `${base} Unpublished draft changes are not included; use Publish to ship them.` : base;
}

export function saveVrlDialogDescription(
  name: string,
  activeVersion: number | null | undefined,
  deployed = false,
): string {
  if (activeVersion || deployed) {
    return `Save VRL changes as a draft for "${name}". Use Publish to apply them to incoming logs.`;
  }
  return `Save VRL changes to "${name}". Deploy the log source to apply them to incoming logs.`;
}

export interface DeployActionPresentation {
  label: 'Deploy' | 'Redeploy';
  variant: 'default' | 'outline';
  /** Quiet inline reassurance shown when the source is already live and up to date. */
  statusHint: string | null;
  tooltip: string;
}

/**
 * Clarifies the Deploy / Redeploy CTA on LogSourceDetail so an already-live
 * parser does not present a bright primary button that looks like a required
 * Save step.
 */
export function deployActionPresentation(opts: {
  deployed: boolean;
  validated: boolean;
  hasDraft: boolean;
  dirty: boolean;
  activeVersion?: number | null;
}): DeployActionPresentation {
  const { deployed, validated, hasDraft, dirty, activeVersion } = opts;

  if (!deployed) {
    return {
      label: 'Deploy',
      variant: 'default',
      statusHint: null,
      tooltip: validated
        ? 'Deploy this log source to the live ingest pipeline so incoming events are parsed.'
        : 'Validate the VRL parser before deploying to the ingest pipeline.',
    };
  }

  if (hasDraft) {
    return {
      label: 'Redeploy',
      variant: 'outline',
      statusHint: null,
      tooltip: activeVersion
        ? `Already live on v${activeVersion}. Redeploy re-pushes v${activeVersion} only; use Publish below to ship your draft changes.`
        : 'Already live. Redeploy re-pushes the active parser only; use Publish below to ship your draft changes.',
    };
  }

  if (dirty) {
    return {
      label: 'Redeploy',
      variant: 'outline',
      statusHint: null,
      tooltip: 'Already live. Save your VRL edits first; Redeploy only re-pushes the currently active parser.',
    };
  }

  return {
    label: 'Redeploy',
    variant: 'outline',
    statusHint: 'Live · All changes saved',
    tooltip:
      'Already live and saved. You do not need to redeploy; use this only to re-push the active parser to the ingest pipeline.',
  };
}
