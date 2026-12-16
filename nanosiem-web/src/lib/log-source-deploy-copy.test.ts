// SPDX-License-Identifier: AGPL-3.0-or-later
import { describe, expect, it } from 'vitest';
import {
  deployActionPresentation,
  deployDialogDescription,
  saveVrlDialogDescription,
} from './log-source-deploy-copy';

// NAN-5321: Deploy claimed to use "the current VRL" while it redeployed the active version.
describe('deployDialogDescription', () => {
  it('never-published source deploys its working copy', () => {
    expect(deployDialogDescription('apache', null, true)).toContain('current VRL');
  });
  it('published source redeploys the active version', () => {
    const d = deployDialogDescription('apache', 3, false);
    expect(d).toContain('published version (v3)');
    expect(d).not.toContain('current VRL');
  });
  it('says an unpublished draft is not included', () => {
    expect(deployDialogDescription('apache', 3, true)).toMatch(/draft changes are not included.*Publish/);
  });
});

describe('saveVrlDialogDescription', () => {
  it('directs published or deployed sources to Publish', () => {
    const d = saveVrlDialogDescription('mikrotik', 2);
    expect(d).toContain('draft');
    expect(d).toContain('Publish');
    expect(d).not.toContain('—');

    const deployedUnversioned = saveVrlDialogDescription('mikrotik', null, true);
    expect(deployedUnversioned).toContain('draft');
    expect(deployedUnversioned).toContain('Publish');
  });
  it('directs never-published undeployed sources to Deploy', () => {
    const d = saveVrlDialogDescription('mikrotik', null, false);
    expect(d).toContain('Deploy');
    expect(d).not.toContain('—');
  });
});

describe('deployActionPresentation', () => {
  it('shows primary Deploy when not yet deployed', () => {
    const p = deployActionPresentation({
      deployed: false,
      validated: true,
      hasDraft: false,
      dirty: false,
    });
    expect(p.label).toBe('Deploy');
    expect(p.variant).toBe('default');
    expect(p.statusHint).toBeNull();
    expect(p.tooltip).toContain('Deploy this log source');
    expect(p.tooltip).not.toContain('—');
  });

  it('explains validation requirement when undeployed and unvalidated', () => {
    const p = deployActionPresentation({
      deployed: false,
      validated: false,
      hasDraft: false,
      dirty: false,
    });
    expect(p.label).toBe('Deploy');
    expect(p.variant).toBe('default');
    expect(p.tooltip).toContain('Validate the VRL parser');
  });

  it('demotes Redeploy to outline with calm saved hint when already live and up to date', () => {
    const p = deployActionPresentation({
      deployed: true,
      validated: true,
      hasDraft: false,
      dirty: false,
      activeVersion: 1,
    });
    expect(p.label).toBe('Redeploy');
    expect(p.variant).toBe('outline');
    expect(p.statusHint).toBe('Live · All changes saved');
    expect(p.tooltip).toContain('You do not need to redeploy');
    expect(p.tooltip).not.toContain('—');
  });

  it('keeps Redeploy outline and points to Publish when unpublished draft exists', () => {
    const p = deployActionPresentation({
      deployed: true,
      validated: true,
      hasDraft: true,
      dirty: false,
      activeVersion: 4,
    });
    expect(p.label).toBe('Redeploy');
    expect(p.variant).toBe('outline');
    expect(p.statusHint).toBeNull();
    expect(p.tooltip).toContain('v4');
    expect(p.tooltip).toContain('Publish below');
  });

  it('keeps Redeploy outline when unsaved VRL edits exist', () => {
    const p = deployActionPresentation({
      deployed: true,
      validated: true,
      hasDraft: false,
      dirty: true,
    });
    expect(p.label).toBe('Redeploy');
    expect(p.variant).toBe('outline');
    expect(p.statusHint).toBeNull();
    expect(p.tooltip).toContain('Save your VRL edits first');
  });
});
