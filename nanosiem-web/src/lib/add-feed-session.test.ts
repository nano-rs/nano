// SPDX-License-Identifier: AGPL-3.0-or-later

// @vitest-environment jsdom
import { describe, expect, it } from 'vitest';
import {
  LINEAR_ORDER,
  MAX_SAVED_SAMPLE_CHARS,
  SNAPSHOT_VERSION,
  forgetLocalSamples,
  isResumable,
  snapshotForServer,
  withLocalSamples,
  parseSnapshot,
  restorePosition,
  snapshotIsEmpty,
  trimSamples,
} from './add-feed-session';

describe('parseSnapshot', () => {
  it('rejects anything that is not a v1 snapshot object', () => {
    expect(parseSnapshot(null)).toBeNull();
    expect(parseSnapshot([])).toBeNull();
    expect(parseSnapshot({ v: 2 })).toBeNull();
    expect(parseSnapshot('x')).toBeNull();
  });

  it('fills defaults and drops wrong types from another build', () => {
    const snap = parseSnapshot({ v: SNAPSHOT_VERSION, activeStep: 99, transport: 'carrier-pigeon', entryPath: 'bad', extraMatchValues: ['a', 3], feedId: 7 });
    expect(snap).not.toBeNull();
    expect(snap!.activeStep).toBe(1);
    expect(snap!.transport).toBe('push');
    expect(snap!.entryPath).toBe('paste');
    expect(snap!.extraMatchValues).toEqual(['a']);
    expect(snap!.feedId).toBe('');
    expect(snap!.catalogType).toBe('custom');
  });

  it('keeps a full snapshot as saved', () => {
    const snap = parseSnapshot({
      v: 1, activeStep: 3, revealedStep: 4, catalogType: 'custom', feedId: 'okta', name: 'Okta', transport: 'pull',
      sourceConfigId: 'cfg', entryPath: 'manual', sampleText: 'a\nb', vrl: '.x = 1', draftId: 'lsrc_1', repairInterrupted: true, beforeRepairVrl: '.',
    });
    expect(snap).toMatchObject({ activeStep: 3, revealedStep: 4, feedId: 'okta', transport: 'pull', entryPath: 'manual', draftId: 'lsrc_1', repairInterrupted: true, beforeRepairVrl: '.' });
  });
});

describe('restorePosition', () => {
  it('returns to the saved step when the draft exists', () => {
    expect(restorePosition({ activeStep: 3, revealedStep: 4 }, true)).toEqual({ activeStep: 3, revealedStep: 4 });
    // The revealed rank never trails the active step.
    expect(restorePosition({ activeStep: 4, revealedStep: 0 }, true)).toEqual({ activeStep: 4, revealedStep: LINEAR_ORDER.indexOf(4) });
  });

  it('sends a session without a draft back to Transport at the furthest', () => {
    expect(restorePosition({ activeStep: 3, revealedStep: 4 }, false)).toEqual({ activeStep: 5, revealedStep: LINEAR_ORDER.indexOf(5) });
    expect(restorePosition({ activeStep: 6, revealedStep: 1 }, false)).toEqual({ activeStep: 6, revealedStep: 1 });
  });
});

describe('trimSamples', () => {
  it('keeps small pastes and cuts big ones on a line break', () => {
    expect(trimSamples('a\nb')).toEqual({ text: 'a\nb', trimmed: false });
    const line = `${'x'.repeat(1000)}\n`;
    const big = line.repeat(Math.ceil(MAX_SAVED_SAMPLE_CHARS / line.length) + 5);
    const cut = trimSamples(big);
    expect(cut.trimmed).toBe(true);
    expect(cut.text.length).toBeLessThanOrEqual(MAX_SAVED_SAMPLE_CHARS);
    expect(cut.text.endsWith('x')).toBe(true);
  });
});

describe('isResumable / snapshotIsEmpty', () => {
  it('a session on a published source is finished', () => {
    expect(isResumable({ log_source_id: null, log_source_lifecycle_status: null })).toBe(true);
    expect(isResumable({ log_source_id: 'lsrc_1', log_source_lifecycle_status: 'draft' })).toBe(true);
    expect(isResumable({ log_source_id: 'lsrc_1', log_source_lifecycle_status: 'active' })).toBe(false);
  });

  it('an untouched first step is not worth saving', () => {
    const empty = parseSnapshot({ v: 1 })!;
    expect(snapshotIsEmpty(empty)).toBe(true);
    expect(snapshotIsEmpty({ ...empty, name: 'Okta' })).toBe(false);
    expect(snapshotIsEmpty({ ...empty, catalogType: 'okta' })).toBe(false);
  });
});

describe('where samples are kept (pending product sign-off)', () => {
  const snap = { ...parseSnapshot({ v: 1, name: 'Okta' })!, sampleText: 'line one\nline two' };

  it('server mode sends the samples as they are', () => {
    expect(snapshotForServer(snap, 's1', true)).toBe(snap);
    expect(withLocalSamples({ ...snap, sampleText: '' }, 's1', true).sampleText).toBe('');
  });

  it('browser mode keeps samples out of the server copy and puts them back on restore', () => {
    const sent = snapshotForServer(snap, 's1', false);
    expect(sent.sampleText).toBe('');
    expect(sent.name).toBe('Okta');
    expect(withLocalSamples(sent, 's1', false).sampleText).toBe('line one\nline two');
    forgetLocalSamples('s1');
    expect(withLocalSamples(sent, 's1', false).sampleText).toBe('');
  });
});
