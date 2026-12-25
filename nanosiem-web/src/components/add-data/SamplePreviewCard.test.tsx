// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, expect, test } from 'vitest';
import { SamplePreviewCard } from './SamplePreviewCard';

afterEach(() => cleanup());

test('starts in Raw view and auto-switches to Parsed OCSF once parsed samples arrive', () => {
  const raw = ['<131>Nov 28 16:05:18 wkst-1 av[1]: [HIGH] host=wkst-1 ip=10.1.2.3'];
  const { rerender } = render(<SamplePreviewCard rawSamples={raw} parsedSamples={[]} />);

  expect(screen.getByText(/Incoming logs \(1 sampled\)/)).toBeTruthy();
  expect(screen.queryByTestId('sample-preview-tab-parsed')).toBeNull();

  const parsed = [
    {
      class_uid: 2004,
      class_name: 'Detection Finding',
      severity: 'High',
      activity_name: 'Create',
      time: 1764345918000,
      finding_info: { title: 'Spyware.DarkComet' },
      device: { hostname: 'wkst-1', ip: '10.1.2.3' },
    },
  ];
  rerender(<SamplePreviewCard rawSamples={raw} parsedSamples={parsed} />);

  // Auto-switched to Parsed OCSF with Search-Results-style field table expanded
  expect(screen.getByTestId('sample-preview-parsed-list')).toBeTruthy();
  expect(screen.getByTestId('sample-preview-search-fields')).toBeTruthy();
  expect(screen.getAllByText('Detection Finding').length).toBeGreaterThanOrEqual(1);
  expect(screen.getByText('(2004)')).toBeTruthy();
  expect(screen.getAllByText('Spyware.DarkComet').length).toBeGreaterThanOrEqual(1);
  // Summary chips must show real canonical OCSF paths (never invented shorthand like host= / ip=)
  expect(screen.getByTitle('finding_info.title=Spyware.DarkComet')).toBeTruthy();
  expect(screen.getByTitle('device.hostname=wkst-1')).toBeTruthy();
  expect(screen.getByTitle('device.ip=10.1.2.3')).toBeTruthy();
  expect(screen.queryByText('finding=')).toBeNull();
  expect(screen.queryByText('host=')).toBeNull();

  // Can toggle back to Raw
  fireEvent.click(screen.getByTestId('sample-preview-tab-raw'));
  expect(screen.getByText(/Incoming logs \(1 sampled\)/)).toBeTruthy();
});
