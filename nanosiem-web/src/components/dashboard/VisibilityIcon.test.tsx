// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render } from '@testing-library/react';
import { VisibilityIcon as DashboardsVisibilityIcon } from '@/pages/Dashboards';
import { VisibilityIcon as EditorVisibilityIcon } from './DashboardEditor';
import type { DashboardVisibility } from '@/lib/api';

afterEach(cleanup);

describe('Dashboard VisibilityIcon monochrome styling (NAN-6251)', () => {
  const visibilities: DashboardVisibility[] = ['public', 'group', 'private'];

  it.each(visibilities)(
    'Dashboards.VisibilityIcon renders monochrome muted stroke-1.5 icon for %s without text-success/text-primary',
    (visibility) => {
      const { container } = render(<DashboardsVisibilityIcon visibility={visibility} className="w-[12px] h-[12px]" />);
      const svg = container.querySelector('svg');
      expect(svg).toBeTruthy();
      const cls = svg!.getAttribute('class') ?? '';
      expect(cls).toContain('text-muted-foreground/75');
      expect(cls).not.toContain('text-success');
      expect(cls).not.toContain('text-primary');
      expect(svg!.getAttribute('stroke-width')).toBe('1.5');
    },
  );

  it.each(visibilities)(
    'DashboardEditor.VisibilityIcon renders monochrome muted stroke-1.5 icon for %s without text-success/text-primary',
    (visibility) => {
      const { container } = render(<EditorVisibilityIcon visibility={visibility} className="w-[12px] h-[12px]" />);
      const svg = container.querySelector('svg');
      expect(svg).toBeTruthy();
      const cls = svg!.getAttribute('class') ?? '';
      expect(cls).toContain('text-muted-foreground/75');
      expect(cls).not.toContain('text-success');
      expect(cls).not.toContain('text-primary');
      expect(svg!.getAttribute('stroke-width')).toBe('1.5');
    },
  );
});
