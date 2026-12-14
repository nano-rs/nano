// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { VisualizationRenderer } from './VisualizationRenderer';

afterEach(cleanup);

describe('SingleValueVisualization measure selection', () => {
  it('prefers the aggregate measure column over a leading numeric group-by column (dst_endpoint.port)', () => {
    render(
      <VisualizationRenderer
        type="single_value"
        config={{}}
        data={[
          { 'dst_endpoint.port': 443, count: 1284 },
          { 'dst_endpoint.port': 80, count: 412 },
        ]}
        columnOrder={['dst_endpoint.port', 'count']}
      />,
    );

    const el = screen.getByTestId('viz-single-value');
    expect(el.getAttribute('data-value')).toBe('1284');
  });

  it('picks count over dst_endpoint.port even when columnOrder is omitted', () => {
    render(
      <VisualizationRenderer
        type="single_value"
        config={{}}
        data={[{ 'dst_endpoint.port': 443, count: 95 }]}
      />,
    );

    expect(screen.getByTestId('viz-single-value').getAttribute('data-value')).toBe('95');
  });

  it('falls back cleanly for single-column numeric results', () => {
    render(
      <VisualizationRenderer
        type="single_value"
        config={{}}
        data={[{ total: 42 }]}
      />,
    );

    expect(screen.getByTestId('viz-single-value').getAttribute('data-value')).toBe('42');
  });

  it('picks the latest bucket value for an ascending time series', () => {
    render(
      <VisualizationRenderer
        type="single_value"
        config={{ showTrend: true }}
        data={[
          { _time: 1733500800000, count: 10 },
          { _time: 1733504400000, count: 25 },
        ]}
        columnOrder={['_time', 'count']}
      />,
    );

    expect(screen.getByTestId('viz-single-value').getAttribute('data-value')).toBe('25');
  });
});
