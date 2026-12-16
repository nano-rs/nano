// @vitest-environment jsdom
// SPDX-License-Identifier: AGPL-3.0-or-later

import { afterEach, describe, expect, it } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { FieldName } from './field-label';

describe('FieldName', () => {
  afterEach(cleanup);

  it('strips unmapped. for non-colliding vendor fields and shows the compact raw badge with Radix tooltip only (no duplicate native title)', () => {
    render(<FieldName name="unmapped.gcp_resource_type" />);
    expect(screen.getByText('gcp_resource_type')).toBeTruthy();
    expect(screen.queryByText('unmapped.gcp_resource_type')).toBeNull();
    const badge = screen.getByTestId('vendor-field-badge');
    expect(badge.textContent).toBe('raw');
    expect(badge.getAttribute('data-collides')).toBe('false');
    // P2 #9: no duplicate native `title` attribute on the Radix TooltipTrigger badge
    expect(badge.getAttribute('title')).toBeNull();
    expect(badge.getAttribute('aria-label')).toContain('Vendor field (unmapped.gcp_resource_type)');
    expect(badge.getAttribute('aria-label')).toContain('searchable directly as gcp_resource_type');
  });

  it('keeps unmapped.<name> explicit on schema collision and explains why in the tooltip', () => {
    render(<FieldName name="unmapped.user" suffix=":" />);
    expect(screen.getByText('unmapped.user:')).toBeTruthy();
    const badge = screen.getByTestId('vendor-field-badge');
    expect(badge.getAttribute('data-collides')).toBe('true');
    expect(badge.getAttribute('title')).toBeNull();
    expect(badge.getAttribute('aria-label')).toContain('collides with a standard OCSF field');
    expect(badge.getAttribute('aria-label')).toContain('unmapped.user');
  });

  it('leaves standard OCSF columns unbadged', () => {
    render(<FieldName name="src_endpoint.ip" suffix=":" />);
    expect(screen.getByText('src_endpoint.ip:')).toBeTruthy();
    expect(screen.queryByTestId('vendor-field-badge')).toBeNull();
  });

  it('supports splitNamespace on nested bare vendor paths', () => {
    const { container } = render(
      <FieldName name="unmapped.jsonPayload.backendTargetProjectNumber" splitNamespace />,
    );
    expect(container.textContent).toContain('jsonPayload.backendTargetProjectNumber');
    expect(screen.getByText('jsonPayload.')).toBeTruthy();
    expect(screen.getByText('backendTargetProjectNumber')).toBeTruthy();
    expect(screen.getByTestId('vendor-field-badge')).toBeTruthy();
  });
});
