// SPDX-License-Identifier: AGPL-3.0-or-later
// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from 'vitest';
import { cleanup, render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';

vi.mock('@/contexts/AuthContext', () => ({
  useAuth: () => ({ hasAnyPermission: () => true, hasPermission: () => true }),
}));
vi.mock('@/hooks/use-tier', () => ({
  useTierContext: () => ({ hasSso: true, isEnforced: false }),
}));
vi.mock('@/hooks/useDocumentTitle', () => ({ useDocumentTitle: () => {} }));
vi.mock('@/contexts/pivt-page', () => ({ usePivtPage: () => {} }));
vi.mock('@/components/settings/access-control/AccessHeader', () => ({ AccessHeader: () => <div>AccessHeader</div> }));
vi.mock('@/components/settings/access-control/AccessSubnav', () => ({ AccessSubnav: () => <div>AccessSubnav</div> }));
vi.mock('@/components/settings/access-control/UsersView', () => ({ UsersView: () => <div>UsersView</div> }));
vi.mock('@/components/settings/access-control/GroupsView', () => ({ GroupsView: () => <div>GroupsView</div> }));
vi.mock('@/components/settings/access-control/RolesView', () => ({ RolesView: () => <div>RolesView</div> }));
vi.mock('@/components/settings/access-control/ApiKeysView', () => ({ ApiKeysView: () => <div>ApiKeysView</div> }));
vi.mock('@/components/settings/access-control/SessionsView', () => ({ SessionsView: () => <div>SessionsView</div> }));

import { AccessControlPage } from './AccessControl';

afterEach(cleanup);

describe('AccessControl legacy ?tab=sso redirect (UI-003)', () => {
  it('redirects /settings/access-control?tab=sso to /settings/oidc', () => {
    render(
      <MemoryRouter initialEntries={['/settings/access-control?tab=sso']}>
        <Routes>
          <Route path="/settings/access-control" element={<AccessControlPage />} />
          <Route path="/settings/oidc" element={<div data-testid="oidc-page">OIDC Settings</div>} />
        </Routes>
      </MemoryRouter>,
    );
    expect(screen.getByTestId('oidc-page')).toBeTruthy();
    expect(screen.queryByText('UsersView')).toBeNull();
  });
});
