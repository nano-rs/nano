// SPDX-License-Identifier: AGPL-3.0-or-later

import { createContext, useContext } from 'react';

const SidebarCollapsedContext = createContext<boolean>(false);

export const SidebarCollapsedProvider = SidebarCollapsedContext.Provider;

/** Whether the main desktop left navigation rail is currently collapsed. */
export function useSidebarCollapsed(): boolean {
  return useContext(SidebarCollapsedContext);
}
