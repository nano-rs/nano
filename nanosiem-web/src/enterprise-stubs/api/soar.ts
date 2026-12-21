// SPDX-License-Identifier: AGPL-3.0-or-later

// Open-edition stub for SoarApi. SOAR is enterprise-only: `/api/soar/*` does
// not exist on open builds and every Automation affordance is hidden by the
// `soar` capability.

const ENTERPRISE_ONLY = (): Promise<never> => Promise.reject(new Error('SOAR is enterprise-only'));

export class SoarApi {
  constructor(_request: <T>(endpoint: string, options?: RequestInit) => Promise<T>) {
    void _request;
  }

  settings(): Promise<never> {
    return ENTERPRISE_ONLY();
  }
  connections(): Promise<never> {
    return ENTERPRISE_ONLY();
  }
  getConnections(): Promise<never> {
    return ENTERPRISE_ONLY();
  }
  listCustomPacks(): Promise<never> {
    return ENTERPRISE_ONLY();
  }
  getCustomPack(_name: string): Promise<never> {
    void _name;
    return ENTERPRISE_ONLY();
  }
  validateCustomPack(_yaml: string): Promise<never> {
    void _yaml;
    return ENTERPRISE_ONLY();
  }
  createCustomPack(_body: unknown): Promise<never> {
    void _body;
    return ENTERPRISE_ONLY();
  }
  updateCustomPack(_name: string, _body: unknown): Promise<never> {
    void _name;
    void _body;
    return ENTERPRISE_ONLY();
  }
  deleteCustomPack(_name: string): Promise<never> {
    void _name;
    return ENTERPRISE_ONLY();
  }
  draftCustomPack(_body: unknown): Promise<never> {
    void _body;
    return ENTERPRISE_ONLY();
  }
  upsertEgressAllowlistEntry(_body: unknown): Promise<never> {
    void _body;
    return ENTERPRISE_ONLY();
  }
  getFlows(_q?: unknown): Promise<never> {
    void _q;
    return ENTERPRISE_ONLY();
  }
  getRunVolume(_q?: unknown): Promise<never> {
    void _q;
    return ENTERPRISE_ONLY();
  }
}
