// SPDX-License-Identifier: AGPL-3.0-or-later

import type { PrevalenceScatterData, PrevalenceScatterPoint } from './PrevalenceScatterPlot';

/** Flatten all 8 artifact point buckets on a `PrevalenceScatterData` payload. */
export function allScatterPoints(data: PrevalenceScatterData): PrevalenceScatterPoint[] {
  return [
    ...data.hashPoints,
    ...data.domainPoints,
    ...(data.registeredDomainPoints ?? []),
    ...(data.ipPoints ?? []),
    ...(data.srcIpPoints ?? []),
    ...(data.webSrcIpPoints ?? []),
    ...(data.processPoints ?? []),
    ...(data.parentChildPoints ?? []),
  ];
}
