// SPDX-License-Identifier: AGPL-3.0-or-later

import { useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';
import type { TimeRange } from '@/lib/api/types';
import {
  PrevalenceScatterPlot,
  type PrevalenceScatterArtifactType,
  type PrevalenceScatterData,
  type PrevalenceScatterPoint,
} from '@/components/prevalence/PrevalenceScatterPlot';
import { allScatterPoints } from '@/components/prevalence/scatter-helpers';
import { Term } from '@/components/ui/term';

interface AssetPrevalenceCardProps {
  identifierField: string;
  identifierValue: string;
  identities: Record<string, unknown>[];
  timeRange: TimeRange | undefined;
  /** When focus mode is on, show the "focus mode" stamp in the header. */
  focus: boolean;
  /** Drill into the asset's events for a clicked artifact. */
  onArtifactClick?: (artifact: string, artifactType: PrevalenceScatterArtifactType) => void;
}

const DEFAULT_MAX_HOSTS = 100;

export function AssetPrevalenceCard({
  identifierField,
  identifierValue,
  identities,
  timeRange,
  focus,
  onArtifactClick,
}: AssetPrevalenceCardProps) {
  const [data, setData] = useState<PrevalenceScatterData | null>(null);
  const [loading, setLoading] = useState(false);
  // NAN-6140: a failed lookup is said, never shown as "no prevalence data".
  const [error, setError] = useState<string | null>(null);
  const [maxHostCount, setMaxHostCount] = useState(DEFAULT_MAX_HOSTS);
  const prevEntityRef = useRef<string | null>(null);

  useEffect(() => {
    const entityKey = `${identifierField}\u0000${identifierValue}`;
    const entityChanged = prevEntityRef.current !== null && prevEntityRef.current !== entityKey;
    prevEntityRef.current = entityKey;
    if (entityChanged) {
      setData(null);
      setError(null);
      if (!timeRange) {
        setLoading(false);
      }
    }
    if (!timeRange) return;
    let cancelled = false;
    // NAN-3077: a superseded entity / window (or unmount) aborts the request.
    const controller = new AbortController();
    setLoading(true);
    setError(null);
    api
      .getAssetArtifacts({
        identifier_field: identifierField,
        identifier_value: identifierValue,
        identities,
        time_range: timeRange,
        max_host_count: maxHostCount,
      }, { signal: controller.signal })
      .then((resp) => {
        if (cancelled) return;
        type PrevMeta = { host: number; isRare: boolean; score: number; firstSeen: Date };
        const toMap = (items: typeof resp.hash_prevalence | undefined) => {
          const map = new Map<string, PrevMeta>();
          for (const p of items ?? []) {
            map.set(p.artifact.toLowerCase(), {
              host: p.host_count,
              isRare: p.is_rare,
              score: p.prevalence_score,
              firstSeen: new Date(p.first_seen),
            });
          }
          return map;
        };

        const hashMap = toMap(resp.hash_prevalence);
        const domainMap = toMap(resp.domain_prevalence);
        const ipMap = toMap(resp.ip_prevalence);
        const regDomainMap = toMap(resp.registered_domain_prevalence);
        const srcIpMap = toMap(resp.src_ip_prevalence);
        const webSrcIpMap = toMap(resp.web_src_ip_prevalence);
        const processMap = toMap(resp.process_prevalence);
        const parentChildMap = toMap(resp.parent_child_prevalence);

        const toPoint = (
          type: PrevalenceScatterArtifactType,
          occs: typeof resp.hashes | undefined,
          map: Map<string, PrevMeta>,
        ): PrevalenceScatterPoint[] =>
          (occs ?? []).map((o) => {
            const meta = map.get(o.artifact.toLowerCase());
            const ts = new Date(o.timestamp);
            return {
              artifact: o.artifact,
              artifactType: type,
              hostCount: meta?.host ?? 0,
              firstSeen: ts,
              lastSeen: ts,
              totalOccurrences: 1,
              isRare: meta?.isRare ?? false,
              prevalenceScore: meta?.score ?? 0,
              // NAN-1699: no event-time fallback — novelty must key off a REAL
              // env-first-seen, not the occurrence time.
              envFirstSeen: meta?.firstSeen,
            };
          });

        const allPrevalence = [
          ...resp.hash_prevalence,
          ...resp.domain_prevalence,
          ...(resp.ip_prevalence ?? []),
          ...(resp.registered_domain_prevalence ?? []),
          ...(resp.src_ip_prevalence ?? []),
          ...(resp.web_src_ip_prevalence ?? []),
          ...(resp.process_prevalence ?? []),
          ...(resp.parent_child_prevalence ?? []),
        ];
        const allHostCounts = allPrevalence.map((p) => p.host_count);

        setData({
          hashPoints: toPoint('hash', resp.hashes, hashMap),
          domainPoints: toPoint('domain', resp.domains, domainMap),
          ipPoints: toPoint('ip', resp.ips, ipMap),
          registeredDomainPoints: toPoint('registered_domain', resp.registered_domains, regDomainMap),
          srcIpPoints: toPoint('src_ip', resp.src_ips, srcIpMap),
          webSrcIpPoints: toPoint('web_src_ip', resp.web_src_ips, webSrcIpMap),
          processPoints: toPoint('process_name', resp.processes, processMap),
          parentChildPoints: toPoint('parent_child_process', resp.parent_child_processes, parentChildMap),
          rarityThreshold: resp.rarity_threshold,
          maxArtifactHostCount: allHostCounts.length ? Math.max(...allHostCounts) : undefined,
          totalUnfilteredArtifacts: allPrevalence.length || undefined,
        });
      })
      .catch((err: unknown) => {
        if (cancelled) return;
        setData(null);
        setError(err instanceof Error ? err.message : String(err));
      })
      .finally(() => {
        if (cancelled) return;
        setLoading(false);
      });
    return () => {
      cancelled = true;
      controller.abort();
    };
  }, [identifierField, identifierValue, identities, timeRange, maxHostCount]);

  const rareCount = data ? allScatterPoints(data).filter((p) => p.isRare).length : 0;

  return (
    <div className="bg-card border border-border rounded-lg overflow-hidden">
      <div className="px-4 py-2.5 border-b border-border flex items-baseline gap-2">
        <span className="text-[10.5px] font-mono uppercase tracking-[0.12em] text-muted-foreground/70 font-semibold">
          <Term id="prevalence">Prevalence</Term>
        </span>
        <span className="text-[11px] text-muted-foreground/70">
          indicators observed on{' '}
          <span className="font-mono text-foreground">{identifierValue}</span>
        </span>
        <span className="flex-1" />
        {rareCount > 0 && (
          <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono font-semibold text-primary bg-primary/10 border border-primary/25">
            <span className="tabular-nums">{rareCount}</span> rare
          </span>
        )}
        {focus && (
          <span className="text-[10px] font-mono uppercase tracking-[0.12em] text-muted-foreground/60">
            focus mode
          </span>
        )}
      </div>
      <div className="px-3 py-3">
        {error ? (
          <div
            role="alert"
            className="h-[120px] flex items-center justify-center px-4 text-center text-[11.5px] text-destructive font-mono"
          >
            Could not load prevalence for this entity: {error}
          </div>
        ) : data ? (
          <PrevalenceScatterPlot
            data={data}
            height={220}
            loading={loading}
            timeRange={timeRange}
            defaultMaxHostCount={DEFAULT_MAX_HOSTS}
            onMaxHostCountChange={setMaxHostCount}
            onArtifactClick={onArtifactClick ? (artifact, artifactType) => onArtifactClick(artifact, artifactType) : undefined}
          />
        ) : loading ? (
          <div className="h-[180px] flex items-center justify-center text-[11.5px] text-muted-foreground/70 font-mono">
            Loading prevalence…
          </div>
        ) : (
          <div className="h-[120px] flex items-center justify-center text-[11.5px] text-muted-foreground/70 font-mono">
            No prevalence data for this entity
          </div>
        )}
      </div>
    </div>
  );
}
