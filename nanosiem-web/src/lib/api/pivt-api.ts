// SPDX-License-Identifier: AGPL-3.0-or-later
//
// NAN-5571: the REST client as pivt page actions use it. Same session, same
// permissions, same handlers as the analyst's own clicks; requests are marked
// `X-Nano-Origin: pivt` so the audit log reads "via pivt" (request-origin.ts).
import { api } from './index';
import type {
  BaselineDefinitionItem,
  CreateBaselineDefinitionRequest,
  RecordBaselineRulingRequest,
  RecordBaselineRulingResponse,
  UpdateBaselineDefinitionRequest,
} from './baselines';
import { withRequestOrigin } from './request-origin';

const basePivtApi = withRequestOrigin('pivt', api);

function pivtBaselines() {
  return withRequestOrigin('pivt', api.baselines);
}

function pivtHunts() {
  return withRequestOrigin('pivt', api.hunts);
}

type HuntsClient = typeof api.hunts;

const baselineExtensions = {
  createBaselineDefinition(
    payload: CreateBaselineDefinitionRequest,
  ): Promise<BaselineDefinitionItem> {
    return pivtBaselines().createDefinition(payload);
  },
  updateBaselineDefinition(
    slug: string,
    payload: UpdateBaselineDefinitionRequest,
  ): Promise<BaselineDefinitionItem> {
    return pivtBaselines().updateDefinition(slug, payload);
  },
  deleteBaselineDefinition(slug: string): Promise<void> {
    return pivtBaselines().deleteDefinition(slug);
  },
  recordBaselineEpisodeVerdict(
    id: string,
    payload: RecordBaselineRulingRequest,
  ): Promise<RecordBaselineRulingResponse> {
    return pivtBaselines().recordRuling(id, payload);
  },
};

const huntExtensions = {
  createHunt(...args: Parameters<HuntsClient['create']>): ReturnType<HuntsClient['create']> {
    return pivtHunts().create(...args);
  },
  updateHunt(...args: Parameters<HuntsClient['update']>): ReturnType<HuntsClient['update']> {
    return pivtHunts().update(...args);
  },
  setHuntEnabled(...args: Parameters<HuntsClient['toggle']>): ReturnType<HuntsClient['toggle']> {
    return pivtHunts().toggle(...args);
  },
  setHuntSchedule(
    ...args: Parameters<HuntsClient['setSchedule']>
  ): ReturnType<HuntsClient['setSchedule']> {
    return pivtHunts().setSchedule(...args);
  },
  setHuntEscalationMode(
    ...args: Parameters<HuntsClient['setEscalationMode']>
  ): ReturnType<HuntsClient['setEscalationMode']> {
    return pivtHunts().setEscalationMode(...args);
  },
  triggerHuntSweep(
    ...args: Parameters<HuntsClient['triggerSweep']>
  ): ReturnType<HuntsClient['triggerSweep']> {
    return pivtHunts().triggerSweep(...args);
  },
  recordHuntLeadRuling(
    ...args: Parameters<HuntsClient['recordRuling']>
  ): ReturnType<HuntsClient['recordRuling']> {
    return pivtHunts().recordRuling(...args);
  },
  dismissHuntLead(...args: Parameters<HuntsClient['dismiss']>): ReturnType<HuntsClient['dismiss']> {
    return pivtHunts().dismiss(...args);
  },
};

const pivtExtensions = {
  ...baselineExtensions,
  ...huntExtensions,
};

export type PivtApiClient = typeof basePivtApi & typeof pivtExtensions;

export const pivtApi: PivtApiClient = new Proxy(basePivtApi as PivtApiClient, {
  get(target, prop) {
    if (typeof prop === 'string' && Object.prototype.hasOwnProperty.call(pivtExtensions, prop)) {
      return pivtExtensions[prop as keyof typeof pivtExtensions];
    }
    return Reflect.get(target, prop, target);
  },
});
