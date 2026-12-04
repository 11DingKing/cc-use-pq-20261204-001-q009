import { iso, shape } from '../input.mjs';
import { parseScope } from '../topology/policy.mjs';
import { policyAt } from '../registry/captures.mjs';
import { compose, timeQuery } from './views.mjs';
import { purposeSummary } from '../reducer/routes.mjs';

// 值班员专用的用途路由核对：同一输出里同时给出
//  - 普通默认出口（既有网段就绪结论，普通查询走这里）；
//  - 每个登记用途的专用更具体路由依据（confirmed/pending/default_only/conflict）；
//  - 逐条合成 RIO 摘要的合规判定与重叠关系（不合政策的更具体声明单独可见）。
export function routeStatus(db, raw, now) {
  shape(raw, 'purposes', ['scope'], ['reference', 'knownAt']);
  const scope = parseScope(raw.scope);
  const { reference, known } = timeQuery(raw, now);
  const policy = policyAt(db, reference, known);
  const report = compose(db, policy, scope, reference, known);
  return {
    scope,
    policy: policy.id,
    reference: iso(reference),
    knownAt: iso(known),
    segment: {
      state: report.state,
      collection: report.collection.kind,
      defaultRoutes: report.defaultRoutes.map((route) => ({
        router: route.router, kind: route.kind, preference: route.preference ?? null,
        until: route.until ?? null, evidence: route.evidence,
      })),
    },
    summary: purposeSummary({ purposes: report.purposes, claims: report.routeClaims }),
    purposes: report.purposes,
    claims: report.routeClaims,
    findings: report.purposeFindings,
  };
}
