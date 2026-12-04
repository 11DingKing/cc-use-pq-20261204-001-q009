import { compare, iso } from '../input.mjs';
import { network, overlaps } from '../ipv6/address.mjs';
import { collect, describe } from './latest.mjs';

// 合成的 IPv6 路由信息选项（RIO）摘要核对。
// 登记以“用途 -> 目的范围（精确 CIDR）+ 获准发布者（本网段登记路由器）”为约束；
// 每个登记目的地独立出具依据，重叠的未获准声明只作为发现，不能遮住相邻范围的结论。

function routeLifecycle(route, detail, when) {
  if (detail.kind === 'conflict') return { kind: 'conflict', until: null };
  if (detail.kind === 'stale') return { kind: 'stale', until: iso(detail.expiration) };
  const expires = Math.min(detail.expiration, detail.captured + route.routeSeconds * 1000);
  if (route.routeSeconds === 0) return { kind: 'withdrawn', until: iso(expires) };
  if (expires <= when) return { kind: 'expired', until: iso(expires) };
  return { kind: 'active', until: iso(expires), preference: route.preference };
}

function routeAssessment(event, prefix) {
  return event.assessment?.routes?.find((entry) => entry.prefix === prefix) ??
    { reasons: ['rio_assessment_missing:' + prefix], purposeIds: [] };
}

function claimCompliance(event, route, assessment) {
  const identityReasons = event.assessment?.violations ?? [];
  const reasons = [...new Set([...identityReasons, ...(assessment.reasons ?? [])])];
  return { policy: reasons.length ? 'unauthorized' : 'conformant', reasons };
}

function overlapRelations(prefix, purposes) {
  const claimed = network(prefix, 'rio.prefix');
  const relations = [];
  for (const purpose of purposes) {
    for (const destination of purpose.destinations) {
      if (overlaps(claimed, destination.subnet)) {
        relations.push({ purpose: purpose.id, destination: destination.cidr,
          exact: destination.cidr === prefix });
      }
    }
  }
  return relations;
}

function destinationKind(candidates) {
  if (candidates.some((candidate) => candidate.kind === 'conflict')) return 'conflict';
  if (candidates.some((candidate) => candidate.kind === 'active' && !candidate.compliant)) return 'unauthorized';
  for (const kind of ['withdrawn', 'expired', 'stale', 'active']) {
    if (candidates.some((candidate) => candidate.kind === kind)) return kind;
  }
  return 'missing';
}

function purposeStatus(destinations) {
  const kinds = destinations.map((destination) => destination.kind);
  if (kinds.includes('conflict')) return 'conflict';
  if (kinds.every((kind) => kind === 'active')) return 'confirmed';
  if (kinds.every((kind) => kind === 'missing')) return 'default_only';
  return 'pending';
}

function purposeEvidence(purpose) {
  const ids = new Set();
  for (const destination of purpose.destinations) {
    for (const candidate of destination.candidates) {
      if (candidate.kind === 'active' && candidate.compliant) {
        candidate.evidence.forEach((id) => ids.add(id));
      }
    }
  }
  return [...ids].sort(compare);
}

export function evaluatePurposes(binding, events, when) {
  const purposes = binding.purposes ?? [];
  const index = new Map();
  for (const event of events) {
    if (event.item.kind !== 'route-summary') continue;
    const { item, assessment } = event;
    const body = item.body;
    for (const route of body.routes) {
      const senderKey = assessment.router
        ? assessment.router + '::' + route.prefix
        : ['unresolved', item.port, body.source, body.mac, route.prefix].join('::');
      collect(index, senderKey, event, { route });
    }
  }

  const claims = [];
  for (const [key, records] of [...index].sort(([left], [right]) => compare(left, right))) {
    const detail = describe(records, when);
    const record = records[0];
    const event = record.event;
    const route = record.value.route;
    const life = routeLifecycle(route, detail, when);
    const assessment = routeAssessment(event, route.prefix);
    const compliance = claimCompliance(event, route, assessment);
    const body = event.item.body;
    const relations = overlapRelations(route.prefix, purposes);
    claims.push({
      key,
      fact: event.item.id,
      prefix: route.prefix,
      collector: event.item.collector,
      port: event.item.port,
      sender: { source: body.source, mac: body.mac },
      publisher: event.assessment?.router ?? null,
      state: life.kind,
      until: life.until,
      preference: route.preference,
      policy: compliance.policy,
      reasons: compliance.reasons,
      purposeIds: assessment.purposeIds ?? [],
      overlaps: relations,
      evidence: detail.evidence,
    });
  }

  const evaluated = purposes.map((purpose) => {
    const destinations = purpose.destinations.map((destination) => {
      const candidates = [];
      for (const publisherId of purpose.publishers) {
        const records = index.get(publisherId + '::' + destination.cidr);
        if (!records) continue;
        const detail = describe(records, when);
        const event = records[0].event;
        const route = records[0].value.route;
        const life = routeLifecycle(route, detail, when);
        const assessment = routeAssessment(event, destination.cidr);
        const compliance = claimCompliance(event, route, assessment);
        candidates.push({
          publisher: publisherId,
          kind: life.kind,
          until: life.until,
          preference: life.preference ?? route.preference,
          compliant: compliance.policy === 'conformant',
          reasons: compliance.reasons,
          evidence: detail.evidence,
        });
      }
      const kind = destinationKind(candidates);
      const basisCandidates = candidates.filter((candidate) => candidate.kind === 'active' && candidate.compliant);
      return {
        destination: destination.cidr,
        kind,
        candidates: candidates.sort((left, right) => compare(left.publisher, right.publisher)),
        basis: basisCandidates.length ? {
          publishers: basisCandidates.map((candidate) => candidate.publisher).sort(compare),
          evidence: [...new Set(basisCandidates.flatMap((candidate) => candidate.evidence))].sort(compare),
          until: basisCandidates.map((candidate) => candidate.until).filter(Boolean).sort()[0] ?? null,
        } : null,
      };
    });
    const status = purposeStatus(destinations);
    return {
      id: purpose.id,
      label: purpose.label,
      required: purpose.required,
      publishers: purpose.publishers,
      status,
      state: status,
      destinations,
      evidence: purposeEvidence({ destinations }),
    };
  });

  const findings = [];
  for (const claim of claims) {
    if (claim.policy === 'unauthorized' && claim.state === 'active') {
      findings.push({ code: 'purpose_route_unauthorized', key: claim.prefix, evidence: claim.evidence });
    }
    if (claim.state === 'conflict') {
      findings.push({ code: 'purpose_route_conflict', key: claim.prefix, evidence: claim.evidence });
    }
  }
  for (const purpose of evaluated) {
    if (purpose.status === 'pending' && purpose.required) {
      const evidence = [...new Set(purpose.destinations.flatMap((destination) =>
        destination.candidates
          .filter((candidate) => candidate.kind !== 'active' || !candidate.compliant)
          .flatMap((candidate) => candidate.evidence)))].sort(compare);
      findings.push({ code: 'purpose_route_pending', key: purpose.id, evidence });
    } else if (purpose.status === 'conflict') {
      const evidence = [...new Set(purpose.destinations.flatMap((destination) =>
        destination.candidates.filter((candidate) => candidate.kind === 'conflict')
          .flatMap((candidate) => candidate.evidence)))].sort(compare);
      findings.push({ code: 'purpose_route_conflict', key: purpose.id, evidence });
    }
  }

  return { purposes: evaluated, claims, findings };
}

export function purposeSummary(evaluation) {
  const counts = { confirmed: 0, pending: 0, default_only: 0, conflict: 0 };
  for (const purpose of evaluation.purposes) counts[purpose.status]++;
  return {
    purposes: evaluation.purposes.length,
    ...counts,
    unauthorizedClaims: evaluation.claims.filter((claim) => claim.policy === 'unauthorized' && claim.state === 'active').length,
  };
}
