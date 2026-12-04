import { check, choose, code, compare, iso, shape, words } from '../input.mjs';
import { policyAt } from '../registry/captures.mjs';
import { parseScope, scopeKey } from '../topology/policy.mjs';
import { compose } from './views.mjs';

function latestReport(db, scope, at) {
  return compose(db, policyAt(db, at, at), scope, at);
}

export function openIncident(db, raw, at) {
  shape(raw, 'incident', ['id', 'scope', 'code', 'key', 'owner', 'operator']);
  code(raw.id, 'incident.id');
  code(raw.owner, 'incident.owner');
  code(raw.operator, 'incident.operator');
  const scope = parseScope(raw.scope);
  words(raw.code, 'incident.code');
  words(raw.key, 'incident.key');
  check(!db.operation('incident', raw.id), 'incident_exists', '事件编号已存在');
  const report = latestReport(db, scope, at);
  const allFindings = [...report.findings, ...(report.purposeFindings ?? [])];
  const issue = allFindings.find((item) => item.code === raw.code && item.key === raw.key);
  check(issue, 'no_active_finding', '当前没有对应的明确发现');
  for (let cursor = 0, events; (events = db.list('incident', cursor, 200)).length;) {
    cursor = events.at(-1).seq;
    const previous = events.find((event) => {
      const draft = event.body.raw;
      return draft.code === raw.code && draft.key === raw.key && scopeKey(draft.scope) === scopeKey(scope) &&
        !db.operation('incident-resolve', draft.id);
    });
    check(!previous, 'incident_open', '同一问题已有未结事件');
  }
  const row = db.append('incident', raw.id, at, { raw, policy: report.policy, issue });
  return { sequence: row.seq, id: raw.id, issue };
}

function sources(report) {
  const ids = new Set();
  for (const route of report.defaultRoutes) if (route.kind === 'active') route.evidence.forEach((id) => ids.add(id));
  for (const prefix of report.advertised) {
    prefix.candidates.filter(({ kind }) => kind === 'preferred' || kind === 'deprecated')
      .forEach(({ evidence }) => evidence.forEach((id) => ids.add(id)));
  }
  for (const neighbor of report.neighbors) if (neighbor.kind === 'valid') neighbor.evidence.forEach((id) => ids.add(id));
  return [...ids].sort();
}

// 专用路由用途事件的恢复门槛：对应用途必须重新取得当前合格的更具体路由依据，
// 且依据中至少有一条是事件登记以后为相应目的地采集的新证据。
function purposeRecoveryEvidence(report, issue, db, openedAt) {
  const allPurposes = report.purposes ?? [];
  const byId = allPurposes.find((purpose) => purpose.id === issue.key);
  const targets = byId
    ? [byId]
    : allPurposes.filter((purpose) =>
      purpose.destinations.some((destination) => destination.destination === issue.key));
  check(targets.length > 0, 'recovery_missing', '未找到事件对应的专用路由用途');
  check(targets.every((purpose) => purpose.status === 'confirmed'), 'recovery_missing',
    '专用路由用途仍待核，需要相应目的地的新合格证据');
  const ids = new Set();
  for (const purpose of targets) {
    for (const destination of purpose.destinations) {
      if (issue.key !== purpose.id && destination.destination !== issue.key) continue;
      for (const candidate of destination.candidates) {
        if (candidate.kind === 'active' && candidate.compliant) {
          candidate.evidence.forEach((id) => ids.add(id));
        }
      }
    }
  }
  return [...ids].filter((id) => db.factById(id).captured > openedAt).sort(compare);
}

export function resolveIncident(db, raw, at) {
  shape(raw, 'resolution', ['id', 'operator', 'decision', 'note']);
  code(raw.id, 'resolution.id');
  code(raw.operator, 'resolution.operator');
  choose(raw.decision, ['recovered', 'closed'], 'resolution.decision');
  words(raw.note, 'resolution.note');
  const original = db.operation('incident', raw.id);
  check(original && !db.operation('incident-resolve', raw.id), 'incident_unavailable', '没有待处理事件');
  check(original.body.raw.owner === raw.operator, 'wrong_owner', '仅指定责任人可办理结论');
  let evidence = [];
  let policy = original.body.policy;
  if (raw.decision === 'recovered') {
    const report = latestReport(db, original.body.raw.scope, at);
    evidence = sources(report).filter((id) => db.factById(id).captured > original.at);
    if (String(original.body.issue.code).startsWith('purpose_')) {
      const freshRio = purposeRecoveryEvidence(report, original.body.issue, db, original.at);
      check(freshRio.length > 0, 'recovery_missing', '缺少事件后为相应目的地采集的新合格路由证据');
      evidence = [...new Set([...evidence, ...freshRio])].sort(compare);
    }
    check(report.state === 'ready' && evidence.length, 'recovery_missing', '现行网段未恢复或缺少事件后采集的可用证据');
    policy = report.policy;
  }
  const outcome = { raw, evidence, policy, original: original.seq };
  const row = db.append('incident-resolve', raw.id, at, outcome);
  return { sequence: row.seq, id: raw.id, decision: raw.decision, evidence, policy };
}

export function incidentStatus(db, id) {
  code(id, 'incident.id');
  const original = db.operation('incident', id);
  check(original, 'missing_incident', '未找到事件');
  const closed = db.operation('incident-resolve', id);
  return {
    id, openedAt: iso(original.at), opening: original.body,
    status: closed?.body.raw.decision ?? 'open',
    resolution: closed ? { at: iso(closed.at), ...closed.body } : null,
  };
}
