import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  adjacent, backend, broadAggregate, main, overlapPurposes, packet, ready, rio, rioRoute,
  rogueLink, rogueMAC, routePolicy, stamp,
} from './lab.mjs';

const cli = fileURLToPath(new URL('../bin/townlink.mjs', import.meta.url));
const root = mkdtempSync(join(tmpdir(), 'townlink-rio-'));

function driver(file) {
  return function invoke(command, input, reference) {
    const outcome = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', cli,
      '--db', file, '--at', stamp(reference), command], {
      input: JSON.stringify(input), encoding: 'utf8', timeout: 5000,
    });
    if (outcome.status !== 0) {
      throw new Error(command + ' @' + reference + ' failed: ' + (outcome.stderr || outcome.stdout || outcome.error));
    }
    return JSON.parse(outcome.stdout);
  };
}

const transcript = {};

try {
  // 场景一：项目内实际登记一次“柜面后台”专用路由用途，办理退出、恢复并复查。
  const workflowDb = join(root, 'workflow.sqlite');
  const invoke = driver(workflowDb);

  invoke('initial', routePolicy(), 0);
  invoke('capture', ready('counter-baseline', 2), 3);

  const before = invoke('purposes', { scope: main }, 4);
  assert.equal(before.summary.default_only, 1);
  assert.equal(before.purposes[0].status, 'default_only');
  assert.equal(invoke('status', { scope: main }, 4).state, 'ready');
  transcript.baseline = { purpose: before.purposes[0].status, segment: 'ready',
    ordinaryDefault: before.segment.defaultRoutes.map((r) => r.kind) };

  invoke('capture', packet('rio-announce', [rio('rio-backend-up', 5, [rioRoute(backend, 600)])]), 6);
  const confirmed = invoke('purposes', { scope: main }, 7);
  assert.equal(confirmed.purposes[0].status, 'confirmed');
  assert.deepEqual(confirmed.purposes[0].evidence, ['rio-backend-up']);
  assert.equal(confirmed.segment.defaultRoutes[0].kind, 'active');
  transcript.confirmed = { purpose: confirmed.purposes[0].status, evidence: confirmed.purposes[0].evidence,
    basis: confirmed.purposes[0].destinations[0].basis };

  // 专用路由撤回：routeSeconds=0 的合成 RIO 摘要。
  invoke('capture', packet('rio-withdraw-batch', [rio('rio-backend-down', 10, [rioRoute(backend, 0)])]), 11);
  const pending = invoke('purposes', { scope: main }, 12);
  assert.equal(pending.purposes[0].status, 'pending');
  assert.equal(pending.segment.state, 'ready');
  assert.ok(pending.segment.defaultRoutes.some((route) => route.kind === 'active'));
  assert.deepEqual(pending.findings.map((f) => [f.code, f.key]),
    [['purpose_route_pending', 'counter-backend']]);
  assert.equal(invoke('status', { scope: main }, 12).purposes[0].status, 'pending');
  transcript.withdrawn = { purpose: pending.purposes[0].status, segment: pending.segment.state,
    ordinaryDefault: pending.segment.defaultRoutes.map((r) => [r.router, r.kind]),
    findings: pending.findings };

  invoke('incident', { id: 'counter-rio-pending', owner: 'desk', operator: 'ops', scope: main,
    code: 'purpose_route_pending', key: 'counter-backend' }, 12);

  // 恢复必须有相应目的地的新合格证据。
  invoke('capture', packet('rio-recover-batch', [rio('rio-backend-recovered', 20, [rioRoute(backend, 300)])]), 21);
  const recovered = invoke('purposes', { scope: main }, 22);
  assert.equal(recovered.purposes[0].status, 'confirmed');
  assert.deepEqual(recovered.purposes[0].evidence, ['rio-backend-recovered']);

  const resolution = invoke('incident-resolve', { id: 'counter-rio-pending', operator: 'desk',
    decision: 'recovered', note: '收到柜面后台目的地的新合格 RIO 摘要' }, 23);
  assert.deepEqual(resolution.evidence, ['rio-backend-recovered']);
  assert.equal(invoke('incident-status', { id: 'counter-rio-pending' }, 24).status, 'recovered');

  const history = invoke('timeline', { scope: main, start: stamp(4), end: stamp(24) }, 24);
  const purposeSequence = history.periods.map((period) => period.decision.purposes?.[0]?.status ?? null);
  assert.ok(purposeSequence.includes('default_only'));
  assert.ok(purposeSequence.includes('confirmed'));
  assert.ok(purposeSequence.includes('pending'));
  assert.equal(history.periods.at(-1).decision.purposes[0].status, 'confirmed');

  const verified = invoke('verify', {}, 24);
  assert.equal(verified.sequence, 7);
  assert.equal(verified.facts, 6);
  transcript.recovered = { purpose: recovered.purposes[0].status, evidence: recovered.purposes[0].evidence,
    incident: resolution.decision, resolutionEvidence: resolution.evidence };
  transcript.timelinePurposeSequence = purposeSequence;
  transcript.verifiedWorkflow = { sequence: verified.sequence, policy: verified.policy, facts: verified.facts };

  // 场景二：候选范围重叠。未获准的宽泛声明不得遮住相邻已确认范围的结论。
  const overlapDb = join(root, 'overlap.sqlite');
  const overlapInvoke = driver(overlapDb);
  overlapInvoke('initial', routePolicy({ revision: 'overlap-base', purposes: overlapPurposes }), 0);
  overlapInvoke('capture', ready('overlap-baseline', 2), 3);
  overlapInvoke('capture', packet('overlap-authorized', [
    rio('rio-be-ok', 5, [rioRoute(backend, 300)]),
    rio('rio-bf-ok', 5, [rioRoute(adjacent, 300)]),
  ]), 6);
  overlapInvoke('capture', packet('overlap-rogue', [
    rio('rio-rogue-wide', 7, [rioRoute(broadAggregate, 300)], { source: rogueLink, mac: rogueMAC }),
  ]), 8);
  overlapInvoke('capture', packet('overlap-gateway-wide', [
    rio('rio-gw-wide', 10, [rioRoute(broadAggregate, 300)]),
  ]), 11);

  const overlap = overlapInvoke('purposes', { scope: main }, 12);
  assert.deepEqual(overlap.purposes.map((purpose) => [purpose.id, purpose.status]),
    [['counter-backend', 'confirmed'], ['counter-adjacent', 'confirmed']]);
  assert.deepEqual(overlap.purposes[0].evidence, ['rio-be-ok']);
  assert.deepEqual(overlap.purposes[1].evidence, ['rio-bf-ok']);
  const rogueClaim = overlap.claims.find((claim) => claim.fact === 'rio-rogue-wide');
  assert.equal(rogueClaim.policy, 'unauthorized');
  assert.equal(rogueClaim.publisher, null);
  assert.deepEqual(rogueClaim.overlaps.map((relation) => relation.purpose).sort(),
    ['counter-adjacent', 'counter-backend']);
  const gatewayWide = overlap.claims.find((claim) => claim.fact === 'rio-gw-wide');
  assert.equal(gatewayWide.policy, 'unauthorized');
  assert.equal(gatewayWide.publisher, 'gateway');
  assert.ok(gatewayWide.reasons.some((reason) => reason.startsWith('rio_prefix_not_registered:')));
  assert.deepEqual(overlap.findings.map((finding) => finding.key).sort(),
    [broadAggregate, broadAggregate]);
  const overlapVerified = overlapInvoke('verify', {}, 12);
  assert.equal(overlapVerified.facts, 7);
  transcript.overlap = {
    purposes: overlap.purposes.map((purpose) => ({ id: purpose.id, status: purpose.status,
      evidence: purpose.evidence })),
    unauthorizedClaims: overlap.claims.filter((claim) => claim.policy === 'unauthorized')
      .map((claim) => ({ fact: claim.fact, prefix: claim.prefix, publisher: claim.publisher,
        reasons: claim.reasons, overlaps: claim.overlaps.map((o) => o.purpose) })),
    findings: overlap.findings,
    verified: { sequence: overlapVerified.sequence, facts: overlapVerified.facts },
  };

  console.log(JSON.stringify({ ok: true, ...transcript }, null, 2));
} finally {
  rmSync(root, { recursive: true, force: true });
}
