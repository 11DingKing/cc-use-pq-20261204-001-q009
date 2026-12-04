import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { execute } from '../lib/service.mjs';
import { buildPolicy } from '../lib/topology/policy.mjs';
import { authorize, decodeBatch } from '../lib/ipv6/observation.mjs';
import { checkRouteSummary } from '../lib/topology/classify.mjs';
import {
  adjacent, at, backend, broadAggregate, main, overlapPurposes, packet, ready,
  rio, rioRoute, rogueLink, rogueMAC, routePolicy, stamp,
} from '../examples/lab.mjs';

export function workspace(t) {
  const folder = mkdtempSync(join(tmpdir(), 'townlink-route-'));
  t.after(() => rmSync(folder, { force: true, recursive: true }));
  const path = join(folder, 'cases.sqlite');
  return { path, run(command, body, second) { return execute(path, command, body, at(second)); } };
}

test('purpose registration binds exact destinations to registered publishers and tolerates overlap', () => {
  const policy = buildPolicy(routePolicy());
  const binding = policy.bindings.get(main.site + '/' + main.segment);
  assert.equal(binding.purposes.length, 1);
  assert.equal(binding.purposes[0].id, 'counter-backend');
  assert.deepEqual(binding.purposes[0].destinations.map((d) => d.cidr), [backend]);
  assert.deepEqual(binding.purposes[0].publishers, ['gateway']);

  const overlapping = routePolicy({ purposes: overlapPurposes });
  assert.doesNotThrow(() => buildPolicy(overlapping));
  const alias = routePolicy();
  delete alias.sites[0].segments[0].purposes;
  alias.sites[0].segments[0].routePurposes = [
    { id: 'alias-purpose', destinations: [backend], publishers: ['gateway'] },
  ];
  assert.equal(buildPolicy(alias).bindings.get(main.site + '/' + main.segment).purposes[0].id, 'alias-purpose');

  const unknownPublisher = routePolicy();
  unknownPublisher.sites[0].segments[0].purposes[0].publishers = ['ghost-router'];
  assert.throws(() => buildPolicy(unknownPublisher), { code: 'unknown_purpose_publisher' });

  const hostBits = routePolicy();
  hostBits.sites[0].segments[0].purposes[0].destinations = ['2001:db8:be::1/64'];
  assert.throws(() => buildPolicy(hostBits), { code: 'non_network_prefix' });

  const noRioCollector = routePolicy();
  for (const collector of noRioCollector.sites[0].segments[0].collectors) {
    collector.kinds = collector.kinds.filter((kind) => kind !== 'route-summary');
  }
  assert.throws(() => buildPolicy(noRioCollector), { code: 'unobserved_purpose_route' });

  const rioKindAlias = routePolicy();
  for (const collector of rioKindAlias.sites[0].segments[0].collectors) {
    collector.kinds = collector.kinds.map((kind) => kind === 'route-summary' ? 'rio' : kind);
  }
  assert.doesNotThrow(() => buildPolicy(rioKindAlias));
});

test('route-summary decoder and classifier enforce the purpose policy contract', () => {
  const loaded = buildPolicy(routePolicy({ purposes: overlapPurposes }));
  const east = loaded.bindings.get(main.site + '/' + main.segment);
  const raw = packet('rio-decode', [
    rio('rio-ok', 5, [rioRoute(backend, 120, 'high')]),
    rio('rio-rogue', 6, [rioRoute(broadAggregate, 300)], { source: rogueLink, mac: rogueMAC }),
    rio('rio-alias-kind', 7, [rioRoute(adjacent, 300)], {}, { kind: 'rio' }),
  ]);
  const batch = decodeBatch(raw, at(8));
  assert.equal(batch.entries[0].kind, 'route-summary');
  assert.equal(batch.entries[2].kind, 'route-summary');
  assert.equal(batch.entries[0].body.routes[0].preference, 'high');
  assert.throws(() => decodeBatch(packet('bad-rio', [rio('bad', 5, [rioRoute(backend, 999999)])]), at(6)),
    { code: 'range' });
  assert.throws(() => decodeBatch(packet('dup-rio', [rio('dup', 5, [rioRoute(backend, 10), rioRoute(backend, 20)])]),
    at(6)), { code: 'duplicate' });

  const [ok, rogue, aliasKind] = batch.entries;
  assert.deepEqual(checkRouteSummary(east, ok).violations, []);
  assert.deepEqual(checkRouteSummary(east, ok).routes[0], {
    prefix: backend, reasons: [], purposeIds: ['counter-backend'],
  });
  const rogueAssessment = checkRouteSummary(east, rogue);
  assert.deepEqual(rogueAssessment.violations, ['router_identity']);
  assert.equal(rogueAssessment.router, null);
  assert.ok(rogueAssessment.routes[0].reasons.includes('rio_prefix_not_registered:' + broadAggregate));

  // 采集端只登记了 rio 类别别名时，授权仍然通过。
  const aliasPolicy = buildPolicy(routePolicy());
  for (const collector of aliasPolicy.bindings.get(main.site + '/' + main.segment).collectors) {
    collector.kinds = collector.kinds.map((kind) => kind === 'route-summary' ? 'rio' : kind);
  }
  const aliasBinding = aliasPolicy.bindings.get(main.site + '/' + main.segment);
  const aliasEntry = decodeBatch(packet('rio-kind-only', [rio('rio-kind', 5, [rioRoute(backend, 30)])]), at(6)).entries[0];
  assert.equal(authorize(aliasBinding, aliasEntry).id, 'mirror');

  const sameIdentityWrongMac = { ...ok, body: { ...ok.body, mac: rogueMAC } };
  assert.deepEqual(checkRouteSummary(east, sameIdentityWrongMac).violations, ['router_identity']);
});

test('purpose view distinguishes default-only, confirmed and withdrawn pending while default stays ready', (t) => {
  const { run } = workspace(t);
  run('initial', routePolicy(), 0);
  run('capture', ready('base', 2), 3);

  const baseline = run('purposes', { scope: main }, 4);
  assert.deepEqual(baseline.summary, { purposes: 1, confirmed: 0, pending: 0, default_only: 1, conflict: 0,
    unauthorizedClaims: 0 });
  assert.equal(baseline.purposes[0].status, 'default_only');
  assert.equal(baseline.purposes[0].destinations[0].kind, 'missing');
  assert.equal(baseline.segment.state, 'ready');
  assert.equal(baseline.segment.defaultRoutes[0].kind, 'active');
  assert.equal(run('status', { scope: main }, 4).purposeSummary.default_only, 1);

  run('capture', packet('rio-up', [rio('rio-good', 5, [rioRoute(backend, 600)])]), 6);
  const confirmed = run('routes', { scope: main }, 7);
  assert.equal(confirmed.purposes[0].status, 'confirmed');
  assert.equal(confirmed.purposes[0].destinations[0].kind, 'active');
  assert.deepEqual(confirmed.purposes[0].evidence, ['rio-good']);
  assert.deepEqual(confirmed.purposes[0].destinations[0].basis.publishers, ['gateway']);
  assert.equal(confirmed.claims[0].policy, 'conformant');

  run('capture', packet('rio-down', [rio('rio-withdraw', 10, [rioRoute(backend, 0)])]), 11);
  const pending = run('route-status', { scope: main }, 12);
  assert.equal(pending.purposes[0].status, 'pending');
  assert.equal(pending.purposes[0].destinations[0].kind, 'withdrawn');
  assert.equal(pending.segment.state, 'ready');
  assert.ok(pending.segment.defaultRoutes.some((route) => route.kind === 'active'));
  assert.deepEqual(pending.findings, [{ code: 'purpose_route_pending', key: 'counter-backend',
    evidence: ['rio-withdraw'] }]);
  assert.equal(run('purpose', { scope: main }, 12).purposes[0].status, 'pending');

  // 生命周期历史完整呈现四次结论切换。
  const history = run('timeline', { scope: main, start: stamp(4), end: stamp(12) }, 12);
  assert.deepEqual(history.periods.map((period) => period.decision.purposes[0].status),
    ['default_only', 'confirmed', 'pending']);
});

test('expired RIO basis also parks the purpose pending and a fresh summary restores it', (t) => {
  const { run } = workspace(t);
  run('initial', routePolicy(), 0);
  run('capture', ready('base', 2), 3);
  run('capture', packet('rio-short', [rio('rio-short-lived', 5, [rioRoute(backend, 10)])]), 6);
  assert.equal(run('purposes', { scope: main }, 7).purposes[0].status, 'confirmed');
  const expired = run('purposes', { scope: main }, 20);
  assert.equal(expired.purposes[0].status, 'pending');
  assert.equal(expired.purposes[0].destinations[0].kind, 'expired');
  run('capture', packet('rio-renew', [rio('rio-fresh', 18, [rioRoute(backend, 300)])]), 19);
  assert.equal(run('purposes', { scope: main }, 20).purposes[0].status, 'confirmed');
  assert.deepEqual(run('purposes', { scope: main }, 20).purposes[0].evidence, ['rio-fresh']);
});

test('equal-time contradictory RIO summaries keep a conflict until coherent evidence arrives', (t) => {
  const { run } = workspace(t);
  run('initial', routePolicy(), 0);
  run('capture', ready('base', 2), 3);
  run('capture', packet('rio-a', [rio('rio-a', 5, [rioRoute(backend, 300)])]), 6);
  run('capture', packet('rio-b', [rio('rio-b', 5, [rioRoute(backend, 300)], {}, { collector: 'reviewer' })]), 7);
  // 同一采集时刻、同一目的地但有效期互相矛盾的另一条摘要。
  run('capture', packet('rio-conflict', [rio('rio-clash', 5, [rioRoute(backend, 0)], {}, { collector: 'reviewer' })]), 8);
  const conflicted = run('purposes', { scope: main }, 9);
  assert.equal(conflicted.purposes[0].status, 'conflict');
  assert.ok(conflicted.findings.some((f) => f.code === 'purpose_route_conflict'));
  run('capture', packet('rio-clear', [rio('rio-clear', 12, [rioRoute(backend, 300)])]), 13);
  const clear = run('purposes', { scope: main }, 14);
  assert.equal(clear.purposes[0].status, 'confirmed');
  assert.deepEqual(clear.purposes[0].evidence, ['rio-clear']);
});

test('overlapping unauthorized claims never mask adjacent confirmed purpose conclusions', (t) => {
  const { run } = workspace(t);
  run('initial', routePolicy({ revision: 'overlap-test', purposes: overlapPurposes }), 0);
  run('capture', ready('base', 2), 3);
  run('capture', packet('authorized', [
    rio('be-ok', 5, [rioRoute(backend, 300)]),
    rio('bf-ok', 5, [rioRoute(adjacent, 300)]),
  ]), 6);
  run('capture', packet('rogue', [rio('rogue-wide', 7, [rioRoute(broadAggregate, 300)],
    { source: rogueLink, mac: rogueMAC })]), 8);
  run('capture', packet('gateway-wide', [rio('gw-wide', 10, [rioRoute(broadAggregate, 300)])]), 11);

  const view = run('purposes', { scope: main }, 12);
  assert.deepEqual(view.purposes.map((p) => [p.id, p.status]),
    [['counter-backend', 'confirmed'], ['counter-adjacent', 'confirmed']]);
  assert.deepEqual(view.purposes[0].evidence, ['be-ok']);
  assert.deepEqual(view.purposes[1].evidence, ['bf-ok']);

  const rogue = view.claims.find((c) => c.fact === 'rogue-wide');
  assert.equal(rogue.policy, 'unauthorized');
  assert.equal(rogue.publisher, null);
  assert.deepEqual(rogue.reasons.sort(), ['rio_prefix_not_registered:' + broadAggregate, 'router_identity']);
  assert.deepEqual(rogue.overlaps.map((o) => o.purpose).sort(), ['counter-adjacent', 'counter-backend']);

  const gwWide = view.claims.find((c) => c.fact === 'gw-wide');
  assert.equal(gwWide.policy, 'unauthorized');
  assert.equal(gwWide.publisher, 'gateway');
  assert.ok(gwWide.reasons.includes('rio_prefix_not_registered:' + broadAggregate));
  // 未获准声明只形成发现，不改变网段普通就绪结论。
  assert.equal(run('status', { scope: main }, 12).state, 'ready');
  assert.ok(view.findings.some((f) => f.code === 'purpose_route_unauthorized' && f.evidence[0] === 'rogue-wide'));

  const proof = run('reasoning', { scope: main }, 12);
  assert.ok(proof.entries.find((e) => e.id === 'be-ok').roles.some((role) => role.startsWith('purpose-route:active')));
  assert.ok(proof.entries.find((e) => e.id === 'rogue-wide').roles.includes('rio:unauthorized:active'));

  const page = run('evidence', { scope: main, from: stamp(4), to: stamp(12), kind: 'route-summary', limit: 10 }, 12);
  assert.deepEqual(page.page.map((e) => e.id).sort(), ['be-ok', 'bf-ok', 'gw-wide', 'rogue-wide']);
  const rioAliasPage = run('evidence', { scope: main, from: stamp(4), to: stamp(12), kind: 'rio', limit: 10 }, 12);
  assert.equal(rioAliasPage.page.length, 4);

  assert.equal(run('verify', {}, 12).facts, 7);
});

test('purpose incident recovery requires post-incident destination evidence and owner', (t) => {
  const { run } = workspace(t);
  run('initial', routePolicy(), 0);
  run('capture', ready('base', 2), 3);
  run('capture', packet('rio-up', [rio('rio-good', 5, [rioRoute(backend, 300)])]), 6);
  run('capture', packet('rio-down', [rio('rio-withdraw', 10, [rioRoute(backend, 0)])]), 11);
  const incident = { id: 'purpose-fix', owner: 'desk', operator: 'ops', scope: main,
    code: 'purpose_route_pending', key: 'counter-backend' };
  const opened = run('incident', incident, 12);
  assert.deepEqual(opened.issue.evidence, ['rio-withdraw']);
  assert.throws(() => run('incident', { ...incident, id: 'purpose-fix-2' }, 13), { code: 'incident_open' });

  // 事件后补交的摘要其采集时刻早于事件登记，不能作为恢复依据。
  run('capture', packet('late-old', [rio('rio-late-before-incident', 11, [rioRoute(backend, 300)])]), 13);
  assert.equal(run('purposes', { scope: main }, 14).purposes[0].status, 'confirmed');
  assert.throws(() => run('incident-resolve', { id: 'purpose-fix', operator: 'ops',
    decision: 'recovered', note: '尝试用旧证据恢复' }, 14), { code: 'wrong_owner' });
  assert.throws(() => run('incident-resolve', { id: 'purpose-fix', operator: 'desk',
    decision: 'recovered', note: '旧证据不算新合格证据' }, 14), { code: 'recovery_missing' });

  // 相应目的地的新合格证据到达后才能恢复。
  run('capture', packet('rio-recover', [rio('rio-recovered-new', 15, [rioRoute(backend, 300)])]), 16);
  const resolution = run('incident-resolve', { id: 'purpose-fix', operator: 'desk',
    decision: 'recovered', note: '新 RIO 摘要核对通过' }, 17);
  assert.deepEqual(resolution.evidence, ['rio-recovered-new']);
  assert.equal(run('incident-status', { id: 'purpose-fix' }, 18).status, 'recovered');
  assert.equal(run('verify', {}, 18).sequence, 8);
});

test('optional purposes report status but do not raise pending findings; rows expose state alias', (t) => {
  const { run } = workspace(t);
  const optionalPolicy = routePolicy();
  optionalPolicy.sites[0].segments[0].purposes[0].required = false;
  run('initial', optionalPolicy, 0);
  run('capture', ready('base', 2), 3);
  run('capture', packet('rio-down', [rio('rio-down', 10, [rioRoute(backend, 0)])]), 11);
  const view = run('purposes', { scope: main }, 12);
  assert.equal(view.purposes[0].status, 'pending');
  assert.equal(view.purposes[0].state, 'pending');
  assert.equal(view.findings.some((f) => f.code === 'purpose_route_pending'), false);
});

test('proposal preview evaluates purposes under the candidate policy and approval activates the contract', (t) => {
  const { run } = workspace(t);
  const base = routePolicy();
  delete base.sites[0].segments[0].purposes;
  run('initial', base, 0);
  run('capture', ready('base', 2), 3);
  run('capture', packet('rio-base', [rio('rio-preview', 5, [rioRoute(backend, 600)])]), 6);

  const candidate = routePolicy({ revision: 'route-rev', from: 20 });
  const proposal = run('proposal', { id: 'add-purpose', operator: 'planner',
    expectedPolicy: 'route-base', candidate }, 8);
  const mainRow = proposal.impact.rows.find((row) => row.scope.site === main.site);
  assert.deepEqual(mainRow.candidate.purposes.map((p) => [p.id, p.status]),
    [['counter-backend', 'confirmed']]);

  const review = run('review', { id: 'add-purpose', operator: 'auditor',
    decision: 'approve', digest: proposal.digest }, 9);
  assert.equal(review.version, 'route-rev');
  assert.equal(run('status', { scope: main, reference: stamp(19) }, 19).policy, 'route-base');
  const activated = run('purposes', { scope: main, reference: stamp(21) }, 21);
  assert.equal(activated.policy, 'route-rev');
  assert.equal(activated.purposes[0].status, 'default_only');
  assert.equal(run('verify', {}, 21).policy, 2);
});

test('inventory exposes registered purposes and the CLI help lists the new view', (t) => {
  const { run } = workspace(t);
  run('initial', routePolicy({ purposes: overlapPurposes }), 0);
  const inventory = run('inventory', { site: main.site }, 1);
  const group = inventory.groups.find((g) => g.scope.segment === main.segment);
  assert.deepEqual(group.purposes.map((p) => [p.id, p.destinations]),
    [['counter-backend', [{ cidr: backend }]], ['counter-adjacent', [{ cidr: adjacent }]]]);

  const cli = fileURLToPath(new URL('../bin/townlink.mjs', import.meta.url));
  const help = spawnSync(process.execPath, ['--disable-warning=ExperimentalWarning', cli, '--help'], { encoding: 'utf8' });
  assert.equal(help.status, 0);
  assert.ok(help.stdout.includes('purposes'));
  assert.ok(help.stdout.includes('route-summary'));
});
