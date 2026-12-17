'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const {
  CERT_TYPES,
  runWatcherFrostDkg,
  signWatcherCertificate,
  verifyWatcherCertificate,
  saveKeyPackageAtomic,
  loadKeyPackage,
} = require('../src/crypto/frost');
const {
  extractSubnetPrefix,
  assessWatcherQuorum,
} = require('../src/bridge/quorum-guard');

test('5-of-7 RFC 9591 ed25519_FROST DKG signs and verifies GUARD, ISOLATE, and PATCH certificates', () => {
  const dkg = runWatcherFrostDkg({ min: 5, max: 7, sessionId: 'test-dkg-1' });
  assert.equal(dkg.packages.length, 7);
  assert.match(dkg.groupPubKeyHex, /^[0-9a-f]{64}$/);

  for (const certType of [CERT_TYPES.GUARD, CERT_TYPES.ISOLATE, CERT_TYPES.PATCH]) {
    const payload = {
      certId: `cert-${certType}-1`,
      appId: 'superdex',
      expiresAtLcl: 500,
      note: 'test',
    };
    const res = signWatcherCertificate({
      certType,
      payload,
      keyPackages: dkg.packages,
      lclSeqNo: 100,
    });
    assert.equal(res.ok, true);
    assert.equal(res.certificate.signerIds.length, 5);
    assert.equal(res.blamedSigners.length, 0);

    const ver = verifyWatcherCertificate(res.certificate, dkg.groupPubKeyHex, 'superdex', { currentLcl: 100 });
    assert.equal(ver.ok, true);

    // Domain separation & tamper rejection checks
    assert.equal(verifyWatcherCertificate(res.certificate, dkg.groupPubKeyHex, 'everlink-core', { currentLcl: 100 }).ok, false);
    assert.equal(verifyWatcherCertificate(res.certificate, dkg.groupPubKeyHex, 'superdex', { currentLcl: 501 }).ok, false);

    const tampered = JSON.parse(JSON.stringify(res.certificate));
    tampered.payload.note = 'tampered';
    assert.equal(verifyWatcherCertificate(tampered, dkg.groupPubKeyHex, 'superdex', { currentLcl: 100 }).ok, false);

    const wrongType = JSON.parse(JSON.stringify(res.certificate));
    wrongType.certType = certType === CERT_TYPES.GUARD ? CERT_TYPES.PATCH : CERT_TYPES.GUARD;
    assert.equal(verifyWatcherCertificate(wrongType, dkg.groupPubKeyHex, 'superdex', { currentLcl: 100 }).ok, false);
  }
});

test('FROST.verifyShare catches corrupt & dropped shares, records blame, rotates quorum, and succeeds', () => {
  const dkg = runWatcherFrostDkg({ min: 5, max: 7, sessionId: 'test-dkg-blame' });
  const badId1 = dkg.packages[0].secret.identifier;
  const badId2 = dkg.packages[1].secret.identifier;

  const res = signWatcherCertificate({
    certType: CERT_TYPES.ISOLATE,
    payload: { certId: 'iso-blame-1', appId: 'sovereign-mesh', expiresAtLcl: 999 },
    keyPackages: dkg.packages,
    lclSeqNo: 0,
    faultHooks: {
      [badId1]: 'corrupt_round2',
      [badId2]: 'drop_round2',
    },
  });

  assert.equal(res.ok, true);
  assert.equal(res.blamedSigners.length, 2);
  assert.equal(res.blamedSigners.some((b) => b.id === badId1 && b.reason === 'invalid_share'), true);
  assert.equal(res.blamedSigners.some((b) => b.id === badId2 && b.reason === 'missing_share'), true);
  assert.equal(verifyWatcherCertificate(res.certificate, dkg.groupPubKeyHex, 'sovereign-mesh').ok, true);

  // If 3 of 7 fail, 5-of-7 quorum safely fails closed
  const badId3 = dkg.packages[2].secret.identifier;
  const failRes = signWatcherCertificate({
    certType: CERT_TYPES.ISOLATE,
    payload: { certId: 'iso-blame-2', appId: 'sovereign-mesh', expiresAtLcl: 999 },
    keyPackages: dkg.packages,
    lclSeqNo: 0,
    faultHooks: {
      [badId1]: 'corrupt_round2',
      [badId2]: 'drop_round2',
      [badId3]: 'offline',
    },
  });
  assert.equal(failRes.ok, false);
  assert.equal(failRes.error, 'insufficient_honest_watchers');
});

test('saveKeyPackageAtomic refuses writing secrets inside contract_fs and persists 0o600 outside', () => {
  const dkg = runWatcherFrostDkg({ min: 3, max: 4, sessionId: 'test-dkg-save' });
  assert.throws(
    () => saveKeyPackageAtomic('/tmp/node/contract_fs/mnt/keys', 'frost.json', dkg.packages[0]),
    /Refusing to persist secret FROST key share inside contract_fs/
  );

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'ew-key-test-'));
  try {
    const saved = saveKeyPackageAtomic(tmpDir, 'frost.json', dkg.packages[0]);
    const mode = fs.statSync(saved).mode & 0o777;
    assert.equal(mode, 0o600);
    const loaded = loadKeyPackage(tmpDir, 'frost.json');
    assert.equal(loaded.groupPubKeyHex, dkg.groupPubKeyHex);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('assessWatcherQuorum enforces /16, /48, ASN, domain, learner staging, and Watcher-Target disjointness', () => {
  assert.equal(extractSubnetPrefix('198.51.100.7'), 'v4:198.51/16');
  assert.equal(extractSubnetPrefix('::ffff:198.51.100.7'), 'v4:198.51/16');
  assert.equal(extractSubnetPrefix('::ffff:c633:6407'), 'v4:198.51/16');
  assert.equal(extractSubnetPrefix('2001:db8:abcd::1'), 'v6:2001:0db8:abcd/48');

  const watchers = [
    { pubKeyHex: 'ed01', ip: '198.51.100.1', asn: 'AS64501', domain: 'a.w1.net', hostAddress: 'rW1', daemonSynced: true },
    { pubKeyHex: 'ed02', ip: '203.0.113.1', asn: 'AS64502', domain: 'a.w2.org', hostAddress: 'rW2', daemonSynced: true },
    { pubKeyHex: 'ed03', ip: '192.0.2.1', asn: 'AS64503', domain: 'a.w3.io', hostAddress: 'rW3', daemonSynced: true },
    { pubKeyHex: 'ed04', ip: '2001:db8:1001::1', asn: 'AS64504', domain: 'a.w4.dev', hostAddress: 'rW4', daemonSynced: true },
    { pubKeyHex: 'ed05', ip: '2001:db8:2002::1', asn: 'AS64505', domain: 'a.w5.uk', hostAddress: 'rW5', daemonSynced: true },
    { pubKeyHex: 'ed06', ip: '198.18.5.1', asn: 'AS64506', domain: 'a.w6.de', hostAddress: 'rW6', daemonSynced: false },
  ];

  const disjointTargets = [
    { ip: '10.99.1.1', asn: 'AS11878', hostAddress: 'rTarget1' },
  ];

  const okRes = assessWatcherQuorum(watchers, {
    quorumThreshold: 5,
    maxPerSubnet: 1,
    maxPerAsn: 1,
    maxPerDomain: 1,
    targetHosts: disjointTargets,
  });
  assert.equal(okRes.trusted, true);
  assert.equal(okRes.activeSigners.length, 5);
  assert.equal(okRes.learners.length, 1);

  // Overlapping target ASN/subnet/hostAddress MUST fail disjointness
  const overlappingTargets = [
    { ip: '198.51.200.9', asn: 'AS64502', hostAddress: 'rW3' },
  ];
  const badRes = assessWatcherQuorum(watchers, {
    quorumThreshold: 5,
    maxPerSubnet: 1,
    maxPerAsn: 1,
    maxPerDomain: 1,
    targetHosts: overlappingTargets,
  });
  assert.equal(badRes.trusted, false);
  const overlapAxes = new Set(badRes.violations.filter((v) => v.code === 'target_host_overlap').map((v) => v.axis));
  assert.equal(overlapAxes.has('subnet'), true);
  assert.equal(overlapAxes.has('asn'), true);
  assert.equal(overlapAxes.has('hostAddress'), true);
});
