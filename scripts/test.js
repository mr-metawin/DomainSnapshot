const assert = require('assert');
const { validateDomain, parseRdapResponse, fetchLiveRdap } = require('../lib/rdap');
const { computeSnapshotDigest, verifyReceipt } = require('../lib/primus');

async function runTests() {
  console.log('Running DomainSnapshot test suite...');

  // 1. Domain validation & SSRF guard
  assert.strictEqual(validateDomain('Example.COM.'), 'example.com');
  assert.throws(() => validateDomain('127.0.0.1'), /IP addresses/);
  assert.throws(() => validateDomain('localhost'), /Internal/);
  assert.throws(() => validateDomain('metadata.google.internal'), /Internal/);
  assert.throws(() => validateDomain('https://example.com/path'), /bare domain/);
  assert.throws(() => validateDomain('example.com:8080'), /bare domain/);
  console.log('  [PASS] 1. Domain validation & SSRF guard');

  // 2. RFC 9083 RDAP parser
  const sampleRdap = {
    ldhName: 'EXAMPLE.COM',
    entities: [
      {
        roles: ['registrar'],
        publicIds: [{ type: 'IANA Registrar ID', identifier: '376' }],
        vcardArray: ['vcard', [['version', {}, 'text', '4.0'], ['fn', {}, 'text', 'RESERVED-IANA']]],
      },
    ],
    events: [
      { eventAction: 'registration', eventDate: '1995-08-14T04:00:00Z' },
      { eventAction: 'expiration', eventDate: '2027-08-13T04:00:00Z' },
    ],
    nameservers: [
      { ldhName: 'B.IANA-SERVERS.NET' },
      { ldhName: 'A.IANA-SERVERS.NET' },
    ],
  };
  const parsed = parseRdapResponse(sampleRdap, 'example.com');
  assert.strictEqual(parsed.domain, 'example.com');
  assert.strictEqual(parsed.registrar, 'RESERVED-IANA');
  assert.strictEqual(parsed.registrarIanaId, '376');
  assert.strictEqual(parsed.expiryDate, '2027-08-13T04:00:00Z');
  assert.deepStrictEqual(parsed.nameservers, ['a.iana-servers.net', 'b.iana-servers.net']);
  console.log('  [PASS] 2. RFC 9083 RDAP parser');

  // 3. Snapshot digest determinism
  const d1 = computeSnapshotDigest({ ...parsed, rdapUrl: 'https://rdap.verisign.com/com/v1/domain/example.com' });
  const d2 = computeSnapshotDigest({ ...parsed, nameservers: [...parsed.nameservers].reverse(), rdapUrl: 'https://rdap.verisign.com/com/v1/domain/example.com' });
  assert.strictEqual(d1, d2);
  console.log('  [PASS] 3. Snapshot SHA-256 digest determinism');

  // 4. Fail-closed verifier rejects forged/incomplete receipts
  const forged = {
    snapshot: parsed,
    snapshotDigest: d1,
    attestation: {
      request: { url: 'https://rdap.verisign.com/com/v1/domain/example.com', method: 'GET' },
      reponseResolve: [
        { parsePath: '$.ldhName' },
        { parsePath: '$.events' },
        { parsePath: '$.nameservers' },
        { parsePath: '$.entities' },
      ],
      data: '{"ldhName":"EXAMPLE.COM"}',
      timestamp: Date.now(),
      attestors: [{ attestorAdd: '0x5Ed3176045F68617B0958a61ac1868875C98C14d' }],
      signatures: ['0x' + '00'.repeat(65)],
    },
  };
  const vRes = verifyReceipt(forged);
  assert.strictEqual(vRes.valid, false);
  const sigCheck = vRes.checks.find((c) => c.name.includes('ECDSA'));
  assert.strictEqual(sigCheck.passed, false);
  console.log('  [PASS] 4. Fail-closed 9-point verifier rejects forged signature');

  // 5. Live RDAP fetch test
  const live = await fetchLiveRdap('example.com');
  assert.strictEqual(live.parsed.domain, 'example.com');
  assert.ok(live.rdapUrl.startsWith('https://'));
  assert.ok(live.parsed.nameservers.length > 0);
  console.log(`  [PASS] 5. Live RDAP fetch (${live.rdapUrl})`);

  console.log('All 5/5 test suites passed!');
}

runTests().catch((err) => {
  console.error('Test failed:', err);
  process.exit(1);
});
