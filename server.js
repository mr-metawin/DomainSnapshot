require('dotenv').config();
const express = require('express');
const path = require('path');
const { validateDomain, fetchLiveRdap } = require('./lib/rdap');
const {
  PRIMUS_PRODUCTION_ATTESTOR,
  isPrimusConfigured,
  computeSnapshotDigest,
  attestDomainRdap,
  verifyReceipt,
} = require('./lib/primus');
const { loadReceipts, saveReceipt, getReceiptById } = require('./lib/receipts');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json({ limit: '512kb' }));
app.use(express.static(path.join(__dirname, 'public')));

app.get('/api/health', (req, res) => {
  res.json({
    ok: true,
    service: 'DomainSnapshot',
    sdkVersion: '0.3.9',
    primusConfigured: isPrimusConfigured(),
    pinnedAttestor: PRIMUS_PRODUCTION_ATTESTOR,
    mode: isPrimusConfigured() ? 'live-zktls' : 'rdap-preview-and-verifier',
  });
});

/**
 * Live RDAP Preview (fetches real authoritative RDAP data, clearly marked unattested unless Primus runs)
 */
app.post('/api/rdap/preview', async (req, res) => {
  try {
    const domain = validateDomain(req.body && req.body.domain);
    const { rdapUrl, registryBase, tld, parsed } = await fetchLiveRdap(domain);
    const snapshotDigest = computeSnapshotDigest({
      domain: parsed.domain,
      registrar: parsed.registrar,
      expiryDate: parsed.expiryDate,
      nameservers: parsed.nameservers,
      rdapUrl,
    });

    res.json({
      ok: true,
      attested: false,
      mode: 'PREVIEW_UNATTESTED',
      rdapUrl,
      registryBase,
      tld,
      snapshot: parsed,
      snapshotDigest,
      fetchedAt: new Date().toISOString(),
    });
  } catch (err) {
    res.status(400).json({ ok: false, error: err.message || 'RDAP lookup failed.' });
  }
});

/**
 * Live Primus zkTLS Attestation endpoint
 */
app.post('/api/attest', async (req, res) => {
  try {
    const domain = validateDomain(req.body && req.body.domain);
    const userAddress = req.body && req.body.userAddress;

    const { rdapUrl, registryBase, tld, parsed } = await fetchLiveRdap(domain);

    if (!isPrimusConfigured()) {
      return res.status(503).json({
        ok: false,
        code: 'PRIMUS_NOT_CONFIGURED',
        error:
          'Server is running without PRIMUS_APP_ID / PRIMUS_APP_SECRET. Use Live RDAP Preview to inspect real registry data, or verify an existing signed receipt JSON.',
        rdapUrl,
        registryBase,
        tld,
        snapshot: parsed,
      });
    }

    const { attestation, snapshotDigest } = await attestDomainRdap({
      rdapUrl,
      parsed,
      userAddress,
    });

    const receiptPayload = {
      attested: true,
      rdapUrl,
      registryBase,
      snapshot: parsed,
      snapshotDigest,
      attestation,
    };

    const verification = verifyReceipt(receiptPayload);
    if (!verification.valid) {
      const failedNames = verification.checks.filter((c) => !c.passed).map((c) => `${c.name}: ${c.detail}`);
      console.error('Local 9-point verification failed:', failedNames);
      return res.status(500).json({
        ok: false,
        error: `Generated attestation failed local 9-point verification (${failedNames.join('; ')}).`,
        rdapUrl,
        snapshot: parsed,
        snapshotDigest,
        verification,
      });
    }

    const saved = saveReceipt(receiptPayload);
    res.json({
      ok: true,
      receipt: saved,
      verification,
    });
  } catch (err) {
    const status = err.code === 'PRIMUS_NOT_CONFIGURED' ? 503 : 400;
    res.status(status).json({ ok: false, error: err.message || 'Attestation failed.' });
  }
});

/**
 * Standalone 9-Point Cryptographic Receipt Verifier (fail-closed)
 */
app.post('/api/verify', (req, res) => {
  try {
    const receipt = req.body && req.body.receipt ? req.body.receipt : req.body;
    const result = verifyReceipt(receipt);
    const status = result.valid ? 200 : 400;
    res.status(status).json({
      ok: result.valid,
      ...result,
    });
  } catch (err) {
    res.status(400).json({
      ok: false,
      valid: false,
      error: err.message || 'Verification failed.',
    });
  }
});

app.get('/api/receipts', (req, res) => {
  const list = loadReceipts().map((r) => ({
    id: r.id,
    createdAt: r.createdAt,
    domain: r.snapshot && r.snapshot.domain,
    registrar: r.snapshot && r.snapshot.registrar,
    expiryDate: r.snapshot && r.snapshot.expiryDate,
    nameserversCount: r.snapshot && Array.isArray(r.snapshot.nameservers) ? r.snapshot.nameservers.length : 0,
    snapshotDigest: r.snapshotDigest,
    attested: Boolean(r.attested),
  }));
  res.json({ ok: true, receipts: list });
});

app.get('/api/receipts/:id', (req, res) => {
  const receipt = getReceiptById(req.params.id);
  if (!receipt) {
    return res.status(404).json({ ok: false, error: 'Receipt not found.' });
  }
  const verification = verifyReceipt(receipt);
  res.json({ ok: true, receipt, verification });
});

app.listen(PORT, () => {
  console.log(`DomainSnapshot running at http://localhost:${PORT}`);
});
