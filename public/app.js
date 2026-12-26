(() => {
  const domainInput = document.getElementById('domain-input');
  const domainForm = document.getElementById('domain-form');
  const previewBtn = document.getElementById('preview-btn');
  const attestBtn = document.getElementById('attest-btn');
  const actionError = document.getElementById('action-error');
  const actionInfo = document.getElementById('action-info');

  const sdkStatusDot = document.getElementById('sdk-status-dot');
  const sdkStatusText = document.getElementById('sdk-status-text');

  const emptyState = document.getElementById('empty-state');
  const snapshotView = document.getElementById('snapshot-view');
  const snapshotBadge = document.getElementById('snapshot-badge');

  const snapDomain = document.getElementById('snap-domain');
  const snapExpiry = document.getElementById('snap-expiry');
  const snapRegistrar = document.getElementById('snap-registrar');
  const snapRegistrarId = document.getElementById('snap-registrar-id');
  const snapNameservers = document.getElementById('snap-nameservers');
  const snapRdapUrl = document.getElementById('snap-rdap-url');
  const snapDigest = document.getElementById('snap-digest');
  const receiptActions = document.getElementById('receipt-actions');
  const downloadJsonBtn = document.getElementById('download-json-btn');
  const verifyActiveBtn = document.getElementById('verify-active-btn');

  const verificationPanel = document.getElementById('verification-panel');
  const verifySummaryBadge = document.getElementById('verify-summary-badge');
  const verifyChecksList = document.getElementById('verify-checks-list');

  const verifierModal = document.getElementById('verifier-modal');
  const openVerifierBtn = document.getElementById('open-verifier-btn');
  const closeVerifierBtn = document.getElementById('close-verifier-btn');
  const verifierJsonInput = document.getElementById('verifier-json-input');
  const runModalVerifyBtn = document.getElementById('run-modal-verify-btn');
  const modalVerifyStatus = document.getElementById('modal-verify-status');
  const modalVerifyChecks = document.getElementById('modal-verify-checks');

  let activeReceipt = null;

  function showError(msg) {
    actionError.textContent = msg;
    actionError.classList.remove('hidden');
    actionInfo.classList.add('hidden');
  }

  function showInfo(msg) {
    actionInfo.textContent = msg;
    actionInfo.classList.remove('hidden');
    actionError.classList.add('hidden');
  }

  function clearMessages() {
    actionError.classList.add('hidden');
    actionInfo.classList.add('hidden');
  }

  async function checkHealth() {
    try {
      const res = await fetch('/api/health');
      const data = await res.json();
      if (data.primusConfigured) {
        sdkStatusDot.className = 'w-2 h-2 rounded-full bg-emerald-500';
        sdkStatusText.textContent = 'Primus zkTLS Live';
      } else {
        sdkStatusDot.className = 'w-2 h-2 rounded-full bg-amber-500';
        sdkStatusText.textContent = 'RDAP Preview + Verifier';
      }
    } catch {
      sdkStatusDot.className = 'w-2 h-2 rounded-full bg-red-500';
      sdkStatusText.textContent = 'Server Offline';
    }
  }

  function formatDate(iso) {
    if (!iso) return 'Not provided';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return iso;
    return d.toISOString().slice(0, 10) + ' (UTC)';
  }

  function renderSnapshot({ snapshot, rdapUrl, snapshotDigest, attested, receipt }) {
    emptyState.classList.add('hidden');
    snapshotView.classList.remove('hidden');

    snapDomain.textContent = snapshot.domain || '—';
    snapExpiry.textContent = formatDate(snapshot.expiryDate);
    snapRegistrar.textContent = snapshot.registrar || 'Unknown';
    snapRegistrarId.textContent = snapshot.registrarIanaId
      ? `IANA Registrar ID: ${snapshot.registrarIanaId}`
      : '';

    snapNameservers.innerHTML = '';
    if (Array.isArray(snapshot.nameservers) && snapshot.nameservers.length > 0) {
      snapshot.nameservers.forEach((ns) => {
        const pill = document.createElement('span');
        pill.className =
          'px-2.5 py-1 rounded-lg bg-slate-100 border border-slate-200 font-mono text-xs text-slate-800';
        pill.textContent = ns;
        snapNameservers.appendChild(pill);
      });
    } else {
      snapNameservers.innerHTML = '<span class="text-xs text-slate-400">None listed</span>';
    }

    snapRdapUrl.textContent = rdapUrl || '—';
    snapDigest.textContent = snapshotDigest || '—';

    if (attested && receipt) {
      activeReceipt = receipt;
      snapshotBadge.className =
        'inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-emerald-50 text-emerald-700 border border-emerald-200';
      snapshotBadge.textContent = 'Primus zkTLS Attested';
      receiptActions.classList.remove('hidden');
    } else {
      activeReceipt = null;
      snapshotBadge.className =
        'inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold bg-amber-50 text-amber-800 border border-amber-200';
      snapshotBadge.textContent = 'UNATTESTED PREVIEW (Live RDAP)';
      receiptActions.classList.add('hidden');
      verificationPanel.classList.add('hidden');
    }
  }

  function renderChecks(container, checks) {
    container.innerHTML = '';
    checks.forEach((chk) => {
      const card = document.createElement('div');
      card.className = chk.passed
        ? 'p-2.5 rounded-xl bg-emerald-50/70 border border-emerald-200 text-xs'
        : 'p-2.5 rounded-xl bg-red-50/70 border border-red-200 text-xs';
      card.innerHTML = `
        <div class="flex items-center justify-between gap-2 font-semibold ${
          chk.passed ? 'text-emerald-900' : 'text-red-900'
        }">
          <span>${chk.name}</span>
          <span class="font-mono">${chk.passed ? 'PASS' : 'FAIL'}</span>
        </div>
        <div class="mt-0.5 font-mono text-[11px] truncate ${
          chk.passed ? 'text-emerald-700' : 'text-red-700'
        }" title="${chk.detail}">${chk.detail}</div>
      `;
      container.appendChild(card);
    });
  }

  async function runPreview() {
    clearMessages();
    previewBtn.disabled = true;
    previewBtn.textContent = 'Querying RDAP...';
    try {
      const res = await fetch('/api/rdap/preview', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: domainInput.value }),
      });
      const data = await res.json();
      if (!res.ok || !data.ok) {
        throw new Error(data.error || 'RDAP lookup failed.');
      }
      renderSnapshot({
        snapshot: data.snapshot,
        rdapUrl: data.rdapUrl,
        snapshotDigest: data.snapshotDigest,
        attested: false,
      });
    } catch (err) {
      showError(err.message);
    } finally {
      previewBtn.disabled = false;
      previewBtn.textContent = 'Inspect Live RDAP';
    }
  }

  const attestProgress = document.getElementById('attest-progress');
  const attestProgressList = document.getElementById('attest-progress-list');

  function renderProgress(activeIndex, failed = false) {
    const steps = [
      '1. Validating domain & SSRF guard',
      '2. Resolving authoritative RDAP endpoint',
      '3. Running Primus zkTLS proxytls attestation',
      '4. Running 9-point cryptographic verification',
    ];
    attestProgress.classList.remove('hidden');
    attestProgressList.innerHTML = '';
    steps.forEach((label, idx) => {
      const li = document.createElement('li');
      let badge = '<span class="font-mono text-slate-400">WAIT</span>';
      let textClass = 'text-slate-400';
      if (idx < activeIndex) {
        badge = '<span class="font-mono font-semibold text-emerald-600">DONE</span>';
        textClass = 'text-slate-700';
      } else if (idx === activeIndex) {
        if (failed) {
          badge = '<span class="font-mono font-semibold text-red-600">FAIL</span>';
          textClass = 'text-red-700 font-medium';
        } else {
          badge = '<span class="font-mono font-semibold text-emerald-600 animate-pulse">RUNNING...</span>';
          textClass = 'text-slate-900 font-medium';
        }
      }
      li.className = `flex items-center justify-between gap-2 ${textClass}`;
      li.innerHTML = `<span>${label}</span>${badge}`;
      attestProgressList.appendChild(li);
    });
  }

  function showVerificationPanel(verification) {
    if (!verification || !Array.isArray(verification.checks)) return;
    verificationPanel.classList.remove('hidden');
    verifySummaryBadge.className = verification.valid
      ? 'px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-emerald-100 text-emerald-800'
      : 'px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-red-100 text-red-800';
    verifySummaryBadge.textContent = `${verification.passedCount}/${verification.totalCount} ${verification.valid ? 'PASS' : 'FAIL'}`;
    renderChecks(verifyChecksList, verification.checks);
  }

  async function runAttest() {
    clearMessages();
    attestBtn.disabled = true;
    attestBtn.textContent = 'Running...';
    renderProgress(0);
    const t1 = setTimeout(() => renderProgress(1), 350);
    const t2 = setTimeout(() => renderProgress(2), 900);
    try {
      const res = await fetch('/api/attest', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain: domainInput.value }),
      });
      clearTimeout(t1);
      clearTimeout(t2);
      renderProgress(3);
      const data = await res.json();
      if (!res.ok || !data.ok) {
        renderProgress(3, true);
        if (data.snapshot && data.rdapUrl) {
          renderSnapshot({
            snapshot: data.snapshot,
            rdapUrl: data.rdapUrl,
            snapshotDigest: data.snapshotDigest || 'Requires PRIMUS_APP_ID & PRIMUS_APP_SECRET',
            attested: false,
          });
        }
        if (data.verification) {
          showVerificationPanel(data.verification);
        }
        throw new Error(data.error || 'Attestation failed.');
      }
      renderProgress(4);
      renderSnapshot({
        snapshot: data.receipt.snapshot,
        rdapUrl: data.receipt.rdapUrl,
        snapshotDigest: data.receipt.snapshotDigest,
        attested: true,
        receipt: data.receipt,
      });
      if (data.verification) {
        showVerificationPanel(data.verification);
      }
      showInfo('Primus zkTLS attestation generated and verified locally.');
    } catch (err) {
      clearTimeout(t1);
      clearTimeout(t2);
      showError(err.message);
    } finally {
      attestBtn.disabled = false;
      attestBtn.textContent = 'Attest with Primus';
    }
  }

  domainForm.addEventListener('submit', (e) => {
    e.preventDefault();
    runPreview();
  });

  attestBtn.addEventListener('click', runAttest);

  downloadJsonBtn.addEventListener('click', () => {
    if (!activeReceipt) return;
    const blob = new Blob([JSON.stringify(activeReceipt, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `domainsnapshot-${activeReceipt.snapshot.domain}.json`;
    a.click();
    URL.revokeObjectURL(url);
  });

  verifyActiveBtn.addEventListener('click', async () => {
    if (!activeReceipt) return;
    const res = await fetch('/api/verify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ receipt: activeReceipt }),
    });
    const data = await res.json();
    verificationPanel.classList.remove('hidden');
    verifySummaryBadge.className = data.valid
      ? 'px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-emerald-100 text-emerald-800'
      : 'px-2.5 py-0.5 rounded-full text-xs font-mono font-semibold bg-red-100 text-red-800';
    verifySummaryBadge.textContent = `${data.passedCount}/${data.totalCount} ${data.valid ? 'PASS' : 'FAIL'}`;
    renderChecks(verifyChecksList, data.checks || []);
  });

  openVerifierBtn.addEventListener('click', () => {
    verifierModal.classList.remove('hidden');
  });
  closeVerifierBtn.addEventListener('click', () => {
    verifierModal.classList.add('hidden');
  });

  const verifierFileInput = document.getElementById('verifier-file-input');

  async function verifyModalJson() {
    modalVerifyChecks.innerHTML = '';
    modalVerifyStatus.textContent = 'Verifying...';
    try {
      const parsed = JSON.parse(verifierJsonInput.value);
      const res = await fetch('/api/verify', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ receipt: parsed }),
      });
      const data = await res.json();
      modalVerifyStatus.className = data.valid
        ? 'text-xs font-mono font-semibold text-emerald-700'
        : 'text-xs font-mono font-semibold text-red-700';
      modalVerifyStatus.textContent = `${data.passedCount}/${data.totalCount} ${data.valid ? 'VALID RECEIPT' : 'REJECTED (FAIL-CLOSED)'}`;
      renderChecks(modalVerifyChecks, data.checks || []);
    } catch (err) {
      modalVerifyStatus.className = 'text-xs font-mono font-semibold text-red-700';
      modalVerifyStatus.textContent = 'Invalid JSON: ' + err.message;
    }
  }

  runModalVerifyBtn.addEventListener('click', verifyModalJson);

  verifierFileInput.addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      verifierJsonInput.value = text;
      await verifyModalJson();
    } catch (err) {
      modalVerifyStatus.className = 'text-xs font-mono font-semibold text-red-700';
      modalVerifyStatus.textContent = 'Could not read file: ' + err.message;
    } finally {
      verifierFileInput.value = '';
    }
  });

  async function loadReceiptFromQuery() {
    const params = new URLSearchParams(window.location.search);
    const id = params.get('receipt');
    if (!id) return;
    try {
      const res = await fetch(`/api/receipts/${encodeURIComponent(id)}`);
      const data = await res.json();
      if (!res.ok || !data.ok || !data.receipt) return;
      domainInput.value = data.receipt.snapshot.domain || '';
      renderSnapshot({
        snapshot: data.receipt.snapshot,
        rdapUrl: data.receipt.rdapUrl,
        snapshotDigest: data.receipt.snapshotDigest,
        attested: Boolean(data.receipt.attested),
        receipt: data.receipt,
      });
      if (data.verification) {
        showVerificationPanel(data.verification);
      }
      renderProgress(4);
    } catch {
      // ignore invalid receipt param
    }
  }

  checkHealth();
  loadReceiptFromQuery();
})();
