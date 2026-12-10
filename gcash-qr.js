

const GCASH_MERCHANT = 'Mother Theresa Colegio Group of Schools';
const GCASH_POLL_MS = 5000;
const GCASH_EXPIRY_GRACE_MS = 60000;

const GCASH_SEND_TO = { display: '+63 962 190 3462', digits: '09621903462' };


/* Format */

const GcashFormat = {
  peso(amount) {
    const value = Number(amount || 0).toLocaleString('en-PH', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });

    return `₱${value}`;
  },

  time(iso) {
    return new Date(iso).toLocaleTimeString('en-PH', { hour: 'numeric', minute: '2-digit' });
  },
};


/* Api */

const GcashApi = {
  createQr({ studentId, amount }) {
    return GcashApi.request('/api/gcash/qr', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ studentId, amount }),
    });
  },

  getStatus(intentId) {
    return GcashApi.request(`/api/gcash/status/${encodeURIComponent(intentId)}`);
  },

  async request(url, options = {}) {
    let response;

    try {
      response = await fetch(url, options);
    } catch {
      throw new Error(GcashApi.unreachableMessage());
    }

    const data = await response.json().catch(() => ({}));

    if (!response.ok) {
      throw new Error(data.error || `The payment server answered with an error (${response.status}).`);
    }

    return data;
  },

  unreachableMessage() {
    if (location.protocol === 'file:') {
      return 'This page was opened as a file, so it cannot reach the payment server. Double-click start.bat in the portal folder; it opens the portal at http://localhost:8787.';
    }

    return 'The payment server is not running. Double-click start.bat in the portal folder (or run "npm start" there), then try again.';
  },
};


/* View */

const GCASH_STATUS = {
  setup: { tone: 'neutral', label: 'Not started' },
  loading: { tone: 'neutral', label: 'Creating QR code…' },
  pending: { tone: 'pending', label: 'Waiting for payment' },
  paid: { tone: 'paid', label: 'Paid' },
  failed: { tone: 'failed', label: 'Payment failed' },
  expired: { tone: 'expired', label: 'QR code expired' },
  manual: { tone: 'pending', label: 'Send money' },
  sent: { tone: 'pending', label: 'Being verified' },
};

const GCASH_ACTIONS = {
  setup: [
    { id: 'generate', label: 'Continue', style: 'btn-primary', submit: 'gq-form' },
  ],
  loading: [],
  pending: [
    { id: 'refresh', label: 'Refresh QR', style: 'btn-outline' },
    { id: 'download', label: 'Download QR', style: 'btn-outline' },
    { id: 'check', label: 'Check status', style: 'btn-primary' },
  ],
  paid: [
    { id: 'receipt', label: 'View receipt', style: 'btn-primary' },
  ],
  failed: [
    { id: 'refresh', label: 'New QR code', style: 'btn-primary' },
    { id: 'check', label: 'Check status', style: 'btn-outline' },
  ],
  expired: [
    { id: 'refresh', label: 'Refresh QR', style: 'btn-primary' },
    { id: 'check', label: 'Check status', style: 'btn-outline' },
  ],
  manual: [
    { id: 'copy', label: 'Copy number', style: 'btn-outline' },
    { id: 'generate', label: 'Try QR again', style: 'btn-outline' },
    { id: 'send', label: 'Submit reference', style: 'btn-primary', submit: 'gq-manual' },
  ],
  sent: [
    { id: 'receipt', label: 'View receipt', style: 'btn-primary' },
  ],
};

const GcashView = {
  render(state) {
    return `
      <div class="gq">
        ${GcashView.summary(state)}
        ${GcashView.panel(state)}
        ${GcashView.actions(state)}
      </div>`;
  },

  summary(state) {
    const status = GCASH_STATUS[state.phase];

    return `
      <div class="gq-merchant">
        <span class="gq-merchant-name">${esc(GCASH_MERCHANT)}</span>
        <span class="gq-merchant-sub">School fees · ${esc(state.studentName)}</span>
      </div>

      <dl class="gq-facts">
        <div class="gq-fact">
          <dt>Amount</dt>
          <dd class="gq-amount">${GcashFormat.peso(state.amount)}</dd>
        </div>
        <div class="gq-fact">
          <dt>Reference no.</dt>
          <dd class="gq-ref">${esc(state.qr?.reference || state.sentRef || '—')}</dd>
        </div>
        <div class="gq-fact">
          <dt>Status</dt>
          <dd><span class="gq-badge gq-badge--${status.tone}">${status.label}</span></dd>
        </div>
      </dl>`;
  },

  panel(state) {
    switch (state.phase) {
      case 'setup':
        return GcashView.amountForm(state);

      case 'loading':
        return GcashView.box('<span class="gq-spinner" aria-hidden="true"></span>', 'Asking PayMongo for a QR code…');

      case 'pending':
        return GcashView.box(
          GcashView.qrImage(state.qr),
          `Open GCash, tap <strong>Pay QR</strong> and scan this code before ${GcashFormat.time(state.qr.expiresAt)}. The payment is posted by itself once it goes through, even if you close this window.`,
        );

      case 'paid':
        return GcashView.box('<span class="gq-icon gq-icon--paid" aria-hidden="true">✓</span>', 'Payment received and posted to the student\'s account.');

      case 'expired':
        return GcashView.box(GcashView.qrImage(state.qr, true), 'This QR code has expired and can no longer be paid. Refresh it to get a new one.');

      case 'failed':
        return GcashView.box('<span class="gq-icon gq-icon--failed" aria-hidden="true">!</span>', esc(state.message || 'The payment did not go through.'));

      case 'manual':
        return GcashView.sendMoney(state);

      case 'sent':
        return GcashView.box('<span class="gq-icon gq-icon--paid" aria-hidden="true">✓</span>', 'Reference sent. The school checks the payment, then it counts toward the balance.');

      default:
        return '';
    }
  },

  sendMoney(state) {
    return `
      <div class="gq-send">
        <p class="gq-send-lead">Send <strong>${GcashFormat.peso(state.amount)}</strong> by GCash to</p>
        <p class="gq-send-number">${esc(GCASH_SEND_TO.display)}</p>
        <ol class="gq-steps">
          <li>Open GCash, tap <strong>Send</strong>, then <strong>Express Send</strong>.</li>
          <li>Enter this number and the exact amount. In the message, write ${esc(state.studentName)}.</li>
          <li>Type the reference number from the GCash receipt below.</li>
        </ol>
      </div>

      <form class="gq-form" id="gq-manual" novalidate>
        <label class="form-label" for="gq-ref">GCash reference number</label>
        <input class="form-input gq-ref-input" id="gq-ref" type="text" inputmode="numeric" maxlength="40" autocomplete="off" required>
        <p class="gq-hint">The school checks the payment before it counts toward the balance.</p>
      </form>`;
  },

  amountForm(state) {
    return `
      <form class="gq-form" id="gq-form" novalidate>
        <label class="form-label" for="gq-amount">Amount to pay</label>
        <input class="form-input gq-amount-input" id="gq-amount" type="number" min="1" max="${state.maxAmount}" step="0.01" value="${state.amount}" required>
        <p class="gq-hint">Balance due: ${GcashFormat.peso(state.maxAmount)}. Each QR code works once and expires after 30 minutes.</p>
      </form>`;
  },

  qrImage(qr, expired = false) {
    const alt = `QR Ph code for ${GcashFormat.peso(qr.amount)}, reference ${qr.reference}`;

    return `<img class="gq-qr${expired ? ' gq-qr--expired' : ''}" src="${esc(qr.qrImage)}" alt="${esc(alt)}">`;
  },

  box(content, caption) {
    return `
      <div class="gq-box">${content}</div>
      <p class="gq-caption">${caption}</p>`;
  },

  // A button with `submit` submits that form; every other button is handled by its data-gq-action.
  actions(state) {
    const buttons = GCASH_ACTIONS[state.phase].map((action) => (action.submit
      ? `<button type="submit" form="${action.submit}" class="${action.style}">${action.label}</button>`
      : `<button type="button" class="${action.style}" data-gq-action="${action.id}">${action.label}</button>`));

    return buttons.length ? `<div class="gq-actions">${buttons.join('')}</div>` : '';
  },
};


/* Poller */
const GcashPoller = {
  timers: new Map(),

  start(qr, onStatus) {
    const owner = currentUser()?.id;
    const deadline = Date.parse(qr.expiresAt) + GCASH_EXPIRY_GRACE_MS;

    const tick = async () => {
      if (currentUser()?.id !== owner) {
        GcashPoller.stop(qr.intentId);
        return;
      }

      if (Date.now() > deadline) {
        GcashPoller.stop(qr.intentId);
        onStatus({ intentId: qr.intentId, state: 'expired' }, qr);
        return;
      }

      try {
        const status = await GcashApi.getStatus(qr.intentId);

        if (status.state !== 'pending') {
          GcashPoller.stop(qr.intentId);
        }

        onStatus(status, qr);
      } catch {

      }

      if (GcashPoller.timers.has(qr.intentId)) {
        GcashPoller.timers.set(qr.intentId, setTimeout(tick, GCASH_POLL_MS));
      }
    };

    GcashPoller.stop(qr.intentId);
    GcashPoller.timers.set(qr.intentId, setTimeout(tick, GCASH_POLL_MS));
  },

  stop(intentId) {
    clearTimeout(GcashPoller.timers.get(intentId));
    GcashPoller.timers.delete(intentId);
  },
};


/* Controller */

// state.qr is the QR code on screen: { intentId, reference, qrImage, expiresAt, amount, studentId, recordId }
const GcashQr = {
  state: null,

  // With an amount (from the Record Payment dialog) the QR code is made straight away.
  open(studentId, amount) {
    const student = studentById(studentId);

    if (!student) {
      return;
    }

    // Reopening while this student's code is still waiting shows that same code again.
    if (!amount && GcashQr.state?.studentId === studentId && GcashQr.state.phase === 'pending') {
      GcashQr.render();
      openModal('modal-gcash');
      return;
    }

    const balance = ledger(student).balance;

    if (balance <= 0) {
      toast('This account has no balance due.', 'error');
      return;
    }

    GcashQr.state = {
      phase: 'setup',
      studentId,
      studentName: `${student.fname} ${student.lname}`,
      maxAmount: balance,
      amount: amount || balance,
      qr: null,
      message: '',
    };

    GcashQr.render();
    openModal('modal-gcash');

    if (amount) {
      GcashQr.generate();
    }
  },

  update(patch) {
    Object.assign(GcashQr.state, patch);
    GcashQr.render();
  },

  render() {
    document.getElementById('gcash-body').innerHTML = GcashView.render(GcashQr.state);
    document.getElementById('gcash-live').textContent = GCASH_STATUS[GcashQr.state.phase].label;
  },

  handle(action) {
    const handlers = {
      generate: GcashQr.generate,
      refresh: GcashQr.generate,
      check: GcashQr.check,
      download: GcashQr.download,
      receipt: GcashQr.receipt,
      copy: GcashQr.copyNumber,
    };

    handlers[action]?.();
  },

  readAmount() {
    const input = document.getElementById('gq-amount');

    if (!input) {
      return GcashQr.state.amount;
    }

    const amount = Math.round(Number(input.value) * 100) / 100;

    if (!(amount >= 1 && amount <= GcashQr.state.maxAmount)) {
      toast(`Enter an amount from ₱1.00 to ${GcashFormat.peso(GcashQr.state.maxAmount)}.`, 'error');
      input.focus();
      return null;
    }

    return amount;
  },

  // A refreshed code replaces the one on screen; the old one stays watched until it expires, in case it is still paid.
  async generate() {
    const amount = GcashQr.readAmount();

    if (amount === null) {
      return;
    }

    const { studentId } = GcashQr.state;

    GcashQr.update({ phase: 'loading', amount, qr: null, message: '' });

    try {
      const created = await GcashApi.createQr({ studentId, amount });
      const qr = { ...created, studentId, recordId: null };

      GcashQr.update({ phase: 'pending', amount: qr.amount, qr });
      GcashPoller.start(qr, GcashQr.applyStatus);
    } catch (error) {
      console.warn(`GCash QR not available, showing the send-money option: ${error.message}`);
      GcashQr.update({ phase: 'manual' });
    }
  },

  async check() {
    const { qr, phase } = GcashQr.state;

    try {
      const status = await GcashApi.getStatus(qr.intentId);

      if (status.state === phase) {
        toast(phase === 'pending' ? 'No payment yet. Scan the code with GCash, then check again.' : 'No change since the last check.');
        return;
      }

      if (status.state !== 'pending') {
        GcashPoller.stop(qr.intentId);
      }

      GcashQr.applyStatus(status, qr);
    } catch (error) {
      toast(error.message, 'error');
    }
  },

  // Runs for every watched code, on screen or not; only the code on screen redraws the dialog.
  applyStatus(status, qr) {
    if (status.state === 'paid') {
      GcashQr.recordPaid(qr, status.paymentId);
    }

    const { state } = GcashQr;

    if (state?.qr === qr && status.state !== state.phase) {
      GcashQr.update({ phase: status.state, message: status.reason || '' });
    }
  },

  recordPaid(qr, paymentId) {
    if (qr.recordId) {
      return;
    }

    qr.recordId = gcashPostPayment({ ...qr, paymentId });
    toast(`GCash payment of ${GcashFormat.peso(qr.amount)} received and posted (ref ${qr.reference}).`);
  },

  // Records a payment sent straight to GCASH_SEND_TO; it waits for finance to verify it.
  submitManual() {
    const input = document.getElementById('gq-ref');
    const ref = input.value.trim();
    const problem = ref.length < 4
      ? 'Type the reference number from the GCash receipt.'
      : refLogged(ref) && 'That reference number is already logged. Check the receipt and try again.';

    if (problem) {
      input.classList.add('is-invalid');
      input.focus();
      toast(problem, 'error');
      return;
    }

    const { studentId, amount } = GcashQr.state;
    const recordId = postPayment({
      sid: studentId,
      amount,
      channel: 'gcash',
      type: 'tuition',
      notes: `Sent to GCash ${GCASH_SEND_TO.display}`,
      ref,
    });

    GcashQr.update({ phase: 'sent', sentRef: ref, recordId });
    toast('Reference sent. The school will verify the payment.');
  },

  async copyNumber() {
    try {
      await navigator.clipboard.writeText(GCASH_SEND_TO.digits);
      toast(`Copied ${GCASH_SEND_TO.digits}.`);
    } catch {
      toast(`Copy did not work. The number is ${GCASH_SEND_TO.display}.`, 'error');
    }
  },

  download() {
    const { qr } = GcashQr.state;
    const link = document.createElement('a');

    link.href = qr.qrImage;
    link.download = `${qr.reference}.png`;
    link.click();
  },

  receipt() {
    closeModal('modal-gcash');
    showOR(GcashQr.state.recordId ?? GcashQr.state.qr.recordId);
  },
};


/* ── 6. App hooks ──────────────────────────────────────── */

// Posts a PayMongo-confirmed payment once; its QR reference number stops it being posted twice.
function gcashPostPayment({ studentId, amount, reference, paymentId, intentId }) {
  const existing = (DB.get('payments') || []).find((payment) => payment.ref === reference);

  if (existing) {
    return existing.id;
  }

  return postPayment({
    sid: studentId,
    amount,
    channel: 'gcash',
    type: 'tuition',
    notes: `PayMongo QR Ph · ${paymentId || intentId}`,
    ref: reference,
    verifiedBy: 'PayMongo',
  });
}

(function wireGcashDialog() {
  const body = document.getElementById('gcash-body');

  body.addEventListener('click', (event) => {
    const button = event.target.closest('[data-gq-action]');

    if (button) {
      GcashQr.handle(button.dataset.gqAction);
    }
  });

  body.addEventListener('submit', (event) => {
    event.preventDefault();

    if (event.target.id === 'gq-manual') {
      GcashQr.submitManual();
    } else {
      GcashQr.generate();
    }
  });

  body.addEventListener('input', (event) => event.target.classList.remove('is-invalid'));
}());
