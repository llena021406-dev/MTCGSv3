/* Record Payment dialog (finance staff and Branch Head).
   Posting itself stays in postPayment() in mtcgs-script.js, which the enrollment wizard shares.

   Sections
     1. Channels    what each payment method needs and says
     2. Form        reading, showing and checking the fields
     3. Submit      posting the payment, or handing over to the GCash QR dialog
     4. Wiring      entry points and event listeners */


/* ── 1. Channels ───────────────────────────────────────── */

const PAY_CHANNELS = {
  cash: {
    hint: 'Counts toward the balance right away. The official receipt opens next.',
    submit: 'Post payment & print OR',
  },
  gcash: {
    hint: 'For money already sent to the school\'s GCash. Another finance staff member verifies it before it counts.',
    submit: 'Post for verification',
    needsRef: true,
  },
  bank: {
    hint: 'Another finance staff member verifies it before it counts.',
    submit: 'Post for verification',
    needsRef: true,
  },
  qr: {
    hint: 'Shows a QR code the payer scans with GCash. The payment posts and verifies itself once paid.',
    submit: 'Show GCash QR',
  },
};


/* ── 2. Form ───────────────────────────────────────────── */

const PayForm = {
  field(id) {
    return document.getElementById(id);
  },

  open(studentId) {
    PayForm.reset();
    PayForm.fillStudents(studentId);
    openModal('modal-payment');
  },

  reset() {
    ['pay-search', 'pay-amount', 'pay-ref', 'pay-notes'].forEach((id) => {
      PayForm.field(id).value = '';
    });

    PayForm.field('pay-type').value = 'tuition';
    document.querySelector('input[name="pay-channel"][value="cash"]').checked = true;
    document.querySelectorAll('#pay-form .is-invalid').forEach((el) => el.classList.remove('is-invalid'));
  },

  // Students of the user's branch whose name or LRN matches the search box, by last name.
  matchingStudents() {
    const query = PayForm.field('pay-search').value.trim().toLowerCase();

    return getStudents()
      .filter(inMyBranch)
      .filter((s) => !query || `${s.fname} ${s.lname} ${s.lname}, ${s.fname} ${s.lrn}`.toLowerCase().includes(query))
      .sort((a, b) => a.lname.localeCompare(b.lname));
  },

  fillStudents(selectedId = PayForm.student()?.id) {
    const select = PayForm.field('pay-student');
    const students = PayForm.matchingStudents();

    select.innerHTML = students.length
      ? students.map((s) => `<option value="${s.id}">${esc(s.lname)}, ${esc(s.fname)} · Grade ${s.grade}</option>`).join('')
      : '<option value="">No student matches the search</option>';

    if (students.some((s) => s.id === selectedId)) {
      select.value = String(selectedId);
    }

    PayForm.refresh();
  },

  student() {
    return studentById(Number(PayForm.field('pay-student').value)) || null;
  },

  channel() {
    return document.querySelector('input[name="pay-channel"]:checked').value;
  },

  amount() {
    return Math.round(parseFloat(PayForm.field('pay-amount').value) * 100) / 100;
  },

  refresh() {
    PayForm.renderSummary();
    PayForm.renderAmountHint();
    PayForm.renderChannel();
  },

  renderSummary() {
    const box = PayForm.field('pay-summary');
    const student = PayForm.student();

    box.hidden = !student;

    if (!student) {
      return;
    }

    const L = ledger(student);
    const section = sectionById(student.sectionId);
    const meta = [`Grade ${student.grade}`, section?.name, `LRN ${student.lrn}`].filter(Boolean).map(esc).join(' · ');
    const note = L.pendingPay ? `<small>${peso(L.pendingPay)} waiting for verification</small>` : '';

    box.classList.toggle('is-paid', L.balance <= 0);
    box.innerHTML = `
      <div>
        <span class="pay-summary-name">${esc(student.fname)} ${esc(student.lname)}</span>
        <span class="pay-summary-meta">${meta}</span>
      </div>

      <div class="pay-summary-balance">
        <span>${L.balance > 0 ? 'Balance due' : 'Fully paid'}</span>
        <strong>${peso(L.balance > 0 ? L.balance : L.excess)}</strong>
        ${L.balance > 0 ? note : '<small>excess on record</small>'}
      </div>`;

    PayForm.field('pay-full').disabled = L.balance <= 0;
  },

  renderAmountHint() {
    const hint = PayForm.field('pay-after');
    const student = PayForm.student();
    const amount = PayForm.amount();

    if (!student || !(amount > 0)) {
      hint.textContent = '';
      hint.classList.remove('is-warning');
      return;
    }

    const balance = ledger(student).balance;
    const over = amount - balance;

    hint.classList.toggle('is-warning', over > 0);
    hint.textContent = over > 0
      ? `${peso(over)} more than the balance. The extra is kept as an excess payment for refund.`
      : `Balance after this payment: ${peso(balance - amount)}`;
  },

  renderChannel() {
    const channel = PAY_CHANNELS[PayForm.channel()];

    PayForm.field('pay-channel-hint').textContent = channel.hint;
    PayForm.field('pay-ref-wrap').hidden = !channel.needsRef;
    PayForm.field('pay-extra').hidden = PayForm.channel() === 'qr';
    PayForm.field('pay-submit').textContent = channel.submit;
  },

  fillBalance() {
    const student = PayForm.student();

    if (student) {
      PayForm.field('pay-amount').value = ledger(student).balance;
      PayForm.renderAmountHint();
    }
  },

  // Marks the field, moves focus to it and says what is wrong. Returns false so checks can `return PayForm.reject(…)`.
  reject(id, message) {
    const field = PayForm.field(id);

    field.classList.add('is-invalid');
    field.focus();
    toast(message, 'error');

    return false;
  },
};


/* ── 3. Submit ─────────────────────────────────────────── */

const PaySubmit = {
  run() {
    const student = PayForm.student();
    const amount = PayForm.amount();
    const channel = PayForm.channel();

    if (!student) {
      return PayForm.reject('pay-search', 'Choose a student first.');
    }

    if (!(amount > 0)) {
      return PayForm.reject('pay-amount', 'Enter an amount greater than zero.');
    }

    return channel === 'qr'
      ? PaySubmit.showQr(student, amount)
      : PaySubmit.post(student, amount, channel);
  },

  showQr(student, amount) {
    const balance = ledger(student).balance;

    if (amount < 1 || amount > balance) {
      return PayForm.reject('pay-amount', `A GCash QR can be from ₱1.00 up to the balance of ${peso(balance)}.`);
    }

    closeModal('modal-payment');
    GcashQr.open(student.id, amount);

    return true;
  },

  post(student, amount, channel) {
    const ref = PayForm.field('pay-ref').value.trim();

    if (PAY_CHANNELS[channel].needsRef && !PaySubmit.checkRef(ref)) {
      return false;
    }

    const balance = ledger(student).balance;

    if (amount > balance && !confirm(`${peso(amount)} is more than the balance of ${peso(balance)}. The extra ${peso(amount - balance)} will be recorded as an excess payment for refund. Continue?`)) {
      return false;
    }

    const paymentId = postPayment({
      sid: student.id,
      amount,
      channel,
      type: PayForm.field('pay-type').value,
      notes: PayForm.field('pay-notes').value.trim(),
      ref,
    });

    closeModal('modal-payment');
    toast(channel === 'cash' ? 'Payment recorded.' : 'Payment recorded and waiting for verification.');
    showOR(paymentId);

    if (currentPage) {
      navigate(currentPage);
    }

    return true;
  },

  checkRef(ref) {
    if (ref.length < 4) {
      return PayForm.reject('pay-ref', 'Enter the reference number from the GCash or bank receipt (at least 4 characters).');
    }

    return refLogged(ref)
      ? PayForm.reject('pay-ref', 'That reference number is already logged. Check the receipt and try again.')
      : true;
  },
};


/* ── 4. Wiring ─────────────────────────────────────────── */

function openPaymentModal() {
  PayForm.open();
}

function openPayment(studentId) {
  PayForm.open(studentId);
}

(function wirePaymentForm() {
  const form = PayForm.field('pay-form');

  PayForm.field('pay-search').addEventListener('input', () => PayForm.fillStudents());
  PayForm.field('pay-student').addEventListener('change', () => PayForm.refresh());
  PayForm.field('pay-amount').addEventListener('input', () => PayForm.renderAmountHint());
  PayForm.field('pay-full').addEventListener('click', () => PayForm.fillBalance());

  form.addEventListener('change', (event) => {
    if (event.target.name === 'pay-channel') {
      PayForm.renderChannel();
    }
  });

  form.addEventListener('input', (event) => event.target.classList.remove('is-invalid'));

  form.addEventListener('submit', (event) => {
    event.preventDefault();
    PaySubmit.run();
  });
}());
