// Self-test for the server: GCash QR and the approval email. Runs offline against a fake PayMongo
// and a fake mail server: `npm test`.

import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import net from 'node:net';

import { createGcashService } from './gcash-service.js';
import { buildIntentPayload, parseQrRequest, readQrImage, toCentavos } from './payloads.js';
import { mapIntentStatus } from './status.js';
import { createStore } from './store.js';
import { sendMail } from './smtp.js';
import { eventToUpdate, verifySignature } from './webhook.js';
import { createWelcomeMailer, parseWelcomeRequest, welcomeLetter } from './welcome-mail.js';

const SECRET = 'whsk_test_secret';

function sign(body, { live = false, t = '1700000000' } = {}) {
  const signature = createHmac('sha256', SECRET).update(`${t}.${body}`).digest('hex');
  return live ? `t=${t},te=,li=${signature}` : `t=${t},te=${signature},li=`;
}

function fakeClient() {
  const calls = [];
  let status = 'awaiting_next_action';

  return {
    calls,
    setStatus: (next) => { status = next; },
    createPaymentIntent: async (payload) => {
      calls.push(['intent', payload]);
      return { id: 'pi_test1', attributes: { client_key: 'pi_test1_client_abc' } };
    },
    createPaymentMethod: async (payload) => {
      calls.push(['method', payload]);
      return { id: 'pm_test1' };
    },
    attachPaymentMethod: async (intentId, payload) => {
      calls.push(['attach', intentId, payload]);
      return { id: intentId, attributes: { status: 'awaiting_next_action', next_action: { code: { image_url: 'iVBORw0KGgo=' } } } };
    },
    retrievePaymentIntent: async (intentId) => ({
      id: intentId,
      attributes: { status, payments: status === 'succeeded' ? [{ id: 'pay_test1' }] : [] },
    }),
  };
}

const WELCOME = {
  to: 'allen@example.com',
  name: 'Allen Lazaro',
  schoolEmail: 'allen.lazaro@mtcgs.edu.ph',
  role: 'Teacher',
  branch: 'Noveleta',
  approvedBy: 'Nina Salazar',
};

const MAIL = { host: 'fake.test', port: 465, user: 'sender@example.com', pass: 'right-password', from: 'sender@example.com' };
const LETTER = { to: 'allen@example.com', fromName: 'Mother Theresa Colegio', subject: 'Hello', text: 'Dear Allen Lázaro,\n.\nBye' };

// A pretend mail server that speaks just enough SMTP for sendMail and remembers what it was told.
function fakeMailServer() {
  const seen = { commands: [], message: '' };
  const goodAuth = `AUTH PLAIN ${Buffer.from(`\0${MAIL.user}\0${MAIL.pass}`).toString('base64')}`;

  const server = net.createServer((socket) => {
    let buffer = '';
    let inData = false;

    const answer = (line) => {
      seen.commands.push(line);
      if (line.startsWith('EHLO')) return '250-fake.test\r\n250 AUTH LOGIN PLAIN';
      if (line.startsWith('AUTH')) return line === goodAuth ? '235 ok' : '535-5.7.8 Username and Password\r\n535 5.7.8 not accepted';
      if (line === 'DATA') { inData = true; return '354 go ahead'; }
      if (line === 'QUIT') return '221 bye';
      return '250 ok';
    };

    socket.write('220 fake.test ready\r\n');
    socket.on('data', (chunk) => {
      buffer += chunk;

      if (inData) {
        const end = buffer.indexOf('\r\n.\r\n');
        if (end === -1) return;
        seen.message = buffer.slice(0, end);
        buffer = buffer.slice(end + 5);
        inData = false;
        socket.write('250 queued\r\n');
        return;
      }

      let end;
      while ((end = buffer.indexOf('\r\n')) !== -1) {
        const line = buffer.slice(0, end);
        buffer = buffer.slice(end + 2);
        socket.write(`${answer(line)}\r\n`);
      }
    });
  });

  return { seen, server };
}

// The real sender opens TLS; here it gets a plain local connection to the fake server instead.
async function withFakeMailServer(run) {
  const { seen, server } = fakeMailServer();
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const connect = () => new Promise((resolve) => {
    const socket = net.connect(server.address().port, '127.0.0.1', () => resolve(socket));
  });

  try {
    await run(seen, connect);
  } finally {
    server.close();
  }
}

const tests = {
  'amounts become whole centavos': () => {
    assert.equal(toCentavos(1234.5), 123450);
    assert.equal(toCentavos(0.1 + 0.2), 30);
  },

  'bad requests are refused': () => {
    assert.throws(() => parseQrRequest({ studentId: 1, amount: 0.5 }), /between/);
    assert.throws(() => parseQrRequest({ studentId: 1, amount: 'abc' }), /between/);
    assert.throws(() => parseQrRequest({ studentId: 1, amount: 200000 }), /between/);
    assert.throws(() => parseQrRequest({ studentId: 'x', amount: 100 }), /student/);
    assert.deepEqual(parseQrRequest({ studentId: '7', amount: '150.555' }), { studentId: 7, amount: 150.56 });
  },

  'intent payload is QR Ph in PHP with string metadata only': () => {
    const { attributes } = buildIntentPayload({ amount: 1500, studentId: 7, reference: 'MTCGS-7-20261210-ABC123' }).data;

    assert.equal(attributes.amount, 150000);
    assert.equal(attributes.currency, 'PHP');
    assert.deepEqual(attributes.payment_method_allowed, ['qrph']);
    assert.ok(Object.values(attributes.metadata).every((value) => typeof value === 'string'));
  },

  'QR image becomes a data URL': () => {
    assert.equal(readQrImage({ attributes: { next_action: { code: { image_url: 'AAA=' } } } }), 'data:image/png;base64,AAA=');
    assert.equal(readQrImage({ attributes: { next_action: { code: { image_url: 'data:image/png;base64,AAA=' } } } }), 'data:image/png;base64,AAA=');
    assert.equal(readQrImage({ attributes: {} }), null);
  },

  'intent statuses map to portal states': () => {
    const later = Date.now() + 60000;

    assert.deepEqual(mapIntentStatus({ attributes: { status: 'succeeded', payments: [{ id: 'pay_1' }] } }), { state: 'paid', paymentId: 'pay_1' });
    assert.equal(mapIntentStatus({ attributes: { status: 'awaiting_next_action' } }, { expiresAt: later }).state, 'pending');
    assert.equal(mapIntentStatus({ attributes: { status: 'awaiting_next_action' } }, { expiresAt: Date.now() - 1 }).state, 'expired');
    assert.equal(mapIntentStatus({ attributes: { status: 'awaiting_payment_method', last_payment_error: { failed_message: 'Declined' } } }).reason, 'Declined');
  },

  'webhook signatures are checked for the right mode': () => {
    const body = '{"data":{"attributes":{"livemode":false}}}';

    assert.ok(verifySignature(body, sign(body), SECRET, false));
    assert.ok(!verifySignature(`${body} `, sign(body), SECRET, false));
    assert.ok(!verifySignature(body, sign(body), SECRET, true));
    assert.ok(!verifySignature(body, sign(body), 'wrong-secret', false));
    assert.ok(verifySignature(body, sign(body, { live: true }), SECRET, true));
  },

  'payment.paid events point at their payment intent': () => {
    const event = { data: { attributes: { type: 'payment.paid', data: { id: 'pay_9', attributes: { payment_intent_id: 'pi_9' } } } } };

    assert.deepEqual(eventToUpdate(event), { intentId: 'pi_9', patch: { state: 'paid', paymentId: 'pay_9' } });
    assert.equal(eventToUpdate({ data: { attributes: { type: 'qr.expired', data: {} } } }), null);
  },

  'service: create QR, poll, webhook, never un-pay': async () => {
    const client = fakeClient();
    const config = { secretKey: 'sk_test_x', webhookSecret: SECRET, appBaseUrl: 'http://localhost:8787' };
    const gcash = createGcashService({ config, client, store: createStore() });

    const qr = await gcash.createQr({ studentId: 7, amount: 2500 });

    assert.deepEqual(client.calls.map((call) => call[0]), ['intent', 'method', 'attach']);
    assert.equal(client.calls[2][2].data.attributes.payment_method, 'pm_test1');
    assert.equal(client.calls[2][2].data.attributes.client_key, 'pi_test1_client_abc');
    assert.match(qr.reference, /^MTCGS-7-\d{8}-[0-9A-F]{6}$/);
    assert.equal(qr.qrImage, 'data:image/png;base64,iVBORw0KGgo=');
    assert.equal((await gcash.getStatus(qr.intentId)).state, 'pending');

    const body = JSON.stringify({ data: { attributes: { type: 'payment.paid', livemode: false, data: { id: 'pay_test1', attributes: { payment_intent_id: qr.intentId } } } } });

    assert.throws(() => gcash.handleWebhook(body, sign(`${body}x`)), /signature/);
    gcash.handleWebhook(body, sign(body));

    const paid = await gcash.getStatus(qr.intentId);
    assert.deepEqual(paid, { intentId: 'pi_test1', state: 'paid', paymentId: 'pay_test1', reason: null });

    client.setStatus('awaiting_payment_method');
    assert.equal((await gcash.getStatus(qr.intentId)).state, 'paid');
  },

  'service refuses to run without a secret key': async () => {
    const gcash = createGcashService({ config: { secretKey: '' }, client: fakeClient(), store: createStore() });

    await assert.rejects(gcash.createQr({ studentId: 1, amount: 100 }), (error) => error.status === 503);
  },

  'welcome letter requests are checked': () => {
    assert.deepEqual(parseWelcomeRequest(WELCOME), WELCOME);
    assert.throws(() => parseWelcomeRequest({ ...WELCOME, to: 'a@b.com\r\nBcc: x@y.com' }), /personal email/);
    assert.throws(() => parseWelcomeRequest({ ...WELCOME, schoolEmail: 'allen@gmail.com' }), /school email/);
    assert.throws(() => parseWelcomeRequest({ ...WELCOME, name: '' }), /name/);
  },

  'welcome letter gives the school email and who approved it': () => {
    const { subject, text } = welcomeLetter(WELCOME, '');

    assert.match(subject, /approved/);
    assert.match(text, /^ {4}allen\.lazaro@mtcgs\.edu\.ph$/m);
    assert.match(text, /Nina Salazar\nBranch Head, Noveleta Branch/);
    assert.doesNotMatch(text, /Portal:/);
    assert.match(welcomeLetter(WELCOME, 'https://portal.example.ph').text, /Portal: https:\/\/portal\.example\.ph/);
  },

  'without mail settings the letter comes back to send by hand': async () => {
    const mailer = createWelcomeMailer({ mail: { host: '' }, appBaseUrl: 'http://localhost:8787' }, () => assert.fail('must not send'));
    const result = await mailer.send(WELCOME);

    assert.equal(result.sent, false);
    assert.equal(result.to, WELCOME.to);
    assert.match(result.text, /allen\.lazaro@mtcgs\.edu\.ph/);
  },

  'a mail server that is down gives a readable reason': async () => {
    const down = new AggregateError([new Error('connect ECONNREFUSED 127.0.0.1:465')], '');
    const mailer = createWelcomeMailer({ mail: MAIL, appBaseUrl: 'http://localhost:8787' }, () => Promise.reject(down));
    const result = await mailer.send(WELCOME);

    assert.equal(result.sent, false);
    assert.match(result.error, /ECONNREFUSED/);
    assert.match(result.text, /allen\.lazaro@mtcgs\.edu\.ph/);
  },

  'smtp signs in and sends one encoded message': async () => {
    await withFakeMailServer(async (seen, connect) => {
      await sendMail(MAIL, LETTER, connect);

      assert.ok(seen.commands.includes('RCPT TO:<allen@example.com>'));
      const [head, body] = seen.message.split('\r\n\r\n');
      assert.match(head, /^To: <allen@example\.com>$/m);
      assert.equal(Buffer.from(body.replace(/\r\n/g, ''), 'base64').toString('utf8'), 'Dear Allen Lázaro,\r\n.\r\nBye');
    });
  },

  'smtp stops when the password is refused': async () => {
    await withFakeMailServer(async (seen, connect) => {
      await assert.rejects(sendMail({ ...MAIL, pass: 'wrong' }, LETTER, connect), /answered 535.*not accepted/);
      assert.ok(!seen.commands.some((line) => line.startsWith('MAIL FROM')));
    });
  },

  'smtp never signs in without encryption': async () => {
    await withFakeMailServer(async (seen, connect) => {
      await assert.rejects(sendMail({ ...MAIL, port: 587 }, LETTER, connect), /STARTTLS/);
      assert.ok(!seen.commands.some((line) => line.startsWith('AUTH')));
    });
  },
};

let failed = 0;

for (const [name, test] of Object.entries(tests)) {
  try {
    await test();
    console.log(`ok   ${name}`);
  } catch (error) {
    failed += 1;
    console.log(`FAIL ${name}\n     ${error.message}`);
  }
}

console.log(failed ? `\n${failed} failed` : '\nall passed');
process.exitCode = failed ? 1 : 0;
