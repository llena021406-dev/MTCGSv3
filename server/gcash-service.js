// GCash QR payments: create a QR Ph code, report its status, apply PayMongo webhooks.
// Knows nothing about HTTP; server.js maps requests onto these three functions.

import { HttpError, NotConfiguredError, PaymongoError } from './errors.js';
import {
  QR_TTL_SECONDS,
  buildAttachPayload,
  buildIntentPayload,
  buildQrMethodPayload,
  makeReference,
  parseQrRequest,
  readQrImage,
} from './payloads.js';
import { mapIntentStatus } from './status.js';
import { eventToUpdate, verifySignature } from './webhook.js';

const SETTLED_STATES = new Set(['paid', 'failed']);

export function createGcashService({ config, client, store }) {
  function requireSecretKey() {
    if (!config.secretKey) {
      throw new NotConfiguredError('GCash QR payments are not set up on this server yet (PAYMONGO_SECRET_KEY is missing).');
    }
  }

  // Payment intent → QR Ph payment method → attach. The attach response carries the QR image.
  async function createQr(body) {
    requireSecretKey();

    const { studentId, amount } = parseQrRequest(body);
    const reference = makeReference(studentId);

    const intent = await client.createPaymentIntent(buildIntentPayload({ amount, studentId, reference }));
    const method = await client.createPaymentMethod(buildQrMethodPayload({ reference }));
    const attached = await client.attachPaymentMethod(intent.id, buildAttachPayload({
      paymentMethodId: method.id,
      clientKey: intent.attributes.client_key,
      returnUrl: `${config.appBaseUrl}/?gcash=${encodeURIComponent(reference)}`,
    }));

    const qrImage = readQrImage(attached);

    if (!qrImage) {
      throw new PaymongoError('PayMongo did not return a QR code. Check that QR Ph is enabled on the PayMongo account.', 200);
    }

    const expiresAt = Date.now() + QR_TTL_SECONDS * 1000;
    store.track(intent.id, { reference, studentId, amount, state: 'pending', expiresAt });

    return {
      intentId: intent.id,
      reference,
      amount,
      currency: 'PHP',
      qrImage,
      expiresAt: new Date(expiresAt).toISOString(),
      state: 'pending',
    };
  }

  // Settled answers (from a webhook or an earlier check) are reused; anything else is asked of PayMongo.
  async function getStatus(intentId) {
    requireSecretKey();

    const tracked = store.get(intentId);

    if (tracked && SETTLED_STATES.has(tracked.state)) {
      return publicStatus(tracked);
    }

    const intent = await client.retrievePaymentIntent(intentId);
    const record = store.update(intentId, mapIntentStatus(intent, { expiresAt: tracked?.expiresAt }));

    return publicStatus(record);
  }

  function handleWebhook(rawBody, signatureHeader) {
    if (!config.webhookSecret) {
      throw new NotConfiguredError('Webhooks are not set up on this server (PAYMONGO_WEBHOOK_SECRET is missing).');
    }

    const event = parseEvent(rawBody);
    const livemode = Boolean(event?.data?.attributes?.livemode);

    if (!verifySignature(rawBody, signatureHeader, config.webhookSecret, livemode)) {
      throw new HttpError(401, 'Invalid webhook signature.');
    }

    const update = eventToUpdate(event);

    if (update) {
      store.update(update.intentId, update.patch);
    }

    return { received: true };
  }

  return { createQr, getStatus, handleWebhook };
}

function parseEvent(rawBody) {
  try {
    return JSON.parse(rawBody);
  } catch {
    throw new HttpError(400, 'The webhook body is not valid JSON.');
  }
}

// Only what the browser needs: no amounts or metadata from PayMongo are passed through.
function publicStatus(record) {
  return {
    intentId: record.intentId,
    state: record.state ?? 'pending',
    paymentId: record.paymentId ?? null,
    reason: record.reason ?? null,
  };
}
