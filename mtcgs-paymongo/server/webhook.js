// PayMongo webhooks: signature check and event → status update.

import { createHmac, timingSafeEqual } from 'node:crypto';

// "t=1496734173,te=<hex>,li=" → { t: '1496734173', te: '<hex>', li: '' }
export function parseSignatureHeader(header) {
  const parts = {};

  for (const piece of String(header || '').split(',')) {
    const [key, ...value] = piece.split('=');

    if (key.trim()) {
      parts[key.trim()] = value.join('=').trim();
    }
  }

  return parts;
}

// PayMongo signs "<t>.<raw body>" with HMAC-SHA256; te is the test-mode signature, li the live one.
export function verifySignature(rawBody, header, secret, livemode) {
  const parts = parseSignatureHeader(header);
  const received = livemode ? parts.li : parts.te;

  if (!secret || !parts.t || !received) {
    return false;
  }

  const expected = createHmac('sha256', secret).update(`${parts.t}.${rawBody}`).digest('hex');

  return safeEqual(expected, received);
}

function safeEqual(a, b) {
  const left = Buffer.from(a, 'utf8');
  const right = Buffer.from(b, 'utf8');

  return left.length === right.length && timingSafeEqual(left, right);
}

// Returns { intentId, patch } for the events the portal cares about, or null.
// QR expiry events carry no payment intent ID, so expiry is worked out from the QR's own deadline instead.
export function eventToUpdate(event) {
  const type = event?.data?.attributes?.type;
  const resource = event?.data?.attributes?.data;

  if (!type || !resource) {
    return null;
  }

  switch (type) {
    case 'payment.paid':
      return forIntent(resource.attributes?.payment_intent_id, { state: 'paid', paymentId: resource.id });

    case 'payment.failed':
      return forIntent(resource.attributes?.payment_intent_id, { state: 'failed', reason: 'The payment did not go through.' });

    case 'payment_intent.succeeded':
      return forIntent(resource.id, { state: 'paid' });

    default:
      return null;
  }
}

function forIntent(intentId, patch) {
  return intentId ? { intentId, patch } : null;
}
