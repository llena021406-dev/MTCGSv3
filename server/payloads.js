// Pure builders for PayMongo request bodies: no network calls, no side effects.

import { randomBytes } from 'node:crypto';

import { ValidationError } from './errors.js';

export const QR_TTL_SECONDS = 1800;  // QR Ph codes expire after 30 minutes (PayMongo's default)
export const MIN_PESOS = 1;          // PayMongo minimum: 100 centavos
export const MAX_PESOS = 100000;     // above a full school year's fees, so a mistyped amount is refused

export function toCentavos(pesos) {
  return Math.round(pesos * 100);
}

// Checks the browser's request. Only an ID number and an amount are accepted:
// names never leave the school's own system.
export function parseQrRequest(body) {
  const studentId = Number(body?.studentId);
  const amount = Number(body?.amount);

  if (!Number.isInteger(studentId) || studentId <= 0) {
    throw new ValidationError('A valid student is required.');
  }

  if (!Number.isFinite(amount) || amount < MIN_PESOS || amount > MAX_PESOS) {
    throw new ValidationError(`The amount must be between ₱${MIN_PESOS} and ₱${MAX_PESOS.toLocaleString('en-PH')}.`);
  }

  return { studentId, amount: toCentavos(amount) / 100 };
}

// e.g. MTCGS-42-20261210-9F3A1C (date in Philippine time)
export function makeReference(studentId, now = new Date()) {
  const day = now.toLocaleDateString('en-CA', { timeZone: 'Asia/Manila' }).replace(/-/g, '');
  const tail = randomBytes(3).toString('hex').toUpperCase();

  return `MTCGS-${studentId}-${day}-${tail}`;
}

export function buildIntentPayload({ amount, studentId, reference }) {
  return {
    data: {
      attributes: {
        amount: toCentavos(amount),
        currency: 'PHP',
        payment_method_allowed: ['qrph'],
        description: `MTCGS school fees · Ref ${reference}`,
        metadata: {
          student_id: String(studentId),
          reference_number: reference,
          source: 'mtcgs-portal',
        },
      },
    },
  };
}

export function buildQrMethodPayload({ reference }) {
  return {
    data: {
      attributes: {
        type: 'qrph',
        expiry_seconds: QR_TTL_SECONDS,
        metadata: { reference_number: reference },
      },
    },
  };
}

// return_url is optional for QR Ph (PayMongo uses it only for redirect methods);
// it is sent so the same intent can also be finished from a redirect page.
export function buildAttachPayload({ paymentMethodId, clientKey, returnUrl }) {
  return {
    data: {
      attributes: {
        payment_method: paymentMethodId,
        client_key: clientKey,
        return_url: returnUrl,
      },
    },
  };
}

// PayMongo documents next_action.code.image_url as a Base64 image; accept a ready data/https URL too.
export function readQrImage(intent) {
  const raw = intent?.attributes?.next_action?.code?.image_url;

  if (!raw) {
    return null;
  }

  return /^(data:|https:)/.test(raw) ? raw : `data:image/png;base64,${raw}`;
}
