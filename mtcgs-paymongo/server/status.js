// Turns a PayMongo payment intent into one of four states the portal shows:
// pending · paid · failed · expired.

const FALLBACK_FAILURE = 'The payment did not go through.';

export function mapIntentStatus(intent, { expiresAt, now = Date.now() } = {}) {
  const attributes = intent?.attributes ?? {};
  const paymentId = attributes.payments?.[0]?.id ?? null;

  if (attributes.status === 'succeeded') {
    return { state: 'paid', paymentId };
  }

  if (attributes.last_payment_error) {
    return { state: 'failed', reason: describeError(attributes.last_payment_error) };
  }

  // After attach, a QR intent only drops back to awaiting_payment_method once its code can no longer be paid.
  // PayMongo does not document this case, so it is treated as an expired code.
  if (attributes.status === 'awaiting_payment_method') {
    return { state: 'expired' };
  }

  if (expiresAt && now > expiresAt) {
    return { state: 'expired' };
  }

  return { state: 'pending' };
}

function describeError(error) {
  if (typeof error === 'string') {
    return error;
  }

  return error.failed_message || error.message || FALLBACK_FAILURE;
}
