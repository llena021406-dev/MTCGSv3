// Thin client for the PayMongo REST API. It signs every call with the secret key,
// so it must only ever run on the server.

import { PaymongoError } from './errors.js';

const API_BASE = 'https://api.paymongo.com/v1';
const TIMEOUT_MS = 15000;

export function createPaymongoClient(secretKey, fetchImpl = fetch) {
  const authorization = `Basic ${Buffer.from(`${secretKey}:`).toString('base64')}`;

  async function request(method, path, body) {
    let response;

    try {
      response = await fetchImpl(`${API_BASE}${path}`, {
        method,
        headers: {
          Authorization: authorization,
          Accept: 'application/json',
          'Content-Type': 'application/json',
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch {
      throw new PaymongoError('PayMongo could not be reached. Try again in a moment.', 0);
    }

    const json = await response.json().catch(() => ({}));

    if (!response.ok) {
      const detail = json?.errors?.[0]?.detail || `PayMongo refused the request (${response.status}).`;
      throw new PaymongoError(detail, response.status);
    }

    return json.data;
  }

  return {
    createPaymentIntent: (payload) => request('POST', '/payment_intents', payload),
    createPaymentMethod: (payload) => request('POST', '/payment_methods', payload),
    attachPaymentMethod: (intentId, payload) => request('POST', `/payment_intents/${encodeURIComponent(intentId)}/attach`, payload),
    retrievePaymentIntent: (intentId) => request('GET', `/payment_intents/${encodeURIComponent(intentId)}`),
  };
}
