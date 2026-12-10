# MTCGS portal with GCash QR payments (PayMongo)

The portal itself still runs in the browser. A small Node server now serves it and talks to PayMongo,
so the PayMongo secret key never reaches the browser.

## Run it

1. Install Node.js 20.12 or newer.
2. Put your PayMongo **secret** key (`sk_test_…` while testing) in `.env` after `PAYMONGO_SECRET_KEY=`.
   Without it the portal runs, but GCash QR stays off.
3. Double-click `start.bat` (or run `npm start` in this folder). It serves the portal at
   <http://localhost:8787>. Close that window to stop it.

Opening `index.html` straight from the folder still works, except for GCash QR, which needs the server.

## How a GCash QR payment works

1. A parent (Dashboard → **Pay with GCash QR**) or finance staff (Record Payment → **GCash QR**,
   or student details → **GCash QR**) enters an amount.
2. The server creates a PayMongo payment intent for QR Ph, creates a QR Ph payment method and attaches it.
   The QR image comes back in the attach response.
3. The payer scans it with GCash (or any QR Ph banking app). Each code works once and expires after 30 minutes.
4. The portal asks the server for the status every 5 seconds. When PayMongo says it is paid, the payment is
   posted as a verified GCash payment (verified by "PayMongo") and the receipt is ready.

## Until GCash QR is set up

If a QR code can't be made (no PayMongo key yet, or the payment server is down), the dialog asks the payer
to send the money by GCash to +63 962 190 3462 and type the GCash reference number. That is posted as a
GCash payment waiting for verification, and finance verifies it as usual. The number is `GCASH_SEND_TO`
at the top of `gcash-qr.js`.

## Approval emails

When a Branch Head approves a staff registration, the server emails the person's personal email a short
welcome letter with the school email (`…@mtcgs.edu.ph`) they sign in with. To turn it on, fill in `.env`:

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=465
SMTP_USER=the-school-account@gmail.com
SMTP_PASS=the 16-letter app password, without spaces
```

For Gmail, turn on 2-Step Verification for that account, then create an app password at
<https://myaccount.google.com/apppasswords>. Restart the server after changing `.env`.

Until that is set up (or if sending fails), the approval window says the letter was not sent and offers
**Open in email app** and **Copy letter**, so the Branch Head can send it by hand.

One account per email: registration refuses an email that is already on a staff account or a pending
request. To let someone who left come back, the Branch Head deactivates the old account and then deletes
it (User Management → **Delete**). That frees its school and personal emails; the person registers again
and gets the same school email back.

## Webhook (optional)

Polling is enough on its own. To also receive PayMongo webhooks:

1. Make the server reachable over HTTPS (a reverse proxy, or a tunnel while testing).
2. In PayMongo, create a webhook for `https://<your-address>/api/paymongo/webhook` with the events
   `payment.paid`, `payment.failed` and `payment_intent.succeeded`.
3. Put its signing secret in `.env` as `PAYMONGO_WEBHOOK_SECRET` and restart.

## Files

| File | Job |
| --- | --- |
| `payment-form.js`, `payment-form.css` | The Record Payment dialog for finance staff |
| `gcash-qr.js`, `gcash-qr.css` | The GCash QR dialog in the browser |
| `server/server.js` | Routes and static files |
| `server/gcash-service.js` | Create QR, check status, apply webhooks |
| `server/paymongo-client.js` | PayMongo API calls (secret key) |
| `server/payloads.js` | Request bodies, amounts, reference numbers |
| `server/status.js` | PayMongo status → pending / paid / failed / expired |
| `server/webhook.js` | Webhook signature check and events |
| `server/store.js` | Codes this server created (in memory) |
| `server/welcome-mail.js` | The approval letter and the request it is built from |
| `server/smtp.js` | Sends one email over encrypted SMTP (Node built-ins only) |
| `server/selftest.js` | `npm test`, runs offline |

## Limits

- The server remembers QR codes in memory only. After a restart, status comes straight from PayMongo.
- Payments are still saved in each browser's own storage, like the rest of the portal. If the page is
  reloaded while a code is unpaid and it is paid later, record it by hand (Record payment → GCash, with the
  QR's reference number). It also shows in the PayMongo dashboard.
- The API has no sign-in check of its own, because portal sign-in happens in the browser. Keep the server
  on a school network or behind a proxy until accounts move to a server. The email endpoint only answers
  pages opened at `localhost` and only sends the fixed approval letter.
- Email sign-in uses a password (or app password). Providers that need OAuth2, such as newer Microsoft 365
  tenants, are not supported.
