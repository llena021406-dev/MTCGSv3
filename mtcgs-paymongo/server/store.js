// Remembers the QR payments this server created and what PayMongo last said about them.
// shortcut: in memory only, so a restart forgets them (status then comes straight from PayMongo).
// Move to a database before running more than one server process.

const KEEP_MS = 24 * 60 * 60 * 1000;

export function createStore() {
  const records = new Map();

  function prune(now) {
    for (const [intentId, record] of records) {
      if (now - record.createdAt > KEEP_MS) {
        records.delete(intentId);
      }
    }
  }

  function track(intentId, record) {
    const now = Date.now();

    prune(now);
    records.set(intentId, { intentId, ...record, createdAt: now, updatedAt: now });

    return records.get(intentId);
  }

  function get(intentId) {
    return records.get(intentId) ?? null;
  }

  // A confirmed payment never moves back to pending, failed or expired.
  function update(intentId, patch) {
    const current = records.get(intentId) ?? { intentId, createdAt: Date.now() };

    if (current.state === 'paid') {
      return current;
    }

    const next = { ...current, ...patch, updatedAt: Date.now() };
    records.set(intentId, next);

    return next;
  }

  return { track, get, update };
}
