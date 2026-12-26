const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DATA_DIR = path.join(__dirname, '..', 'data');
const RECEIPTS_FILE = path.join(DATA_DIR, 'receipts.json');

function ensureStore() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(RECEIPTS_FILE)) {
    fs.writeFileSync(RECEIPTS_FILE, JSON.stringify([], null, 2));
  }
}

function loadReceipts() {
  ensureStore();
  try {
    const raw = fs.readFileSync(RECEIPTS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch {
    return [];
  }
}

function saveReceipt(receipt) {
  const receipts = loadReceipts();
  const id = 'ds_' + crypto.randomBytes(6).toString('hex');
  const record = {
    id,
    createdAt: new Date().toISOString(),
    ...receipt,
  };
  receipts.unshift(record);
  // Keep latest 50 receipts
  const trimmed = receipts.slice(0, 50);
  ensureStore();
  fs.writeFileSync(RECEIPTS_FILE, JSON.stringify(trimmed, null, 2));
  return record;
}

function getReceiptById(id) {
  const receipts = loadReceipts();
  return receipts.find((r) => r.id === id) || null;
}

module.exports = {
  loadReceipts,
  saveReceipt,
  getReceiptById,
};
