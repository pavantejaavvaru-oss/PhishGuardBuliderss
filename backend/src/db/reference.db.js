import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';

const REF_DB_PATH = path.resolve(import.meta.dirname, '..', '..', 'data', 'reference.sqlite');

let refDb = null;

export function getReferenceDb() {
  if (refDb) return refDb;
  if (!fs.existsSync(REF_DB_PATH)) return null;
  refDb = new DatabaseSync(REF_DB_PATH, { readOnly: true });
  return refDb;
}

export function isReferenceDbAvailable() {
  return fs.existsSync(REF_DB_PATH);
}
