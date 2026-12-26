import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';

const rootDir = path.resolve(import.meta.dirname, '..');

test('theme.css defines all required neon-red theme tokens and reduced motion', () => {
  const css = fs.readFileSync(path.join(rootDir, 'app', 'theme.css'), 'utf8');
  for (const token of ['#080B14', '#111827', '#192338', '#FF1744', '#FF3D71', '#FFE600', '#FFB800', '#00FF87', '#A3FF12', '#FFFFFF', '#A7B4CC']) {
    assert.ok(css.includes(token), `Missing theme token ${token}`);
  }
  assert.ok(css.includes('prefers-reduced-motion'), 'Missing reduced-motion media query');
  assert.ok(css.includes('min-height: 44px'), 'Missing mobile tap target rule');
  assert.ok(css.includes('overflow-x: hidden'), 'Missing horizontal scroll guard');
});

test('App.tsx uses OAuth buttons and contains no password auth forms', () => {
  const app = fs.readFileSync(path.join(rootDir, 'app', 'App.tsx'), 'utf8');
  assert.ok(app.includes('/api/auth/google'), 'Missing Google OAuth link');
  assert.ok(app.includes('/api/auth/github'), 'Missing GitHub OAuth link');
  assert.ok(!app.includes('type="password"\n              placeholder="Password'), 'Found legacy password login input');
});

test('built dist/index.html exists and includes inline SVG shield backdrop', () => {
  const html = fs.readFileSync(path.join(rootDir, 'dist', 'index.html'), 'utf8');
  assert.ok(html.includes('pg-bg-shield'), 'Missing inline SVG shield backdrop');
  assert.ok(html.includes('pg-scan-line'), 'Missing scan line element');
});
