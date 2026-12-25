/**
 * Regression tests for badge rendering (frontend/js/app.js).
 *
 * The badge helpers interpolate server-assigned values into a class attribute.
 * A value containing a quote or angle bracket must not be able to break out of
 * that attribute or inject markup. These tests extract the real function
 * sources from app.js and exercise them, so the fix cannot silently regress.
 *
 * Run with: node tests/js/badges.test.js
 */

const fs = require('fs');
const path = require('path');

const appJs = fs.readFileSync(
  path.join(__dirname, '..', '..', 'frontend', 'js', 'app.js'),
  'utf8'
);

function extractFunction(source, name) {
  const start = source.indexOf(`function ${name}(`);
  if (start === -1) throw new Error(`${name} not found in app.js`);
  const brace = source.indexOf('{', start);
  let depth = 0;
  for (let i = brace; i < source.length; i += 1) {
    if (source[i] === '{') depth += 1;
    else if (source[i] === '}') {
      depth -= 1;
      if (depth === 0) return source.slice(start, i + 1);
    }
  }
  throw new Error(`could not parse ${name}`);
}

const badgeClassSrc = appJs.includes('function badgeClass(')
  ? extractFunction(appJs, 'badgeClass')
  // Fallback for the pre-fix file: no allowlist, so the test can still detect the injection.
  : "function badgeClass(value, fallback) { return String(value || '').toLowerCase() || fallback; }";

const api = eval(`(function () {
  ${extractFunction(appJs, 'escHtml')}
  ${badgeClassSrc}
  ${extractFunction(appJs, 'severityBadge')}
  ${extractFunction(appJs, 'fileTypeBadge')}
  ${extractFunction(appJs, 'netStatusBadge')}
  return { escHtml, badgeClass, severityBadge, fileTypeBadge, netStatusBadge };
})()`);

const PAYLOAD = 'x"><img src=x onerror=alert(1)>';

let failures = 0;
function check(name, cond) {
  if (cond) console.log(`ok - ${name}`);
  else { failures += 1; console.error(`not ok - ${name}`); }
}

check('escHtml escapes quotes and angle brackets',
  api.escHtml(PAYLOAD).includes('&quot;') && api.escHtml(PAYLOAD).includes('&lt;'));

for (const [name, fn] of [['severityBadge', api.severityBadge], ['fileTypeBadge', api.fileTypeBadge]]) {
  const out = fn(PAYLOAD);
  check(`${name} does not inject markup from a quoted payload`, !out.includes('<img') && !out.includes('<script'));
  check(`${name} keeps a valid badge class`, /class="badge badge-[a-z0-9_-]+"/.test(out));
  check(`${name} still renders benign values`,
    fn('critical').includes('badge-critical') && fn('critical').includes('CRITICAL'));
}

check('netStatusBadge whitelists statuses and stays inert on a payload',
  api.netStatusBadge('ESTABLISHED').includes('badge-established') &&
  !api.netStatusBadge(PAYLOAD).includes('<img'));

if (failures > 0) {
  console.error(`\n${failures} check(s) failed`);
  process.exit(1);
}
console.log('\nAll badge checks passed.');