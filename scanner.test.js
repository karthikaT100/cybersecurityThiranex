'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const test = require('node:test');
const { scanDirectory } = require('../scanner');

function withProject(files, callback) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'local-config-scanner-'));
  try {
    for (const [name, contents] of Object.entries(files)) {
      const filePath = path.join(root, name);
      fs.mkdirSync(path.dirname(filePath), { recursive: true });
      fs.writeFileSync(filePath, contents);
    }
    callback(root);
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
}

test('finds risky settings and does not expose hardcoded secret values', () => {
  withProject({
    'settings.py': [
      ['DE', 'BUG', ' = ', 'True'].join(''),
      ['CORS', '_ORIGIN', ' = ', '"*"'].join(''),
      ['password', ' = ', '"sensitive-value-123"'].join(''),
      ['verify', ' = ', 'False'].join(''),
    ].join('\n'),
  }, (root) => {
    const findings = scanDirectory(root);
    assert.deepEqual(
      findings.map((finding) => finding.rule).sort(),
      ['DEBUG_ENABLED', 'HARDCODED_SECRET', 'TLS_VERIFICATION_DISABLED', 'WILDCARD_CORS'],
    );
    assert.equal(findings.some((finding) => finding.message.includes('sensitive-value-123')), false);
  });
});

test('reports floating npm dependency specifiers and skips generated folders', () => {
  withProject({
    'package.json': JSON.stringify({
      dependencies: { 'example-lib': 'latest' },
      devDependencies: { 'another-lib': '^2.1.0' },
    }),
    'node_modules/example/config.js': ['DE', 'BUG = true'].join(''),
  }, (root) => {
    const findings = scanDirectory(root);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].rule, 'UNPINNED_DEPENDENCY');
    assert.match(findings[0].message, /example-lib/);
  });
});

test('rejects a target that is not a directory', () => {
  withProject({ 'file.txt': 'plain text' }, (root) => {
    assert.throws(() => scanDirectory(path.join(root, 'file.txt')), /must be a directory/);
  });
});
