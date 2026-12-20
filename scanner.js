#!/usr/bin/env node
'use strict';

const fs = require('node:fs');
const path = require('node:path');

const SKIP_DIRECTORIES = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
]);
const SCANNABLE_EXTENSIONS = new Set([
  '.cjs',
  '.conf',
  '.env',
  '.go',
  '.ini',
  '.js',
  '.json',
  '.jsx',
  '.mjs',
  '.php',
  '.py',
  '.rb',
  '.toml',
  '.ts',
  '.tsx',
  '.xml',
  '.yaml',
  '.yml',
]);
const MAX_FILE_SIZE = 1024 * 1024;

const RULES = [
  {
    id: 'DEBUG_ENABLED',
    severity: 'high',
    message: 'Debug mode appears to be enabled.',
    pattern: /\bdebug\s*[:=]\s*(?:true|1|["']true["'])\b/i,
  },
  {
    id: 'WILDCARD_CORS',
    severity: 'high',
    message: 'Wildcard CORS origin allows requests from any website.',
    pattern: /\b(?:Access-Control-Allow-Origin|allowed[_-]?Origins?|cors[_-]?Origin)\b.{0,30}["']\*["']/i,
  },
  {
    id: 'TLS_VERIFICATION_DISABLED',
    severity: 'high',
    message: 'TLS certificate verification appears to be disabled.',
    pattern: /\b(?:rejectUnauthorized|verify|ssl_verify|sslVerify|CERT_REQUIRED)\s*[:=]\s*(?:false|False|0)\b/,
  },
  {
    id: 'HARDCODED_SECRET',
    severity: 'high',
    message: 'A credential-like value appears to be hardcoded; the value is omitted.',
    pattern: /\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\b\s*[:=]\s*(['"])(?!(?:change[-_ ]?me|example|placeholder|your[-_ ]|none|null|true|false)\b)[^'"\r\n]{8,}\1/i,
  },
];

function isScannable(filePath) {
  const name = path.basename(filePath);
  return name === '.env' || name.startsWith('.env.') ||
    SCANNABLE_EXTENSIONS.has(path.extname(name).toLowerCase());
}

function addFinding(findings, filePath, lineNumber, id, severity, message) {
  findings.push({
    file: filePath,
    line: lineNumber,
    rule: id,
    severity,
    message,
  });
}

function scanTextFile(filePath, relativePath, findings) {
  const stats = fs.statSync(filePath);
  if (stats.size > MAX_FILE_SIZE) {
    addFinding(
      findings,
      relativePath,
      1,
      'FILE_TOO_LARGE',
      'info',
      'File skipped because it exceeds the 1 MiB scan limit.',
    );
    return;
  }

  const contents = fs.readFileSync(filePath, 'utf8');
  contents.split(/\r?\n/).forEach((line, index) => {
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        addFinding(findings, relativePath, index + 1, rule.id, rule.severity, rule.message);
      }
    }
  });
}

function scanPackageManifest(filePath, relativePath, findings) {
  let manifest;
  try {
    manifest = JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (error) {
    addFinding(
      findings,
      relativePath,
      1,
      'INVALID_PACKAGE_JSON',
      'medium',
      `Could not parse package.json: ${error.message}`,
    );
    return;
  }

  const sections = ['dependencies', 'devDependencies', 'optionalDependencies'];
  for (const section of sections) {
    const dependencies = manifest[section];
    if (!dependencies || typeof dependencies !== 'object' || Array.isArray(dependencies)) {
      continue;
    }

    for (const [name, version] of Object.entries(dependencies)) {
      if (typeof version === 'string' && /^(?:\*|latest|git(?:\+|:)|github:|https?:)/i.test(version)) {
        addFinding(
          findings,
          relativePath,
          1,
          'UNPINNED_DEPENDENCY',
          'medium',
          `${name} uses a floating or remote dependency specifier (${version}).`,
        );
      }
    }
  }
}

function walk(directory, root, findings) {
  const entries = fs.readdirSync(directory, { withFileTypes: true })
    .sort((left, right) => left.name.localeCompare(right.name));

  for (const entry of entries) {
    const fullPath = path.join(directory, entry.name);
    const relativePath = path.relative(root, fullPath).split(path.sep).join('/');

    if (entry.isDirectory()) {
      if (!SKIP_DIRECTORIES.has(entry.name)) {
        walk(fullPath, root, findings);
      }
      continue;
    }
    if (!entry.isFile() || !isScannable(fullPath)) {
      continue;
    }

    if (entry.name === 'package.json') {
      scanPackageManifest(fullPath, relativePath, findings);
    } else {
      scanTextFile(fullPath, relativePath, findings);
    }
  }
}

function scanDirectory(targetPath) {
  const root = path.resolve(targetPath);
  if (!fs.existsSync(root)) {
    throw new Error(`Target does not exist: ${root}`);
  }
  if (!fs.statSync(root).isDirectory()) {
    throw new Error(`Target must be a directory: ${root}`);
  }

  const findings = [];
  walk(root, root, findings);
  return findings;
}

function formatReport(findings, root) {
  if (findings.length === 0) {
    return `Local configuration scan: ${root}\nNo findings.`;
  }

  const lines = [
    `Local configuration scan: ${root}`,
    `${findings.length} finding(s):`,
  ];
  for (const finding of findings) {
    lines.push(
      `[${finding.severity.toUpperCase()}] ${finding.file}:${finding.line} ${finding.rule} - ${finding.message}`,
    );
  }
  return lines.join('\n');
}

function main(args) {
  if (args.length !== 1 || args[0] === '--help' || args[0] === '-h') {
    console.log('Usage: node scanner.js <local-project-directory>');
    console.log('Audits local source/configuration files; it does not scan networks or contact hosts.');
    return args.length === 1 ? 0 : 2;
  }

  try {
    const root = path.resolve(args[0]);
    const findings = scanDirectory(root);
    console.log(formatReport(findings, root));
    return findings.some((finding) => finding.severity === 'high') ? 1 : 0;
  } catch (error) {
    console.error(`Scan failed: ${error.message}`);
    return 2;
  }
}

if (require.main === module) {
  process.exitCode = main(process.argv.slice(2));
}

module.exports = { formatReport, scanDirectory };
