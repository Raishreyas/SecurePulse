import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  sanitizeCsvFormula,
  escapeCsvCell,
  buildCsvReport,
  buildJsonReport,
  fetchAllScanFindings,
  CSV_HEADERS,
} from './exportUtils.js';

test('sanitizeCsvFormula escapes leading formula characters', () => {
  assert.equal(sanitizeCsvFormula('=SUM(A1:A10)'), "'=SUM(A1:A10)");
  assert.equal(sanitizeCsvFormula('+12345'), "'+12345");
  assert.equal(sanitizeCsvFormula('-cmd|/c calc'), "'-cmd|/c calc");
  assert.equal(sanitizeCsvFormula('@command'), "'@command");
  assert.equal(sanitizeCsvFormula('   =cmd'), "'   =cmd");
  assert.equal(sanitizeCsvFormula('\t-cmd'), "'\t-cmd");
  assert.equal(sanitizeCsvFormula('normal text'), 'normal text');
  assert.equal(sanitizeCsvFormula(123), '123');
  assert.equal(sanitizeCsvFormula(null), '');
  assert.equal(sanitizeCsvFormula(undefined), '');
});

test('escapeCsvCell escapes quotes, commas, and newlines', () => {
  assert.equal(escapeCsvCell('simple'), '"simple"');
  assert.equal(escapeCsvCell('has,comma'), '"has,comma"');
  assert.equal(escapeCsvCell('has"quotes"'), '"has""quotes"""');
  assert.equal(escapeCsvCell('line1\nline2'), '"line1\nline2"');
  assert.equal(escapeCsvCell('=formula,here'), '"\'=formula,here"');
  assert.equal(escapeCsvCell(null), '""');
});

test('buildCsvReport generates valid CSV with BOM and handles empty findings', () => {
  const emptyCsv = buildCsvReport([]);
  assert.ok(emptyCsv.startsWith('\uFEFF')); // UTF-8 BOM
  assert.equal(emptyCsv.slice(1), CSV_HEADERS.map(escapeCsvCell).join(','));
});

test('buildCsvReport handles real finding items with proper column mapping', () => {
  const findings = [
    {
      id: 1,
      severity: 'high',
      scanner_name: 'semgrep',
      rule_id: 'sql-injection',
      message: 'SQL Injection detected in query, "id"',
      description: 'User input concatenation',
      confidence: 'high',
      file_path: 'app/db.py',
      start_line: 12,
      start_col: 4,
      end_line: 12,
      end_col: 30,
      cwe: ['CWE-89'],
      references: ['https://cwe.mitre.org/data/definitions/89.html'],
      fingerprint: 'a1b2c3d4e5f6',
    },
    {
      id: 2,
      severity: 'critical',
      scanner_name: 'gitleaks',
      rule_id: 'generic-api-key',
      message: '=DANGEROUS FORMULA INJECTION',
      description: null,
      confidence: null,
      file_path: 'secrets.env',
      start_line: null,
      start_col: null,
      end_line: null,
      end_col: null,
      cwe: null,
      references: null,
      fingerprint: null,
    },
  ];

  const csv = buildCsvReport(findings);
  const lines = csv.slice(1).split('\r\n');
  assert.equal(lines.length, 3); // 1 header + 2 finding rows

  // Check row 1 escaping
  assert.ok(lines[1].includes('"SQL Injection detected in query, ""id"""'));
  assert.ok(lines[1].includes('"CWE-89"'));

  // Check row 2 formula injection protection
  assert.ok(lines[2].includes('"\'=DANGEROUS FORMULA INJECTION"'));
});

test('buildJsonReport serializes complete scan and findings metadata', () => {
  const summary = {
    scan_id: 42,
    status: 'completed',
    commit_sha: 'abc123456789',
    started_at: '2026-11-22T10:00:00Z',
    completed_at: '2026-11-22T10:01:00Z',
    raw_findings_count: 1,
    unique_findings_count: 1,
    risk_score: 7,
    risk_explanation: '1 HIGH finding detected.',
    score_capped: false,
    severity_breakdown: { high: 1, critical: 0 },
    severity_contributions: { high: 7, critical: 0 },
    scanner_runs: [
      {
        scanner_name: 'semgrep',
        status: 'success',
        execution_time_seconds: 4.2,
      },
    ],
  };

  const findings = [
    {
      id: 1,
      severity: 'high',
      scanner_name: 'semgrep',
      rule_id: 'test-rule',
    },
  ];

  const jsonStr = buildJsonReport(summary, findings);
  const parsed = JSON.parse(jsonStr);

  assert.equal(parsed.scan.scan_id, 42);
  assert.equal(parsed.scan.status, 'completed');
  assert.equal(parsed.risk_assessment.risk_score, 7);
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.findings[0].rule_id, 'test-rule');
  assert.ok(parsed.report_metadata.exported_at);
});

test('buildJsonReport preserves failed scan indicators', () => {
  const summary = {
    scan_id: 1,
    status: 'failed',
    commit_sha: null,
    risk_score: 0,
    risk_explanation: 'No security findings detected. Risk score is 0.',
    scanner_runs: [{ scanner_name: 'semgrep', status: 'unavailable' }],
  };

  const jsonStr = buildJsonReport(summary, []);
  const parsed = JSON.parse(jsonStr);

  assert.equal(parsed.scan.status, 'failed');
  assert.equal(parsed.scan.risk_score, undefined); // under risk_assessment
  assert.equal(parsed.risk_assessment.risk_score, 0);
  assert.equal(parsed.findings.length, 0);
});

test('buildCsvReport handles special characters and quotes without breaking rows', () => {
  const finding = {
    id: 101,
    severity: 'medium',
    scanner_name: 'semgrep',
    rule_id: 'rule-with-"quotes"',
    message: 'Multiple\nlines\nof\ntext',
    description: 'Comma, and "quote" combined',
  };
  const csv = buildCsvReport([finding]);
  assert.ok(csv.includes('""quotes"""'));
  assert.ok(csv.includes('"Multiple\nlines\nof\ntext"'));
  assert.ok(csv.includes('"Comma, and ""quote"" combined"'));
});

test('fetchAllScanFindings paginates through multiple pages including a final partial page', async () => {
  const originalFetch = globalThis.fetch;
  const requestedOffsets = [];
  const progressReports = [];

  try {
    globalThis.fetch = async (url) => {
      const parsedUrl = new URL(url);
      assert.equal(parsedUrl.pathname, '/api/v1/scans/99/findings');
      const offset = parseInt(parsedUrl.searchParams.get('offset') || '0', 10);
      const limit = parseInt(parsedUrl.searchParams.get('limit') || '100', 10);
      requestedOffsets.push(offset);
      assert.equal(limit, 100);

      let items = [];
      if (offset === 0) {
        // Page 1: full page of 100 items (IDs 1-100)
        items = Array.from({ length: 100 }, (_, i) => ({ id: i + 1, rule_id: `rule-${i + 1}` }));
      } else if (offset === 100) {
        // Page 2: full page of 100 items (IDs 101-200)
        items = Array.from({ length: 100 }, (_, i) => ({ id: i + 101, rule_id: `rule-${i + 101}` }));
      } else if (offset === 200) {
        // Page 3: partial page of 37 items (IDs 201-237)
        items = Array.from({ length: 37 }, (_, i) => ({ id: i + 201, rule_id: `rule-${i + 201}` }));
      }

      return new Response(JSON.stringify(items), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      });
    };

    const allFindings = await fetchAllScanFindings(99, (count) => {
      progressReports.push(count);
    });

    // Verify all 237 findings were assembled
    assert.equal(allFindings.length, 237);
    assert.equal(allFindings[0].id, 1);
    assert.equal(allFindings[99].id, 100);
    assert.equal(allFindings[100].id, 101);
    assert.equal(allFindings[236].id, 237);

    // Verify the requested page offsets
    assert.deepEqual(requestedOffsets, [0, 100, 200]);

    // Verify progress reporting: initial (0), after page 1 (100), after page 2 (200), final (237)
    assert.deepEqual(progressReports, [0, 100, 200, 237]);
  } finally {
    globalThis.fetch = originalFetch;
  }
});


