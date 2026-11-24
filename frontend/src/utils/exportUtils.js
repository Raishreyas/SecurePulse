import { getScanFindings } from '../api/client.js';

/**
 * Sanitizes a string against CSV formula injection (CSV Injection / DDE).
 * If a cell value starts with `=`, `+`, `-`, `@`, or control chars (\t, \r)
 * after trimming leading whitespace, prefix it with a single quote `'`.
 */
export function sanitizeCsvFormula(value) {
  if (value == null) return '';
  const str = String(value);
  // Match potential formula trigger after any leading whitespace or control characters
  const trimmed = str.replace(/^[\s\u0000-\u001f]+/, '');
  if (/^[=+\-@]/.test(trimmed)) {
    return `'${str}`;
  }
  return str;
}

/**
 * Escapes a single cell value for CSV formatting according to RFC 4180.
 * Wraps in double quotes if it contains commas, double quotes, or newlines.
 * Escapes inner double quotes as `""`.
 */
export function escapeCsvCell(value) {
  if (value == null) return '""';
  const sanitized = sanitizeCsvFormula(value);
  const str = String(sanitized);
  // If string contains comma, quote, or newline, escape and quote it
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return `"${str}"`;
}

/**
 * CSV Headers for Scan Findings Report
 */
export const CSV_HEADERS = [
  'Finding ID',
  'Severity',
  'Scanner',
  'Rule ID',
  'Message',
  'Description',
  'Confidence',
  'File Path',
  'Start Line',
  'Start Column',
  'End Line',
  'End Column',
  'CWE',
  'References',
  'Fingerprint',
];

/**
 * Builds a complete CSV string from an array of finding objects.
 * Includes UTF-8 BOM (\uFEFF) for compatibility with Excel and other tools.
 */
export function buildCsvReport(findings) {
  const headerRow = CSV_HEADERS.map(escapeCsvCell).join(',');
  const rows = (findings || []).map((f) => {
    const cweStr = Array.isArray(f.cwe) ? f.cwe.join('; ') : (f.cwe || '');
    const refsStr = Array.isArray(f.references) ? f.references.join('; ') : (f.references || '');

    return [
      escapeCsvCell(f.id),
      escapeCsvCell(f.severity),
      escapeCsvCell(f.scanner_name),
      escapeCsvCell(f.rule_id),
      escapeCsvCell(f.message),
      escapeCsvCell(f.description),
      escapeCsvCell(f.confidence),
      escapeCsvCell(f.file_path),
      escapeCsvCell(f.start_line),
      escapeCsvCell(f.start_col),
      escapeCsvCell(f.end_line),
      escapeCsvCell(f.end_col),
      escapeCsvCell(cweStr),
      escapeCsvCell(refsStr),
      escapeCsvCell(f.fingerprint),
    ].join(',');
  });

  // \uFEFF is UTF-8 Byte Order Mark
  return '\uFEFF' + [headerRow, ...rows].join('\r\n');
}

/**
 * Builds a structured JSON report combining scan summary metadata and all findings.
 */
export function buildJsonReport(summary, findings) {
  return JSON.stringify(
    {
      report_metadata: {
        platform: 'SecurePulse DevSecOps Risk Platform',
        version: '0.1.0',
        exported_at: new Date().toISOString(),
      },
      scan: {
        scan_id: summary.scan_id,
        status: summary.status,
        commit_sha: summary.commit_sha || null,
        started_at: summary.started_at || null,
        completed_at: summary.completed_at || null,
        raw_findings_count: summary.raw_findings_count ?? (findings ? findings.length : 0),
        unique_findings_count: summary.unique_findings_count ?? 0,
      },
      risk_assessment: {
        risk_score: summary.risk_score,
        risk_explanation: summary.risk_explanation,
        score_capped: summary.score_capped ?? false,
        severity_breakdown: summary.severity_breakdown || {},
        severity_contributions: summary.severity_contributions || {},
        scoring_methodology:
          'Deterministic severity-weighted sum of unique findings (Critical: 10, High: 7, Medium: 4, Low: 1, Info: 0), capped at 100. Does not indicate an empirical attack probability.',
      },
      deduplication_stats: summary.deduplication_stats || null,
      scanner_runs: summary.scanner_runs || [],
      findings: findings || [],
    },
    null,
    2
  );
}

/**
 * Fetches all findings for a scan using pagination until the entire collection is retrieved.
 */
export async function fetchAllScanFindings(scanId, onProgress) {
  const PAGE_LIMIT = 100;
  let offset = 0;
  let allFindings = [];
  let hasMore = true;

  while (hasMore) {
    if (onProgress) {
      onProgress(allFindings.length);
    }
    const batch = await getScanFindings(scanId, {
      limit: PAGE_LIMIT,
      offset: offset,
    });

    const items = Array.isArray(batch) ? batch : [];
    allFindings = allFindings.concat(items);
    offset += items.length;

    if (items.length < PAGE_LIMIT) {
      hasMore = false;
    }
  }

  if (onProgress) {
    onProgress(allFindings.length);
  }

  return allFindings;
}

/**
 * Triggers a client-side browser file download from string content and revokes the object URL.
 */
export function downloadFile(content, filename, mimeType) {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
