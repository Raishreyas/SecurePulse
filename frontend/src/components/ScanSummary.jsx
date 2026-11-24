import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  Box,
  Typography,
  Button,
  Card,
  CardContent,
  Chip,
  CircularProgress,
  Alert,
  Tooltip,
  IconButton,
  Grid,
  LinearProgress,
  Stack,
  Divider,
} from '@mui/material';
import { getScanSummary, ApiError } from '../api/client';
import FindingsTable from './FindingsTable';
import {
  fetchAllScanFindings,
  buildCsvReport,
  buildJsonReport,
  downloadFile,
} from '../utils/exportUtils';

// ── Icons (Inline SVG) ────────────────────────────────────────────────────────

function ArrowBackIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
      <path d="M20 11H7.83l5.59-5.59L12 4l-8 8 8 8 1.41-1.41L7.83 13H20v-2z" />
    </svg>
  );
}

function RefreshIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
      <path d="M17.65 6.35A7.958 7.958 0 0 0 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08A5.99 5.99 0 0 1 12 18c-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z" />
    </svg>
  );
}

// ── Constants & Color Helpers ─────────────────────────────────────────────────

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', weight: 10, color: '#ef4444', bgColor: 'rgba(239, 68, 68, 0.1)' },
  high:     { label: 'High',     weight: 7,  color: '#f97316', bgColor: 'rgba(249, 115, 22, 0.1)' },
  medium:   { label: 'Medium',   weight: 4,  color: '#f59e0b', bgColor: 'rgba(245, 158, 11, 0.1)' },
  low:      { label: 'Low',      weight: 1,  color: '#06b6d4', bgColor: 'rgba(6, 182, 212, 0.1)' },
  info:     { label: 'Info',     weight: 0,  color: '#94a3b8', bgColor: 'rgba(148, 163, 184, 0.1)' },
};

const STATUS_CHIP_CONFIG = {
  completed:   { label: 'Completed', color: 'success' },
  failed:      { label: 'Failed', color: 'error' },
  running:     { label: 'Running', color: 'info' },
  queued:      { label: 'Queued', color: 'default' },
  success:     { label: 'Success', color: 'success' },
  unavailable: { label: 'Unavailable', color: 'default' },
  timeout:     { label: 'Timeout', color: 'warning' },
};

const SCANNER_DISPLAY_NAMES = {
  semgrep: 'Semgrep (SAST)',
  'osv-scanner': 'OSV-Scanner (SCA)',
  gitleaks: 'Gitleaks (Secrets)',
};

function getRiskColor(score, status) {
  if (status === 'failed') return '#f59e0b'; // amber/warning for failed scan
  if (score === 0) return '#10b981'; // emerald
  if (score <= 25) return '#22d3ee'; // cyan
  if (score <= 50) return '#f59e0b'; // amber
  if (score <= 75) return '#f97316'; // orange
  return '#ef4444'; // red
}

function getRiskCategory(score, status) {
  if (status === 'failed') return 'Scan Failed';
  if (score === 0) return 'Clean';
  if (score <= 25) return 'Low Risk';
  if (score <= 50) return 'Moderate Risk';
  if (score <= 75) return 'High Risk';
  return 'Critical Risk';
}

function formatDatetime(isoString) {
  if (!isoString) return '—';
  try {
    return new Date(isoString).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    });
  } catch {
    return '—';
  }
}

function formatDuration(startStr, endStr) {
  if (!startStr || !endStr) return null;
  try {
    const start = new Date(startStr);
    const end = new Date(endStr);
    const seconds = Math.max(0, Math.round((end - start) / 1000));
    if (seconds < 60) return `${seconds}s`;
    const mins = Math.floor(seconds / 60);
    const remSecs = seconds % 60;
    return `${mins}m ${remSecs}s`;
  } catch {
    return null;
  }
}

// ── Component ─────────────────────────────────────────────────────────────────

function ScanSummary({ scanId, onBack }) {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Export states
  const [exporting, setExporting] = useState(null); // 'json' | 'csv' | null
  const [exportProgress, setExportProgress] = useState(null);
  const [exportError, setExportError] = useState(null);

  // In-flight guard to prevent overlapping summary requests
  const isFetchingSummaryRef = useRef(false);

  const fetchSummary = useCallback(async ({ silent = false } = {}) => {
    if (!scanId) {
      setError('No scan ID provided.');
      setLoading(false);
      return;
    }
    if (isFetchingSummaryRef.current) return;
    isFetchingSummaryRef.current = true;
    if (!silent) {
      setLoading(true);
      setError(null);
    }
    try {
      const data = await getScanSummary(scanId);
      setSummary(data);
    } catch (err) {
      if (!silent) {
        const msg = err instanceof ApiError ? err.message : 'Failed to load scan summary.';
        setError(msg);
        setSummary(null);
      }
    } finally {
      isFetchingSummaryRef.current = false;
      if (!silent) {
        setLoading(false);
      }
    }
  }, [scanId]);

  useEffect(() => {
    fetchSummary();
  }, [fetchSummary]);

  // ── Active Scan Summary Polling ─────────────────────────────────────────────
  // Poll scan summary every 3 seconds while scan is queued or running.
  // Stops automatically when the scan reaches a terminal state (completed or failed), or on unmount.
  const isScanActive = summary && (summary.status === 'queued' || summary.status === 'running');

  useEffect(() => {
    if (!isScanActive) return;
    const intervalId = setInterval(() => {
      fetchSummary({ silent: true });
    }, 3000);
    return () => clearInterval(intervalId);
  }, [isScanActive, fetchSummary]);

  // ── Export Handlers ──────────────────────────────────────────────────────────

  const handleExportJson = async () => {
    if (exporting || !summary) return;
    setExporting('json');
    setExportError(null);
    setExportProgress(null);
    try {
      const allFindings = await fetchAllScanFindings(summary.scan_id, (count) => {
        setExportProgress(`Fetching findings (${count})...`);
      });
      const jsonContent = buildJsonReport(summary, allFindings);
      const filename = `securepulse-scan-${summary.scan_id}-${new Date().toISOString().slice(0, 10)}.json`;
      downloadFile(jsonContent, filename, 'application/json');
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : 'Failed to export JSON report.';
      setExportError(msg);
    } finally {
      setExporting(null);
      setExportProgress(null);
    }
  };

  const handleExportCsv = async () => {
    if (exporting || !summary) return;
    setExporting('csv');
    setExportError(null);
    setExportProgress(null);
    try {
      const allFindings = await fetchAllScanFindings(summary.scan_id, (count) => {
        setExportProgress(`Fetching findings (${count})...`);
      });
      const csvContent = buildCsvReport(allFindings);
      const filename = `securepulse-scan-${summary.scan_id}-${new Date().toISOString().slice(0, 10)}.csv`;
      downloadFile(csvContent, filename, 'text/csv');
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : 'Failed to export CSV report.';
      setExportError(msg);
    } finally {
      setExporting(null);
      setExportProgress(null);
    }
  };

  // Loading state
  if (loading) {
    return (
      <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', py: 8 }}>
        <CircularProgress size={40} sx={{ mb: 2 }} />
        <Typography variant="body2" color="text.secondary">
          Loading scan #{scanId} summary...
        </Typography>
      </Box>
    );
  }

  // Error state
  if (error || !summary) {
    return (
      <Box sx={{ py: 2 }}>
        {onBack && (
          <Button
            startIcon={<ArrowBackIcon />}
            onClick={onBack}
            color="inherit"
            variant="outlined"
            size="small"
            sx={{ mb: 2 }}
          >
            Back to Scans
          </Button>
        )}
        <Alert
          severity="error"
          action={
            <Button color="inherit" size="small" onClick={fetchSummary}>
              Retry
            </Button>
          }
        >
          {error || `Scan #${scanId} summary is not available.`}
        </Alert>
      </Box>
    );
  }

  const {
    status,
    commit_sha,
    started_at,
    completed_at,
    raw_findings_count = 0,
    unique_findings_count = 0,
    risk_score = 0,
    severity_breakdown = {},
    severity_contributions = {},
    score_capped = false,
    risk_explanation = '',
    deduplication_stats = {},
    scanner_runs = [],
  } = summary;

  const isFailed = status === 'failed';
  const isActive = status === 'queued' || status === 'running';
  const riskColor = getRiskColor(risk_score, status);
  const riskCategory = getRiskCategory(risk_score, status);
  const duration = formatDuration(started_at, completed_at);
  const dedupRatio = typeof deduplication_stats.deduplication_ratio === 'number'
    ? (deduplication_stats.deduplication_ratio * 100).toFixed(1)
    : '0.0';

  return (
    <Box>
      {/* Navigation & Header */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          mb: 3,
          flexWrap: 'wrap',
          gap: 2,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          {onBack && (
            <Tooltip title="Back to scan list">
              <IconButton
                onClick={onBack}
                size="small"
                sx={{ border: 1, borderColor: 'divider' }}
                aria-label="Back to scan history"
              >
                <ArrowBackIcon />
              </IconButton>
            </Tooltip>
          )}
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
              <Typography variant="h5" sx={{ fontWeight: 700 }}>
                Scan #{summary.scan_id} Summary
              </Typography>
              <Chip
                label={STATUS_CHIP_CONFIG[status]?.label || status}
                color={STATUS_CHIP_CONFIG[status]?.color || 'default'}
                size="small"
                icon={isActive ? <CircularProgress size={12} color="inherit" /> : undefined}
                sx={{ height: 22, fontWeight: 600 }}
              />
            </Box>
            <Typography variant="caption" color="text.secondary">
              {commit_sha ? `Commit: ${commit_sha.substring(0, 8)} • ` : ''}
              Started: {formatDatetime(started_at)}
              {completed_at ? ` • Completed: ${formatDatetime(completed_at)}` : ''}
              {duration ? ` (${duration})` : ''}
            </Typography>
          </Box>
        </Box>

        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap' }}>
          <Tooltip title={isActive ? 'Exports available once scan completes' : ''}>
            <span>
              <Button
                variant="outlined"
                size="small"
                onClick={handleExportJson}
                disabled={exporting !== null || isActive}
                sx={{ height: 32, textTransform: 'none', fontWeight: 600 }}
              >
                {exporting === 'json' ? (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <CircularProgress size={14} color="inherit" />
                    <span>{exportProgress || 'Exporting JSON...'}</span>
                  </Box>
                ) : (
                  'Export JSON'
                )}
              </Button>
            </span>
          </Tooltip>

          <Tooltip title={isActive ? 'Exports available once scan completes' : ''}>
            <span>
              <Button
                variant="outlined"
                size="small"
                onClick={handleExportCsv}
                disabled={exporting !== null || isActive}
                sx={{ height: 32, textTransform: 'none', fontWeight: 600 }}
              >
                {exporting === 'csv' ? (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <CircularProgress size={14} color="inherit" />
                    <span>{exportProgress || 'Exporting CSV...'}</span>
                  </Box>
                ) : (
                  'Export CSV'
                )}
              </Button>
            </span>
          </Tooltip>

          <Tooltip title="Refresh summary">
            <span>
              <IconButton
                onClick={() => fetchSummary({ silent: false })}
                disabled={exporting !== null || loading}
                size="small"
                sx={{ border: 1, borderColor: 'divider', height: 32, width: 32 }}
                aria-label="Refresh scan summary"
              >
                <RefreshIcon />
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </Box>

      {/* Export Error Alert */}
      {exportError && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setExportError(null)}>
          {exportError}
        </Alert>
      )}

      {/* Prominent Notice if Scan In Progress */}
      {isActive && (
        <Alert
          severity="info"
          icon={<CircularProgress size={18} color="inherit" />}
          sx={{ mb: 3 }}
        >
          <strong>Scan in progress ({status}):</strong> Scanners are executing in the background. Risk metrics and findings will automatically update as scanner stages complete.
        </Alert>
      )}

      {/* Prominent Warning if Scan Failed */}
      {isFailed && (
        <Alert severity="warning" sx={{ mb: 3 }}>
          <strong>Risk assessment unavailable:</strong> This scan failed or scanners were unavailable. A risk score of 0 does not indicate that the repository is secure or free of vulnerabilities. Review the scanner execution details below for errors.
        </Alert>
      )}

      {/* Top Metric Cards */}
      <Grid container spacing={2} sx={{ mb: 3 }}>
        {/* Risk Score Card */}
        <Grid item xs={12} md={4}>
          <Card sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
            <CardContent sx={{ flexGrow: 1 }}>
              <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', mb: 1 }}>
                <Typography variant="subtitle2" color="text.secondary">
                  Risk Score
                </Typography>
                {score_capped && (
                  <Chip
                    label="Capped at 100"
                    size="small"
                    color="warning"
                    sx={{ height: 20, fontSize: 11 }}
                  />
                )}
              </Box>

              <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 1, my: 1 }}>
                <Typography variant="h3" sx={{ fontWeight: 800, color: riskColor, lineHeight: 1 }}>
                  {risk_score}
                </Typography>
                <Typography variant="h6" color="text.secondary" sx={{ fontWeight: 500 }}>
                  / 100
                </Typography>
                <Chip
                  label={riskCategory}
                  size="small"
                  sx={{
                    ml: 'auto',
                    fontWeight: 600,
                    bgcolor: `${riskColor}22`,
                    color: riskColor,
                    border: `1px solid ${riskColor}44`,
                  }}
                />
              </Box>

              <LinearProgress
                variant="determinate"
                value={Math.min(100, risk_score)}
                sx={{
                  height: 6,
                  borderRadius: 3,
                  bgcolor: 'rgba(255,255,255,0.08)',
                  mt: 2,
                  mb: 1.5,
                  '& .MuiLinearProgress-bar': {
                    bgcolor: riskColor,
                    borderRadius: 3,
                  },
                }}
              />

              <Typography variant="caption" color="text.secondary">
                {isFailed
                  ? 'Risk assessment unavailable because all scanners failed.'
                  : 'Severity-weighted sum of unique findings (Critical: 10, High: 7, Med: 4, Low: 1).'}
              </Typography>
            </CardContent>
          </Card>
        </Grid>

        {/* Findings Count Card */}
        <Grid item xs={12} sm={6} md={4}>
          <Card sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
            <CardContent sx={{ flexGrow: 1 }}>
              <Typography variant="subtitle2" color="text.secondary" sx={{ mb: 1 }}>
                Findings Detection
              </Typography>

              <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 1, my: 1 }}>
                <Typography variant="h3" sx={{ fontWeight: 800, lineHeight: 1 }}>
                  {unique_findings_count}
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  unique findings
                </Typography>
              </Box>

              <Divider sx={{ my: 1.5 }} />

              <Stack spacing={0.5}>
                <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                  <Typography variant="caption" color="text.secondary">
                    Total Raw Scanner Findings:
                  </Typography>
                  <Typography variant="caption" sx={{ fontWeight: 600 }}>
                    {raw_findings_count}
                  </Typography>
                </Box>
                <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                  <Typography variant="caption" color="text.secondary">
                    Duplicates Removed:
                  </Typography>
                  <Typography variant="caption" sx={{ fontWeight: 600, color: 'secondary.light' }}>
                    {Math.max(0, raw_findings_count - unique_findings_count)}
                  </Typography>
                </Box>
              </Stack>
            </CardContent>
          </Card>
        </Grid>

        {/* Deduplication Card */}
        <Grid item xs={12} sm={6} md={4}>
          <Card sx={{ height: '100%', display: 'flex', flexDirection: 'column' }}>
            <CardContent sx={{ flexGrow: 1 }}>
              <Typography variant="subtitle2" color="text.secondary" sx={{ mb: 1 }}>
                Cross-Scanner Deduplication
              </Typography>

              <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 1, my: 1 }}>
                <Typography variant="h3" sx={{ fontWeight: 800, color: 'secondary.light', lineHeight: 1 }}>
                  {dedupRatio}%
                </Typography>
                <Typography variant="body2" color="text.secondary">
                  unique-to-raw ratio
                </Typography>
              </Box>

              <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mb: 0.5 }}>
                {unique_findings_count} unique / {raw_findings_count} raw findings
              </Typography>

              <Divider sx={{ my: 1.5 }} />

              <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                Normalized fingerprinting groups matching findings across Semgrep, OSV-Scanner, and Gitleaks to eliminate multi-tool noise.
              </Typography>
            </CardContent>
          </Card>
        </Grid>
      </Grid>

      {/* Severity Breakdown */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
            Severity Breakdown &amp; Weighted Contributions
          </Typography>

          <Grid container spacing={1.5}>
            {Object.entries(SEVERITY_CONFIG).map(([sevKey, config]) => {
              const count = severity_breakdown[sevKey] || 0;
              const points = severity_contributions[sevKey] || 0;
              return (
                <Grid item xs={6} sm={4} md={2.4} key={sevKey}>
                  <Box
                    sx={{
                      p: 1.5,
                      borderRadius: 1,
                      border: 1,
                      borderColor: count > 0 ? config.color : 'divider',
                      bgcolor: count > 0 ? config.bgColor : 'background.paper',
                      textAlign: 'center',
                    }}
                  >
                    <Typography
                      variant="caption"
                      sx={{
                        fontWeight: 700,
                        textTransform: 'uppercase',
                        color: config.color,
                        display: 'block',
                        letterSpacing: '0.05em',
                      }}
                    >
                      {config.label}
                    </Typography>
                    <Typography variant="h4" sx={{ fontWeight: 800, my: 0.5 }}>
                      {count}
                    </Typography>
                    <Typography variant="caption" color="text.secondary">
                      {points} pts ({config.weight} ea)
                    </Typography>
                  </Box>
                </Grid>
              );
            })}
          </Grid>
        </CardContent>
      </Card>

      {/* Scanner Execution Runs */}
      <Card sx={{ mb: 3 }}>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 2 }}>
            Scanner Execution Details
          </Typography>

          {scanner_runs.length === 0 ? (
            <Typography variant="body2" color="text.secondary">
              No individual scanner execution details recorded for this scan.
            </Typography>
          ) : (
            <Grid container spacing={2}>
              {scanner_runs.map((run) => {
                const displayName = SCANNER_DISPLAY_NAMES[run.scanner_name] || run.scanner_name;
                const statusMeta = STATUS_CHIP_CONFIG[run.status] || { label: run.status, color: 'default' };
                const uniqueContribution = deduplication_stats.scanner_unique_contributions?.[run.scanner_name] ?? 0;
                const rawCount = deduplication_stats.scanner_raw_counts?.[run.scanner_name] ?? run.findings_count;

                return (
                  <Grid item xs={12} md={4} key={run.id || run.scanner_name}>
                    <Card
                      variant="outlined"
                      sx={{
                        p: 2,
                        height: '100%',
                        bgcolor: 'background.default',
                        borderColor: run.status === 'failed' ? 'error.dark' : 'divider',
                      }}
                    >
                      <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
                        <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
                          {displayName}
                        </Typography>
                        <Chip
                          label={statusMeta.label}
                          color={statusMeta.color}
                          size="small"
                          sx={{ height: 20, fontSize: 11 }}
                        />
                      </Box>

                      <Stack spacing={0.75} sx={{ mt: 1.5 }}>
                        <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                          <Typography variant="caption" color="text.secondary">
                            Execution Time:
                          </Typography>
                          <Typography variant="caption" sx={{ fontWeight: 600 }}>
                            {typeof run.execution_time_seconds === 'number'
                              ? `${run.execution_time_seconds.toFixed(2)}s`
                              : '0.00s'}
                          </Typography>
                        </Box>

                        <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                          <Typography variant="caption" color="text.secondary">
                            Raw Findings:
                          </Typography>
                          <Typography variant="caption" sx={{ fontWeight: 600 }}>
                            {rawCount}
                          </Typography>
                        </Box>

                        <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                          <Typography variant="caption" color="text.secondary">
                            Unique Contribution:
                          </Typography>
                          <Typography variant="caption" sx={{ fontWeight: 600, color: 'secondary.light' }}>
                            {uniqueContribution}
                          </Typography>
                        </Box>

                        {run.version && (
                          <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                            <Typography variant="caption" color="text.secondary">
                              Version:
                            </Typography>
                            <Typography variant="caption" sx={{ fontFamily: 'monospace' }}>
                              {run.version}
                            </Typography>
                          </Box>
                        )}
                      </Stack>

                      {run.sanitized_error && (
                        <Alert severity="error" sx={{ mt: 1.5, py: 0, px: 1, fontSize: 12 }}>
                          {run.sanitized_error}
                        </Alert>
                      )}
                    </Card>
                  </Grid>
                );
              })}
            </Grid>
          )}
        </CardContent>
      </Card>

      {/* Risk Explanation & Scoring Methodology */}
      <Card>
        <CardContent>
          <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1 }}>
            Risk Score Explanation &amp; Methodology
          </Typography>
          <Typography variant="body2" color="text.secondary" sx={{ mb: 2, whiteSpace: 'pre-wrap' }}>
            {isFailed
              ? `Risk assessment unavailable because all scanners failed. Recorded backend assessment: "${risk_explanation || 'No findings recorded.'}"`
              : (risk_explanation || 'No detailed risk explanation provided.')}
          </Typography>

          <Alert severity="info" variant="outlined" sx={{ py: 0.5, bgcolor: 'transparent' }}>
            <Typography variant="caption" color="text.secondary">
              <strong>Methodology Note:</strong> SecurePulse calculates risk deterministically as the severity-weighted sum of unique findings (Critical: 10, High: 7, Medium: 4, Low: 1, Info: 0), capped strictly between 0 and 100. This score reflects vulnerability volume and severity, <em>not</em> an empirical attack probability or calibrated exploit likelihood.
            </Typography>
          </Alert>
        </CardContent>
      </Card>

      {/* Findings Table */}
      <FindingsTable scanId={summary.scan_id || scanId} scanStatus={status} />
    </Box>
  );
}

export default ScanSummary;

