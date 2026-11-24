import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  Box,
  Typography,
  Button,
  Chip,
  CircularProgress,
  Alert,
  Tooltip,
  IconButton,
  Grid,
  Stack,
  Divider,
  Collapse,
} from '@mui/material';
import { getScanSummary, ApiError } from '../api/client';
import FindingsTable from './FindingsTable';
import {
  fetchAllScanFindings,
  buildCsvReport,
  buildJsonReport,
  downloadFile,
} from '../utils/exportUtils';

// ── Icons ────────────────────────────────────────────────────────────────────

function ArrowBackIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <line x1="19" y1="12" x2="5" y2="12" />
      <polyline points="12 19 5 12 12 5" />
    </svg>
  );
}

function RefreshIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="23 4 23 10 17 10" />
      <polyline points="1 20 1 14 7 14" />
      <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15" />
    </svg>
  );
}

function DownloadIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4" />
      <polyline points="7 10 12 15 17 10" />
      <line x1="12" y1="15" x2="12" y2="3" />
    </svg>
  );
}

function InfoIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="12" cy="12" r="10" />
      <line x1="12" y1="16" x2="12" y2="12" />
      <line x1="12" y1="8" x2="12.01" y2="8" />
    </svg>
  );
}

function ChevronIcon({ open }) {
  return (
    <svg
      width="14"
      height="14"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.75"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ transform: open ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform 0.15s ease' }}
    >
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

// ── Constants & Futuristic Cybersecurity Color Tokens ────────────────────────

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', weight: 10, color: '#ff2d55' },
  high:     { label: 'High',     weight: 7,  color: '#ff6b2b' },
  medium:   { label: 'Medium',   weight: 4,  color: '#ffb800' },
  low:      { label: 'Low',      weight: 1,  color: '#00d4ff' },
  info:     { label: 'Info',     weight: 0,  color: '#8da4c4' },
};

const STATUS_META = {
  completed:   { label: 'Completed',   color: '#00e5a0', bg: 'rgba(0, 229, 160, 0.10)',   border: 'rgba(0, 229, 160, 0.25)' },
  failed:      { label: 'Failed',      color: '#ff2d55', bg: 'rgba(255, 45, 85, 0.10)',    border: 'rgba(255, 45, 85, 0.25)' },
  running:     { label: 'Running',     color: '#00d4ff', bg: 'rgba(0, 212, 255, 0.10)',   border: 'rgba(0, 212, 255, 0.28)' },
  queued:      { label: 'Queued',      color: '#9bb7d6', bg: 'rgba(155, 183, 214, 0.10)', border: 'rgba(155, 183, 214, 0.25)' },
  success:     { label: 'Success',     color: '#00e5a0', bg: 'rgba(0, 229, 160, 0.10)',   border: 'rgba(0, 229, 160, 0.25)' },
  unavailable: { label: 'Unavailable', color: '#9bb7d6', bg: 'rgba(155, 183, 214, 0.10)', border: 'rgba(155, 183, 214, 0.25)' },
  timeout:     { label: 'Timeout',     color: '#ffb800', bg: 'rgba(255, 184, 0, 0.10)',   border: 'rgba(255, 184, 0, 0.25)' },
};

const SCANNER_DISPLAY_NAMES = {
  semgrep: 'Semgrep (SAST)',
  'osv-scanner': 'OSV-Scanner (SCA)',
  gitleaks: 'Gitleaks (Secrets)',
};

function getRiskColor(score, status) {
  if (status === 'failed') return '#ffb800';
  if (score === 0) return '#00e5a0';
  if (score <= 25) return '#00d4ff';
  if (score <= 50) return '#ffb800';
  if (score <= 75) return '#ff6b2b';
  return '#ff2d55';
}

function getRiskCategory(score, status) {
  if (status === 'failed') return 'Scan Failed';
  if (score === 0) return 'Clean';
  if (score <= 25) return 'Low Risk';
  if (score <= 50) return 'Moderate Risk';
  if (score <= 75) return 'High Risk';
  return 'Critical Risk';
}

function formatCompactDatetime(isoString) {
  if (!isoString) return null;
  try {
    return new Date(isoString).toLocaleString(undefined, {
      month: 'short',
      day: 'numeric',
      hour: 'numeric',
      minute: '2-digit',
    });
  } catch {
    return null;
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
    return remSecs > 0 ? `${mins}m ${remSecs}s` : `${mins}m`;
  } catch {
    return null;
  }
}

function StatusPill({ status, pulse = false }) {
  const meta = STATUS_META[status] || {
    label: status,
    color: '#9bb7d6',
    bg: 'rgba(255,255,255,0.05)',
    border: 'rgba(255,255,255,0.12)',
  };
  return (
    <Box
      sx={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 0.75,
        px: 1,
        py: 0.25,
        borderRadius: '4px',
        bgcolor: meta.bg,
        border: `1px solid ${meta.border}`,
      }}
    >
      <Box
        component="span"
        className={pulse ? 'sp-pulse' : undefined}
        sx={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          bgcolor: meta.color,
          flexShrink: 0,
        }}
      />
      <Typography
        variant="caption"
        sx={{
          fontSize: '0.6875rem',
          fontWeight: 500,
          color: meta.color,
          lineHeight: 1.2,
        }}
      >
        {meta.label}
      </Typography>
    </Box>
  );
}

// ── Animated SVG Risk Gauge ──────────────────────────────────────────────────

function RiskGauge({ score, color }) {
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const [animatedScore, setAnimatedScore] = useState(0);

  useEffect(() => {
    const raf = requestAnimationFrame(() => {
      setAnimatedScore(clamped);
    });
    return () => cancelAnimationFrame(raf);
  }, [clamped]);

  // Semi-circular arc (180 degrees)
  const radius = 56;
  const strokeWidth = 9;
  const cx = 70;
  const cy = 66;
  const circumference = Math.PI * radius;
  const offset = circumference - (animatedScore / 100) * circumference;

  return (
    <Box sx={{ position: 'relative', width: 140, height: 82, flexShrink: 0 }}>
      <svg width="140" height="82" viewBox="0 0 140 82" aria-hidden="true">
        {/* Track arc */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke="rgba(255, 255, 255, 0.08)"
          strokeWidth={strokeWidth}
          strokeLinecap="round"
        />
        {/* Animated value arc */}
        <path
          d={`M ${cx - radius} ${cy} A ${radius} ${radius} 0 0 1 ${cx + radius} ${cy}`}
          fill="none"
          stroke={color}
          strokeWidth={strokeWidth}
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={offset}
          style={{
            transition: 'stroke-dashoffset 750ms cubic-bezier(0.22, 1, 0.36, 1), stroke 250ms ease',
          }}
        />
      </svg>

      {/* Center score readout */}
      <Box
        sx={{
          position: 'absolute',
          left: 0,
          right: 0,
          bottom: 4,
          textAlign: 'center',
        }}
      >
        <Typography
          sx={{
            fontSize: '2.125rem',
            fontWeight: 600,
            color,
            lineHeight: 1,
            fontFamily: '"JetBrains Mono", monospace',
            fontVariantNumeric: 'tabular-nums',
          }}
        >
          {clamped}
        </Typography>
        <Typography
          variant="caption"
          sx={{
            color: 'text.secondary',
            fontFamily: '"JetBrains Mono", monospace',
            fontSize: '0.6875rem',
          }}
        >
          / 100
        </Typography>
      </Box>
    </Box>
  );
}

// ── Component ─────────────────────────────────────────────────────────────────

function ScanSummary({ scanId, onBack }) {
  const [summary, setSummary] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [diagnosticsOpen, setDiagnosticsOpen] = useState(false);

  const [exporting, setExporting] = useState(null);
  const [exportProgress, setExportProgress] = useState(null);
  const [exportError, setExportError] = useState(null);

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
      setError(null);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : 'Failed to load scan summary.';
      setError(msg);
    } finally {
      isFetchingSummaryRef.current = false;
      if (!silent) {
        setLoading(false);
      }
    }
  }, [scanId]);

  useEffect(() => {
    fetchSummary({ silent: false });
  }, [fetchSummary]);

  useEffect(() => {
    if (!summary) return;
    const isActive = summary.status === 'queued' || summary.status === 'running';
    if (!isActive) return;

    const interval = setInterval(() => {
      fetchSummary({ silent: true });
    }, 3000);

    return () => clearInterval(interval);
  }, [summary, fetchSummary]);

  // ── Export Handlers ───────────────────────────────────────────────────────

  const handleExportJson = async () => {
    if (!scanId || exporting !== null) return;
    setExporting('json');
    setExportError(null);
    setExportProgress('Fetching all findings...');

    try {
      const findings = await fetchAllScanFindings(scanId, {
        onProgress: (fetched, total) => {
          setExportProgress(`Fetching findings (${fetched}/${total || '?'})...`);
        },
      });

      setExportProgress('Building JSON report...');
      const jsonContent = buildJsonReport(summary, findings);
      const filename = `securepulse-scan-${summary.scan_id || scanId}.json`;
      downloadFile(jsonContent, filename, 'application/json');
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : (err?.message || 'Failed to export JSON report.');
      setExportError(msg);
    } finally {
      setExporting(null);
      setExportProgress(null);
    }
  };

  const handleExportCsv = async () => {
    if (!scanId || exporting !== null) return;
    setExporting('csv');
    setExportError(null);
    setExportProgress('Fetching all findings...');

    try {
      const findings = await fetchAllScanFindings(scanId, {
        onProgress: (fetched, total) => {
          setExportProgress(`Fetching findings (${fetched}/${total || '?'})...`);
        },
      });

      setExportProgress('Building CSV report...');
      const csvContent = buildCsvReport(summary, findings);
      const filename = `securepulse-scan-${summary.scan_id || scanId}.csv`;
      downloadFile(csvContent, filename, 'text/csv');
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : (err?.message || 'Failed to export CSV report.');
      setExportError(msg);
    } finally {
      setExporting(null);
      setExportProgress(null);
    }
  };

  // ── Render States ─────────────────────────────────────────────────────────

  if (loading) {
    return (
      <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', py: 10 }}>
        <CircularProgress size={30} sx={{ mb: 2 }} />
        <Typography variant="body2" color="text.secondary" sx={{ fontFamily: '"JetBrains Mono", monospace' }}>
          Loading scan telemetry...
        </Typography>
      </Box>
    );
  }

  if (error && !summary) {
    return (
      <Box sx={{ py: 4 }}>
        <Alert
          severity="error"
          action={
            <Button color="inherit" size="small" onClick={() => fetchSummary({ silent: false })}>
              Retry
            </Button>
          }
          sx={{ mb: 2 }}
        >
          {error}
        </Alert>
        {onBack && (
          <Button
            variant="outlined"
            size="small"
            onClick={onBack}
            startIcon={<ArrowBackIcon />}
          >
            Back to Scans
          </Button>
        )}
      </Box>
    );
  }

  if (!summary) return null;

  const {
    status,
    risk_score = 0,
    risk_explanation = '',
    score_capped = false,
    severity_breakdown = {},
    severity_contributions = {},
    unique_findings_count = 0,
    raw_findings_count = 0,
    deduplication_stats = {},
    started_at,
    completed_at,
    commit_sha,
    scanner_runs = [],
  } = summary;

  const isFailed = status === 'failed';
  const isActive = status === 'queued' || status === 'running';
  const riskColor = getRiskColor(risk_score, status);
  const riskCategory = getRiskCategory(risk_score, status);
  const finishedAtStr = formatCompactDatetime(completed_at);
  const startedAtStr = formatCompactDatetime(started_at);
  const duration = formatDuration(started_at, completed_at);
  const dedupRatio = typeof deduplication_stats.deduplication_ratio === 'number'
    ? (deduplication_stats.deduplication_ratio * 100).toFixed(1)
    : '0.0';
  const duplicatesRemoved = Math.max(0, raw_findings_count - unique_findings_count);
  const rawWeightedScore = Object.values(severity_contributions).reduce(
    (acc, val) => acc + (Number(val) || 0),
    0
  );
  const failedRunsCount = scanner_runs.filter((r) => r.status === 'failed').length;

  const metaParts = [];
  if (commit_sha) metaParts.push(`sha:${commit_sha.substring(0, 8)}`);
  if (finishedAtStr) {
    metaParts.push(`Finished: ${finishedAtStr}`);
  } else if (startedAtStr) {
    metaParts.push(`Started: ${startedAtStr}`);
  }
  if (duration) metaParts.push(`Duration: ${duration}`);

  const methodologyTooltipContent = (
    <Box sx={{ p: 0.5, maxWidth: 340 }}>
      <Typography variant="caption" sx={{ fontWeight: 600, display: 'block', mb: 0.5, color: 'text.primary' }}>
        Risk Score Methodology
      </Typography>
      <Typography variant="caption" sx={{ display: 'block', color: 'text.secondary', lineHeight: 1.45, mb: 0.75 }}>
        Deterministic severity-weighted sum of unique findings (Critical: 10, High: 7, Medium: 4, Low: 1, Info: 0), capped between 0 and 100.
      </Typography>
      {risk_explanation && (
        <Typography variant="caption" sx={{ display: 'block', color: 'primary.light', lineHeight: 1.45, borderTop: '1px solid rgba(255,255,255,0.08)', pt: 0.75 }}>
          {risk_explanation}
        </Typography>
      )}
    </Box>
  );

  return (
    <Box className="sp-fade-in">
      {/* ── Navigation & Command Header ── */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          mb: 2.5,
          flexWrap: 'wrap',
          gap: 2,
        }}
      >
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
          {onBack && (
            <Tooltip title="Back to scan history">
              <IconButton
                onClick={onBack}
                size="small"
                sx={{
                  border: '1px solid rgba(255,255,255,0.10)',
                  width: 34,
                  height: 34,
                }}
                aria-label="Back to scan history"
              >
                <ArrowBackIcon />
              </IconButton>
            </Tooltip>
          )}
          <Box>
            <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
              <Typography
                variant="h5"
                sx={{
                  fontWeight: 600,
                  letterSpacing: '-0.01em',
                  fontFamily: '"JetBrains Mono", monospace',
                }}
              >
                Scan #{summary.scan_id}
              </Typography>
              <StatusPill status={status} pulse={isActive} />
            </Box>
            {metaParts.length > 0 && (
              <Typography
                variant="caption"
                color="text.secondary"
                sx={{
                  display: 'block',
                  mt: 0.375,
                  fontFamily: '"JetBrains Mono", monospace',
                  fontSize: '0.75rem',
                }}
              >
                {metaParts.join(' · ')}
              </Typography>
            )}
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
                startIcon={exporting === 'json' ? undefined : <DownloadIcon />}
                sx={{ height: 32 }}
              >
                {exporting === 'json' ? (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <CircularProgress size={12} color="inherit" />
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
                startIcon={exporting === 'csv' ? undefined : <DownloadIcon />}
                sx={{ height: 32 }}
              >
                {exporting === 'csv' ? (
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 1 }}>
                    <CircularProgress size={12} color="inherit" />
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
                sx={{
                  border: '1px solid rgba(255,255,255,0.10)',
                  height: 32,
                  width: 32,
                }}
                aria-label="Refresh scan summary"
              >
                <RefreshIcon />
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </Box>

      {/* Alerts */}
      {exportError && (
        <Alert severity="error" sx={{ mb: 2 }} onClose={() => setExportError(null)}>
          {exportError}
        </Alert>
      )}

      {isActive && (
        <Alert
          severity="info"
          icon={<CircularProgress size={16} color="inherit" />}
          sx={{ mb: 2.5 }}
        >
          <strong>Scan in progress ({status}):</strong> Scanners are executing in the background. Risk metrics and findings will automatically update as scanner stages complete.
        </Alert>
      )}

      {isFailed && (
        <Alert severity="warning" sx={{ mb: 2.5 }}>
          <strong>Risk assessment unavailable:</strong> This scan failed or scanners were unavailable. Review the scanner diagnostics below for details.
        </Alert>
      )}

      {/* ── Top Summary Row: Risk Gauge + Consolidated Deduplication Summary ── */}
      <Grid container spacing={2} sx={{ mb: 2 }}>
        {/* Risk Score Card with Animated Gauge */}
        <Grid item xs={12} md={5}>
          <Box
            sx={{
              height: '100%',
              p: 2.5,
              bgcolor: 'background.raised',
              borderRadius: '8px',
              border: '1px solid',
              borderColor: isFailed ? 'rgba(255, 184, 0, 0.28)' : `${riskColor}35`,
              background: `linear-gradient(180deg, ${riskColor}0a 0%, transparent 65%), #0a1628`,
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
            }}
          >
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1 }}>
              <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                <Typography
                  variant="caption"
                  sx={{
                    color: 'text.secondary',
                    fontWeight: 500,
                    fontFamily: '"JetBrains Mono", monospace',
                    letterSpacing: '0.02em',
                  }}
                >
                  Risk Score
                </Typography>
                <Tooltip title={methodologyTooltipContent} arrow placement="top">
                  <IconButton
                    size="small"
                    aria-label="How risk score is calculated"
                    sx={{ p: 0.25, color: 'text.secondary', '&:hover': { color: 'primary.main' } }}
                  >
                    <InfoIcon />
                  </IconButton>
                </Tooltip>
              </Box>

              <Chip
                label={riskCategory}
                size="small"
                sx={{
                  fontWeight: 500,
                  fontSize: '0.6875rem',
                  bgcolor: `${riskColor}18`,
                  color: riskColor,
                  border: `1px solid ${riskColor}38`,
                }}
              />
            </Box>

            <Box sx={{ display: 'flex', alignItems: 'center', gap: 2.5, my: 0.75, flexWrap: { xs: 'wrap', sm: 'nowrap' } }}>
              <RiskGauge score={risk_score} color={riskColor} />

              <Box sx={{ minWidth: 0, flexGrow: 1 }}>
                {score_capped && (
                  <Typography
                    variant="caption"
                    sx={{
                      display: 'block',
                      color: 'text.secondary',
                      fontFamily: '"JetBrains Mono", monospace',
                      fontSize: '0.75rem',
                      mb: 0.5,
                    }}
                  >
                    {rawWeightedScore > risk_score
                      ? `Raw score: ${rawWeightedScore}, capped at 100`
                      : 'Score capped at 100'}
                  </Typography>
                )}
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', lineHeight: 1.45 }}>
                  {isFailed
                    ? 'Risk assessment unavailable because all scanners failed.'
                    : 'Severity-weighted sum across unique findings.'}
                </Typography>
              </Box>
            </Box>
          </Box>
        </Grid>

        {/* Consolidated Deduplication Summary Card */}
        <Grid item xs={12} md={7}>
          <Box
            sx={{
              height: '100%',
              p: 2.5,
              bgcolor: 'background.raised',
              borderRadius: '8px',
              border: '1px solid rgba(0, 212, 255, 0.14)',
              display: 'flex',
              flexDirection: 'column',
              justifyContent: 'space-between',
            }}
          >
            <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5, flexWrap: 'wrap', gap: 1 }}>
              <Typography
                variant="caption"
                sx={{
                  color: 'text.secondary',
                  fontWeight: 500,
                  fontFamily: '"JetBrains Mono", monospace',
                  letterSpacing: '0.02em',
                }}
              >
                Deduplication Summary
              </Typography>
              <Typography
                variant="caption"
                sx={{
                  color: 'primary.main',
                  fontFamily: '"JetBrains Mono", monospace',
                  fontWeight: 500,
                }}
              >
                {dedupRatio}% unique ratio
              </Typography>
            </Box>

            <Grid container spacing={2} sx={{ mb: 1.5 }}>
              <Grid item xs={4}>
                <Typography
                  sx={{
                    fontSize: { xs: '1.625rem', sm: '2rem' },
                    fontWeight: 600,
                    lineHeight: 1,
                    fontFamily: '"JetBrains Mono", monospace',
                    fontVariantNumeric: 'tabular-nums',
                    color: 'text.primary',
                  }}
                >
                  {unique_findings_count}
                </Typography>
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                  Unique findings
                </Typography>
              </Grid>

              <Grid item xs={4}>
                <Typography
                  sx={{
                    fontSize: { xs: '1.625rem', sm: '2rem' },
                    fontWeight: 600,
                    lineHeight: 1,
                    fontFamily: '"JetBrains Mono", monospace',
                    fontVariantNumeric: 'tabular-nums',
                    color: 'text.secondary',
                  }}
                >
                  {raw_findings_count}
                </Typography>
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                  Raw findings
                </Typography>
              </Grid>

              <Grid item xs={4}>
                <Typography
                  sx={{
                    fontSize: { xs: '1.625rem', sm: '2rem' },
                    fontWeight: 600,
                    lineHeight: 1,
                    fontFamily: '"JetBrains Mono", monospace',
                    fontVariantNumeric: 'tabular-nums',
                    color: duplicatesRemoved > 0 ? 'secondary.light' : 'text.secondary',
                  }}
                >
                  {duplicatesRemoved}
                </Typography>
                <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                  Duplicates removed
                </Typography>
              </Grid>
            </Grid>

            <Divider sx={{ my: 1 }} />

            <Typography variant="caption" color="text.secondary" sx={{ display: 'block', lineHeight: 1.45 }}>
              Fingerprint normalization groups matching findings across Semgrep, OSV-Scanner, and Gitleaks ({unique_findings_count} / {raw_findings_count}).
            </Typography>
          </Box>
        </Grid>
      </Grid>

      {/* ── Compact Severity Breakdown Strip ── */}
      <Grid container spacing={1.25} sx={{ mb: 2.5 }}>
        {Object.entries(SEVERITY_CONFIG).map(([sevKey, config]) => {
          const count = severity_breakdown[sevKey] || 0;
          const points = severity_contributions[sevKey] || 0;
          const active = count > 0;
          return (
            <Grid item xs={6} sm={4} md={2.4} key={sevKey}>
              <Box
                sx={{
                  px: 1.75,
                  py: 1.25,
                  borderRadius: '6px',
                  border: '1px solid',
                  borderColor: active ? `${config.color}35` : 'rgba(255, 255, 255, 0.07)',
                  borderTop: active ? `2px solid ${config.color}` : '1px solid rgba(255, 255, 255, 0.07)',
                  bgcolor: 'background.raised',
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 1,
                }}
              >
                <Box>
                  <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mb: 0.25 }}>
                    <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: config.color }} />
                    <Typography variant="caption" sx={{ fontWeight: 500, color: 'text.secondary' }}>
                      {config.label}
                    </Typography>
                  </Box>
                  <Typography
                    variant="caption"
                    color="text.disabled"
                    sx={{ fontFamily: '"JetBrains Mono", monospace', fontSize: '0.6875rem' }}
                  >
                    {points} pts ({config.weight} ea)
                  </Typography>
                </Box>

                <Typography
                  sx={{
                    fontSize: '1.375rem',
                    fontWeight: 600,
                    fontFamily: '"JetBrains Mono", monospace',
                    fontVariantNumeric: 'tabular-nums',
                    color: active ? 'text.primary' : 'text.disabled',
                  }}
                >
                  {count}
                </Typography>
              </Box>
            </Grid>
          );
        })}
      </Grid>

      {/* ── Findings Table (Prioritized High on Page) ── */}
      <FindingsTable scanId={summary.scan_id || scanId} scanStatus={status} />

      {/* ── Collapsible Scanner Diagnostics ── */}
      <Box
        sx={{
          mt: 2.5,
          bgcolor: 'background.raised',
          borderRadius: '8px',
          border: '1px solid rgba(255, 255, 255, 0.07)',
          overflow: 'hidden',
        }}
      >
        <Box
          component="button"
          type="button"
          onClick={() => setDiagnosticsOpen((prev) => !prev)}
          aria-expanded={diagnosticsOpen}
          sx={{
            width: '100%',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            px: 2.5,
            py: 1.5,
            bgcolor: 'transparent',
            border: 'none',
            cursor: 'pointer',
            color: 'text.primary',
            textAlign: 'left',
            '&:hover': { bgcolor: 'rgba(0, 212, 255, 0.03)' },
          }}
        >
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              View Scanner Diagnostics
            </Typography>
            <Typography
              variant="caption"
              color="text.secondary"
              sx={{ fontFamily: '"JetBrains Mono", monospace', fontSize: '0.6875rem' }}
            >
              {scanner_runs.length} scanner{scanner_runs.length !== 1 ? 's' : ''}
              {failedRunsCount > 0 ? ` · ${failedRunsCount} failed` : ' · all operational'}
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, color: 'text.secondary' }}>
            <Typography variant="caption" sx={{ fontFamily: '"JetBrains Mono", monospace', fontSize: '0.6875rem' }}>
              {diagnosticsOpen ? 'Hide' : 'Show'}
            </Typography>
            <ChevronIcon open={diagnosticsOpen} />
          </Box>
        </Box>

        <Collapse in={diagnosticsOpen} timeout="auto" unmountOnExit>
          <Box sx={{ px: 2.5, pb: 2.5, pt: 1, borderTop: '1px solid rgba(255, 255, 255, 0.06)' }}>
            {scanner_runs.length === 0 ? (
              <Typography variant="body2" color="text.secondary">
                No individual scanner execution details recorded for this scan.
              </Typography>
            ) : (
              <Grid container spacing={2}>
                {scanner_runs.map((run) => {
                  const displayName = SCANNER_DISPLAY_NAMES[run.scanner_name] || run.scanner_name;
                  const uniqueContribution = deduplication_stats.scanner_unique_contributions?.[run.scanner_name] ?? 0;
                  const rawCount = deduplication_stats.scanner_raw_counts?.[run.scanner_name] ?? run.findings_count;
                  const isRunFailed = run.status === 'failed';
                  const isRunActive = (run.status === 'running' || run.status === 'queued') && isActive;

                  return (
                    <Grid item xs={12} md={4} key={run.id || run.scanner_name}>
                      <Box
                        sx={{
                          p: 2,
                          height: '100%',
                          borderRadius: '6px',
                          bgcolor: 'background.paper',
                          border: '1px solid',
                          borderColor: isRunFailed ? 'rgba(255, 45, 85, 0.28)' : 'rgba(255, 255, 255, 0.06)',
                          display: 'flex',
                          flexDirection: 'column',
                        }}
                      >
                        <Box sx={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', mb: 1.5, gap: 1 }}>
                          <Typography variant="subtitle2" sx={{ fontWeight: 600, fontSize: '0.8125rem' }}>
                            {displayName}
                          </Typography>
                          <StatusPill status={run.status} pulse={isRunActive} />
                        </Box>

                        <Stack spacing={0.75} sx={{ mt: 0.5, flexGrow: 1 }}>
                          <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                            <Typography variant="caption" color="text.secondary">
                              Execution Time
                            </Typography>
                            <Typography variant="caption" sx={{ fontWeight: 500, fontFamily: '"JetBrains Mono", monospace' }}>
                              {typeof run.execution_time_seconds === 'number'
                                ? `${run.execution_time_seconds.toFixed(2)}s`
                                : '0.00s'}
                            </Typography>
                          </Box>

                          <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                            <Typography variant="caption" color="text.secondary">
                              Raw Findings
                            </Typography>
                            <Typography variant="caption" sx={{ fontWeight: 500, fontFamily: '"JetBrains Mono", monospace' }}>
                              {rawCount}
                            </Typography>
                          </Box>

                          <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                            <Typography variant="caption" color="text.secondary">
                              Unique Contribution
                            </Typography>
                            <Typography variant="caption" sx={{ fontWeight: 500, color: 'primary.main', fontFamily: '"JetBrains Mono", monospace' }}>
                              {uniqueContribution}
                            </Typography>
                          </Box>

                          {run.version && (
                            <Box sx={{ display: 'flex', justifyContent: 'space-between' }}>
                              <Typography variant="caption" color="text.secondary">
                                Version
                              </Typography>
                              <Typography variant="caption" sx={{ fontFamily: '"JetBrains Mono", monospace', fontSize: '0.6875rem', color: 'text.secondary' }}>
                                {run.version}
                              </Typography>
                            </Box>
                          )}
                        </Stack>

                        {/* Bounded Scrollable Terminal Viewport for Diagnostics */}
                        {run.sanitized_error && (
                          <Box
                            sx={{
                              mt: 1.75,
                              p: 1.25,
                              borderRadius: '6px',
                              bgcolor: '#000814',
                              border: '1px solid rgba(255, 45, 85, 0.28)',
                              maxHeight: 140,
                              overflowY: 'auto',
                            }}
                          >
                            <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, mb: 0.5 }}>
                              <Box sx={{ width: 5, height: 5, borderRadius: '50%', bgcolor: '#ff2d55' }} />
                              <Typography variant="caption" sx={{ color: '#ff6b80', fontWeight: 600, fontSize: '0.6875rem', fontFamily: '"JetBrains Mono", monospace' }}>
                                Diagnostic Output
                              </Typography>
                            </Box>
                            <Typography
                              component="pre"
                              variant="caption"
                              sx={{
                                m: 0,
                                fontFamily: '"JetBrains Mono", monospace',
                                fontSize: '0.6875rem',
                                lineHeight: 1.45,
                                color: '#fda4af',
                                whiteSpace: 'pre-wrap',
                                wordBreak: 'break-word',
                              }}
                            >
                              {run.sanitized_error}
                            </Typography>
                          </Box>
                        )}
                      </Box>
                    </Grid>
                  );
                })}
              </Grid>
            )}
          </Box>
        </Collapse>
      </Box>
    </Box>
  );
}

export default ScanSummary;
