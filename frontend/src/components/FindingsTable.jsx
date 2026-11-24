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
  IconButton,
  Grid,
  Table,
  TableBody,
  TableCell,
  TableContainer,
  TableHead,
  TableRow,
  Collapse,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Link,
  Stack,
  Divider,
} from '@mui/material';
import { getScanFindings, ApiError } from '../api/client';

// ── Icons (Inline SVG) ────────────────────────────────────────────────────────

function ChevronDownIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
      <path d="M7.41 8.59L12 13.17l4.59-4.58L18 10l-6 6-6-6 1.41-1.41z" />
    </svg>
  );
}

function ChevronUpIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor">
      <path d="M7.41 15.41L12 10.83l4.59 4.58L18 14l-6-6-6 6z" />
    </svg>
  );
}

// ── Constants & Helpers ───────────────────────────────────────────────────────

const PAGE_SIZE = 25;

const SEVERITY_OPTIONS = [
  { value: '', label: 'All Severities' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
  { value: 'unknown', label: 'Unknown' },
];

const SEVERITY_CONFIG = {
  critical: { label: 'Critical', color: '#ef4444' },
  high:     { label: 'High',     color: '#f97316' },
  medium:   { label: 'Medium',   color: '#f59e0b' },
  low:      { label: 'Low',      color: '#06b6d4' },
  info:     { label: 'Info',     color: '#94a3b8' },
  unknown:  { label: 'Unknown',  color: '#64748b' },
};

const SCANNER_NAMES = {
  semgrep: 'Semgrep',
  'osv-scanner': 'OSV-Scanner',
  gitleaks: 'Gitleaks',
};

function isValidHttpUrl(string) {
  try {
    const url = new URL(string);
    return url.protocol === 'http:' || url.protocol === 'https:';
  } catch {
    return false;
  }
}

function formatLocation(filePath, startLine, endLine) {
  if (!filePath) return '—';
  if (startLine == null) return filePath;
  if (endLine != null && endLine !== startLine) {
    return `${filePath}:${startLine}-${endLine}`;
  }
  return `${filePath}:${startLine}`;
}

// ── Collapsible Finding Row ───────────────────────────────────────────────────

function FindingRow({ finding }) {
  const [open, setOpen] = useState(false);

  const sevMeta = SEVERITY_CONFIG[finding.severity] || { label: finding.severity || 'Unknown', color: '#64748b' };
  const scannerLabel = SCANNER_NAMES[finding.scanner_name] || finding.scanner_name || 'Scanner';
  const locationStr = formatLocation(finding.file_path, finding.start_line, finding.end_line);

  return (
    <React.Fragment>
      <TableRow
        hover
        onClick={() => setOpen(!open)}
        sx={{
          cursor: 'pointer',
          '& > *': { borderBottom: open ? 'none' : '1px solid rgba(255, 255, 255, 0.08)' },
          bgcolor: open ? 'rgba(255, 255, 255, 0.02)' : 'inherit',
        }}
      >
        <TableCell sx={{ width: 44, px: 1, py: 1 }}>
          <IconButton
            size="small"
            aria-label={open ? 'Collapse finding details' : 'Expand finding details'}
            onClick={(e) => {
              e.stopPropagation();
              setOpen(!open);
            }}
          >
            {open ? <ChevronUpIcon /> : <ChevronDownIcon />}
          </IconButton>
        </TableCell>

        <TableCell sx={{ py: 1.25, width: 100 }}>
          <Chip
            label={sevMeta.label}
            size="small"
            sx={{
              fontWeight: 700,
              fontSize: 11,
              height: 22,
              bgcolor: `${sevMeta.color}22`,
              color: sevMeta.color,
              border: `1px solid ${sevMeta.color}55`,
            }}
          />
        </TableCell>

        <TableCell sx={{ py: 1.25, width: 110, whiteSpace: 'nowrap' }}>
          <Typography variant="body2" sx={{ fontWeight: 500 }}>
            {scannerLabel}
          </Typography>
        </TableCell>

        <TableCell sx={{ py: 1.25, maxWidth: 180 }}>
          <Typography
            variant="body2"
            sx={{
              fontFamily: 'monospace',
              fontSize: '0.8rem',
              fontWeight: 600,
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
            title={finding.rule_id}
          >
            {finding.rule_id}
          </Typography>
        </TableCell>

        <TableCell sx={{ py: 1.25, maxWidth: 300 }}>
          <Typography
            variant="body2"
            sx={{
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
            }}
            title={finding.message}
          >
            {finding.message}
          </Typography>
        </TableCell>

        <TableCell sx={{ py: 1.25, maxWidth: 220 }}>
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{
              fontFamily: 'monospace',
              overflow: 'hidden',
              textOverflow: 'ellipsis',
              whiteSpace: 'nowrap',
              display: 'block',
            }}
            title={locationStr}
          >
            {locationStr}
          </Typography>
        </TableCell>
      </TableRow>

      {/* Expanded Details Row */}
      <TableRow sx={{ bgcolor: 'rgba(255, 255, 255, 0.02)' }}>
        <TableCell colSpan={6} sx={{ py: 0, px: 2, borderBottom: '1px solid rgba(255, 255, 255, 0.08)' }}>
          <Collapse in={open} timeout="auto" unmountOnExit>
            <Box sx={{ py: 2, px: 1 }}>
              <Grid container spacing={2}>
                {/* Finding Details */}
                <Grid item xs={12}>
                  <Typography variant="subtitle2" sx={{ fontWeight: 600, mb: 0.5 }}>
                    {finding.message}
                  </Typography>

                  {finding.description && finding.description !== finding.message && (
                    <Typography variant="body2" color="text.secondary" sx={{ mb: 1, whiteSpace: 'pre-wrap' }}>
                      {finding.description}
                    </Typography>
                  )}

                  <Box sx={{ display: 'flex', gap: 2, flexWrap: 'wrap', my: 1 }}>
                    <Typography variant="caption" color="text.secondary">
                      Rule ID:{' '}
                      <Typography component="span" variant="caption" sx={{ fontFamily: 'monospace', fontWeight: 600 }}>
                        {finding.rule_id}
                      </Typography>
                    </Typography>

                    <Typography variant="caption" color="text.secondary">
                      Scanner:{' '}
                      <Typography component="span" variant="caption" sx={{ fontWeight: 600 }}>
                        {scannerLabel}
                      </Typography>
                    </Typography>

                    <Typography variant="caption" color="text.secondary">
                      Location:{' '}
                      <Typography component="span" variant="caption" sx={{ fontFamily: 'monospace' }}>
                        {locationStr}
                      </Typography>
                    </Typography>

                    {finding.confidence && (
                      <Typography variant="caption" color="text.secondary">
                        Confidence:{' '}
                        <Typography component="span" variant="caption" sx={{ fontWeight: 600 }}>
                          {finding.confidence}
                        </Typography>
                      </Typography>
                    )}
                  </Box>

                  {/* CWE tags */}
                  {finding.cwe && Array.isArray(finding.cwe) && finding.cwe.length > 0 && (
                    <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap', alignItems: 'center', my: 1 }}>
                      <Typography variant="caption" color="text.secondary">
                        CWE:
                      </Typography>
                      {finding.cwe.map((cweId, idx) => (
                        <Chip
                          key={idx}
                          label={cweId}
                          size="small"
                          variant="outlined"
                          sx={{ height: 20, fontSize: 11 }}
                        />
                      ))}
                    </Box>
                  )}

                  {/* Fingerprint */}
                  {finding.fingerprint && (
                    <Typography variant="caption" color="text.secondary" sx={{ display: 'block', mt: 0.5 }}>
                      Fingerprint:{' '}
                      <Typography component="span" variant="caption" sx={{ fontFamily: 'monospace', color: 'text.primary' }}>
                        {finding.fingerprint}
                      </Typography>
                    </Typography>
                  )}
                </Grid>

                {/* Code Snippet */}
                {finding.code_snippet && (
                  <Grid item xs={12}>
                    <Typography variant="caption" sx={{ fontWeight: 600, color: 'text.secondary', display: 'block', mb: 0.5 }}>
                      Code Snippet:
                    </Typography>
                    <Box
                      component="pre"
                      sx={{
                        p: 1.5,
                        borderRadius: 1,
                        bgcolor: 'background.default',
                        border: 1,
                        borderColor: 'divider',
                        fontFamily: 'monospace',
                        fontSize: '0.8rem',
                        overflowX: 'auto',
                        whiteSpace: 'pre-wrap',
                        wordBreak: 'break-word',
                        m: 0,
                        color: 'text.primary',
                      }}
                    >
                      {finding.code_snippet}
                    </Box>
                  </Grid>
                )}

                {/* External References */}
                {finding.references && Array.isArray(finding.references) && finding.references.length > 0 && (
                  <Grid item xs={12}>
                    <Typography variant="caption" sx={{ fontWeight: 600, color: 'text.secondary', display: 'block', mb: 0.5 }}>
                      References:
                    </Typography>
                    <Stack spacing={0.5}>
                      {finding.references.map((ref, idx) => {
                        if (typeof ref !== 'string') return null;
                        const valid = isValidHttpUrl(ref);
                        return valid ? (
                          <Link
                            key={idx}
                            href={ref}
                            target="_blank"
                            rel="noopener noreferrer"
                            variant="caption"
                            underline="hover"
                            sx={{ wordBreak: 'break-all', display: 'inline-block' }}
                          >
                            {ref}
                          </Link>
                        ) : (
                          <Typography key={idx} variant="caption" color="text.secondary" sx={{ wordBreak: 'break-all' }}>
                            {ref}
                          </Typography>
                        );
                      })}
                    </Stack>
                  </Grid>
                )}
              </Grid>
            </Box>
          </Collapse>
        </TableCell>
      </TableRow>
    </React.Fragment>
  );
}

// ── Main FindingsTable Component ──────────────────────────────────────────────

function FindingsTable({ scanId, scanStatus = 'completed' }) {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState(null);
  const [severity, setSeverity] = useState('');
  const [hasMore, setHasMore] = useState(false);
  const [offset, setOffset] = useState(0);

  // In-flight guard to prevent overlapping finding requests
  const isFetchingRef = useRef(false);

  // Reset pagination and findings when scanId changes to prevent stale data
  useEffect(() => {
    setFindings([]);
    setOffset(0);
    setHasMore(false);
    setError(null);
  }, [scanId]);

  // Fetch initial page when scanId, severity filter, or scanStatus changes
  const fetchInitialFindings = useCallback(async () => {
    if (!scanId) return;
    if (scanStatus === 'queued' || scanStatus === 'running') {
      setFindings([]);
      setLoading(false);
      return;
    }
    if (isFetchingRef.current) return;
    isFetchingRef.current = true;
    setLoading(true);
    setError(null);
    try {
      const data = await getScanFindings(scanId, {
        severity: severity || null,
        limit: PAGE_SIZE,
        offset: 0,
      });
      const list = Array.isArray(data) ? data : [];
      setFindings(list);
      setOffset(list.length);
      setHasMore(list.length === PAGE_SIZE);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : 'Failed to load findings.';
      setError(msg);
      setFindings([]);
      setHasMore(false);
    } finally {
      isFetchingRef.current = false;
      setLoading(false);
    }
  }, [scanId, severity, scanStatus]);

  useEffect(() => {
    fetchInitialFindings();
  }, [fetchInitialFindings]);

  // Handle Load More
  const handleLoadMore = async () => {
    if (loadingMore || !hasMore || !scanId || isFetchingRef.current) return;
    isFetchingRef.current = true;
    setLoadingMore(true);
    try {
      const data = await getScanFindings(scanId, {
        severity: severity || null,
        limit: PAGE_SIZE,
        offset: offset,
      });
      const list = Array.isArray(data) ? data : [];
      setFindings((prev) => [...prev, ...list]);
      setOffset((prev) => prev + list.length);
      setHasMore(list.length === PAGE_SIZE);
    } catch (err) {
      const msg = err instanceof ApiError ? err.message : 'Failed to load more findings.';
      setError(msg);
    } finally {
      isFetchingRef.current = false;
      setLoadingMore(false);
    }
  };

  return (
    <Card sx={{ mt: 3 }}>
      <CardContent sx={{ pb: 2 }}>
        {/* Header & Filter Controls */}
        <Box
          sx={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            mb: 2,
            flexWrap: 'wrap',
            gap: 2,
          }}
        >
          <Box>
            <Typography variant="subtitle1" sx={{ fontWeight: 600 }}>
              Scan Findings
            </Typography>
            <Typography variant="caption" color="text.secondary">
              Inspect line-by-line normalized scanner findings and code locations.
            </Typography>
          </Box>

          <FormControl size="small" sx={{ minWidth: 170 }}>
            <InputLabel id="findings-severity-filter-label">Severity Filter</InputLabel>
            <Select
              labelId="findings-severity-filter-label"
              value={severity}
              label="Severity Filter"
              onChange={(e) => setSeverity(e.target.value)}
            >
              {SEVERITY_OPTIONS.map((opt) => (
                <MenuItem key={opt.value} value={opt.value}>
                  {opt.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
        </Box>

        {/* Error State */}
        {error && (
          <Alert
            severity="error"
            sx={{ mb: 2 }}
            action={
              <Button color="inherit" size="small" onClick={fetchInitialFindings}>
                Retry
              </Button>
            }
          >
            {error}
          </Alert>
        )}

        {/* Initial Loading State */}
        {loading && (
          <Box sx={{ display: 'flex', flexDirection: 'column', alignItems: 'center', py: 6 }}>
            <CircularProgress size={32} sx={{ mb: 1.5 }} />
            <Typography variant="body2" color="text.secondary">
              Loading findings...
            </Typography>
          </Box>
        )}

        {/* In-Progress State */}
        {!loading && (scanStatus === 'queued' || scanStatus === 'running') && (
          <Box sx={{ textAlign: 'center', py: 5 }}>
            <CircularProgress size={28} sx={{ mb: 1.5 }} />
            <Typography variant="body2" color="text.secondary">
              Scan is currently {scanStatus}. Findings will appear here automatically once scanning completes.
            </Typography>
          </Box>
        )}

        {/* Empty State */}
        {!loading && findings.length === 0 && !error && scanStatus !== 'queued' && scanStatus !== 'running' && (
          <Box sx={{ textAlign: 'center', py: 5 }}>
            <Typography variant="body2" color="text.secondary">
              {scanStatus === 'failed'
                ? 'No findings are available because the scan failed. Review the scanner execution details above for failure reasons.'
                : severity
                ? `No ${severity} findings detected in this scan.`
                : 'No security findings were detected in this scan.'}
            </Typography>
            {severity && (
              <Button
                size="small"
                variant="outlined"
                onClick={() => setSeverity('')}
                sx={{ mt: 1.5 }}
              >
                Clear severity filter
              </Button>
            )}
          </Box>
        )}

        {/* Findings Table */}
        {!loading && findings.length > 0 && (
          <React.Fragment>
            <TableContainer sx={{ border: 1, borderColor: 'divider', borderRadius: 1 }}>
              <Table size="small" aria-label="scan findings table">
                <TableHead sx={{ bgcolor: 'rgba(255, 255, 255, 0.04)' }}>
                  <TableRow>
                    <TableCell sx={{ width: 44, px: 1 }} />
                    <TableCell sx={{ fontWeight: 600 }}>Severity</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>Scanner</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>Rule ID</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>Message</TableCell>
                    <TableCell sx={{ fontWeight: 600 }}>Location</TableCell>
                  </TableRow>
                </TableHead>
                <TableBody>
                  {findings.map((finding) => (
                    <FindingRow key={finding.id} finding={finding} />
                  ))}
                </TableBody>
              </Table>
            </TableContainer>

            {/* Pagination / Load More Bar */}
            <Box
              sx={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                mt: 2,
                flexWrap: 'wrap',
                gap: 1,
              }}
            >
              <Typography variant="caption" color="text.secondary">
                Showing {findings.length} finding{findings.length !== 1 ? 's' : ''}
                {severity ? ` (${severity})` : ''}
              </Typography>

              {hasMore && (
                <Button
                  variant="outlined"
                  size="small"
                  onClick={handleLoadMore}
                  disabled={loadingMore}
                  sx={{ minWidth: 120 }}
                >
                  {loadingMore ? <CircularProgress size={16} color="inherit" /> : 'Load More'}
                </Button>
              )}
            </Box>
          </React.Fragment>
        )}
      </CardContent>
    </Card>
  );
}

export default FindingsTable;
