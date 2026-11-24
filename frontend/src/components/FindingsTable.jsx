import React, { useEffect, useState, useCallback, useRef, useMemo } from 'react';
import {
  Box,
  Typography,
  Button,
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
  TextField,
  InputAdornment,
  Tooltip,
  Link,
  Stack,
} from '@mui/material';
import { getScanFindings, ApiError } from '../api/client';

// ── Icons ────────────────────────────────────────────────────────────────────

function ChevronDownIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

function ChevronUpIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="18 15 12 9 6 15" />
    </svg>
  );
}

function SearchIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <circle cx="11" cy="11" r="8" />
      <line x1="21" y1="21" x2="16.65" y2="16.65" />
    </svg>
  );
}

function CopyIcon() {
  return (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <rect x="9" y="9" width="13" height="13" rx="2" ry="2" />
      <path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1" />
    </svg>
  );
}

function CheckIcon() {
  return (
    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="#00e5a0" strokeWidth="2.25" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="20 6 9 17 4 12" />
    </svg>
  );
}

// ── Inline Copy Button ───────────────────────────────────────────────────────

function CopyValueButton({ value, label }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async (e) => {
    e.stopPropagation();
    if (!value) return;
    try {
      await navigator.clipboard.writeText(String(value));
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <Tooltip title={copied ? 'Copied' : `Copy ${label}`}>
      <IconButton
        size="small"
        onClick={handleCopy}
        aria-label={`Copy ${label}`}
        sx={{
          p: 0.375,
          color: copied ? '#00e5a0' : 'text.secondary',
          opacity: copied ? 1 : 0.7,
          flexShrink: 0,
          '&:hover': { opacity: 1, color: 'primary.main', bgcolor: 'rgba(0, 212, 255, 0.08)' },
        }}
      >
        {copied ? <CheckIcon /> : <CopyIcon />}
      </IconButton>
    </Tooltip>
  );
}

// ── Constants & Helpers ──────────────────────────────────────────────────────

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
  critical: { label: 'Critical', color: '#ff2d55' },
  high:     { label: 'High',     color: '#ff6b2b' },
  medium:   { label: 'Medium',   color: '#ffb800' },
  low:      { label: 'Low',      color: '#00d4ff' },
  info:     { label: 'Info',     color: '#8da4c4' },
  unknown:  { label: 'Unknown',  color: '#8da4c4' },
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

// ── Collapsible Finding Row ──────────────────────────────────────────────────

function FindingRow({ finding }) {
  const [open, setOpen] = useState(false);

  const sevMeta = SEVERITY_CONFIG[finding.severity] || {
    label: finding.severity || 'Unknown',
    color: '#8da4c4',
  };
  const scannerLabel = SCANNER_NAMES[finding.scanner_name] || finding.scanner_name || 'Scanner';
  const locationStr = formatLocation(finding.file_path, finding.start_line, finding.end_line);

  return (
    <React.Fragment>
      <TableRow
        hover
        onClick={() => setOpen(!open)}
        sx={{
          cursor: 'pointer',
          '& > *': { borderBottom: open ? 'none' : '1px solid rgba(255, 255, 255, 0.06)' },
          bgcolor: open ? 'rgba(0, 212, 255, 0.04)' : 'inherit',
          transition: 'background-color 0.1s ease',
        }}
      >
        <TableCell sx={{ width: 40, px: 1, py: 1.25, verticalAlign: 'top' }}>
          <IconButton
            size="small"
            aria-label={open ? 'Collapse finding details' : 'Expand finding details'}
            onClick={(e) => {
              e.stopPropagation();
              setOpen(!open);
            }}
            sx={{
              color: open ? 'primary.main' : 'text.secondary',
              p: 0.5,
              '&:hover': { color: 'text.primary' },
            }}
          >
            {open ? <ChevronUpIcon /> : <ChevronDownIcon />}
          </IconButton>
        </TableCell>

        <TableCell sx={{ py: 1.25, width: 108, verticalAlign: 'top' }}>
          <Box
            sx={{
              display: 'inline-flex',
              alignItems: 'center',
              gap: 0.75,
              px: 1,
              py: 0.25,
              borderRadius: '4px',
              bgcolor: `${sevMeta.color}16`,
              border: `1px solid ${sevMeta.color}38`,
            }}
          >
            <Box sx={{ width: 5, height: 5, borderRadius: '50%', bgcolor: sevMeta.color }} />
            <Typography
              variant="caption"
              sx={{
                fontSize: '0.6875rem',
                fontWeight: 500,
                color: sevMeta.color,
                lineHeight: 1.2,
              }}
            >
              {sevMeta.label}
            </Typography>
          </Box>
        </TableCell>

        <TableCell sx={{ py: 1.25, width: 112, whiteSpace: 'nowrap', verticalAlign: 'top' }}>
          <Typography variant="body2" sx={{ fontWeight: 500, fontSize: '0.8125rem' }}>
            {scannerLabel}
          </Typography>
        </TableCell>

        {/* Rule ID — wraps cleanly with inline copy action */}
        <TableCell sx={{ py: 1.25, minWidth: 160, maxWidth: 240, verticalAlign: 'top' }}>
          <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 0.5 }}>
            <Typography
              variant="body2"
              sx={{
                fontFamily: '"JetBrains Mono", monospace',
                fontSize: '0.75rem',
                fontWeight: 500,
                color: 'text.primary',
                overflowWrap: 'anywhere',
                wordBreak: 'break-word',
                lineHeight: 1.45,
                flexGrow: 1,
              }}
            >
              {finding.rule_id}
            </Typography>
            <CopyValueButton value={finding.rule_id} label="Rule ID" />
          </Box>
        </TableCell>

        {/* Message — wraps up to 2 lines instead of hiding behind 1-line ellipsis */}
        <TableCell sx={{ py: 1.25, minWidth: 220, maxWidth: 380, verticalAlign: 'top' }}>
          <Typography
            variant="body2"
            sx={{
              fontSize: '0.8125rem',
              color: 'text.primary',
              lineHeight: 1.45,
              display: '-webkit-box',
              WebkitLineClamp: 2,
              WebkitBoxOrient: 'vertical',
              overflow: 'hidden',
              overflowWrap: 'anywhere',
            }}
            title={finding.message}
          >
            {finding.message}
          </Typography>
        </TableCell>

        {/* Location — left-aligned monospace with inline copy action */}
        <TableCell sx={{ py: 1.25, minWidth: 160, maxWidth: 240, textAlign: 'left', verticalAlign: 'top' }}>
          <Box sx={{ display: 'flex', alignItems: 'flex-start', gap: 0.5 }}>
            <Typography
              variant="caption"
              sx={{
                fontFamily: '"JetBrains Mono", monospace',
                fontSize: '0.75rem',
                color: 'text.secondary',
                fontVariantNumeric: 'tabular-nums',
                overflowWrap: 'anywhere',
                wordBreak: 'break-all',
                lineHeight: 1.45,
                flexGrow: 1,
                textAlign: 'left',
              }}
            >
              {locationStr}
            </Typography>
            {locationStr !== '—' && <CopyValueButton value={locationStr} label="location" />}
          </Box>
        </TableCell>
      </TableRow>

      {/* Expanded Details Row */}
      <TableRow sx={{ bgcolor: '#060f22' }}>
        <TableCell colSpan={6} sx={{ py: 0, px: 2, borderBottom: '1px solid rgba(0, 212, 255, 0.12)' }}>
          <Collapse in={open} timeout="auto" unmountOnExit>
            <Box
              sx={{
                py: 2.5,
                px: 1,
                position: { xs: 'sticky', md: 'static' },
                left: 0,
                maxWidth: { xs: 'calc(100vw - 88px)', md: '100%' },
                boxSizing: 'border-box',
              }}
            >
              <Grid container spacing={2}>
                <Grid item xs={12}>
                  <Typography
                    variant="subtitle2"
                    sx={{
                      fontWeight: 600,
                      mb: 0.75,
                      fontSize: '0.875rem',
                      overflowWrap: 'anywhere',
                      wordBreak: 'break-word',
                    }}
                  >
                    {finding.message}
                  </Typography>

                  {finding.description && finding.description !== finding.message && (
                    <Typography
                      variant="body2"
                      color="text.secondary"
                      sx={{
                        mb: 1.75,
                        whiteSpace: 'pre-wrap',
                        lineHeight: 1.55,
                        overflowWrap: 'anywhere',
                        wordBreak: 'break-word',
                      }}
                    >
                      {finding.description}
                    </Typography>
                  )}

                  {/* Metadata Strip */}
                  <Box
                    sx={{
                      display: 'flex',
                      gap: { xs: 1.5, sm: 2.5 },
                      flexWrap: 'wrap',
                      alignItems: 'center',
                      p: 1.25,
                      borderRadius: '6px',
                      bgcolor: 'rgba(0, 0, 0, 0.25)',
                      border: '1px solid rgba(255, 255, 255, 0.06)',
                      my: 1.25,
                    }}
                  >
                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap', minWidth: 0 }}>
                      <Typography variant="caption" color="text.secondary">
                        Rule ID
                      </Typography>
                      <Typography
                        variant="caption"
                        sx={{
                          fontFamily: '"JetBrains Mono", monospace',
                          fontWeight: 500,
                          color: 'primary.light',
                          overflowWrap: 'anywhere',
                          wordBreak: 'break-all',
                        }}
                      >
                        {finding.rule_id}
                      </Typography>
                      <CopyValueButton value={finding.rule_id} label="Rule ID" />
                    </Box>

                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                      <Typography variant="caption" color="text.secondary">
                        Scanner
                      </Typography>
                      <Typography variant="caption" sx={{ fontWeight: 500, color: 'text.primary' }}>
                        {scannerLabel}
                      </Typography>
                    </Box>

                    <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75, flexWrap: 'wrap', minWidth: 0 }}>
                      <Typography variant="caption" color="text.secondary">
                        Location
                      </Typography>
                      <Typography
                        variant="caption"
                        sx={{
                          fontFamily: '"JetBrains Mono", monospace',
                          color: 'text.primary',
                          overflowWrap: 'anywhere',
                          wordBreak: 'break-all',
                        }}
                      >
                        {locationStr}
                      </Typography>
                      {locationStr !== '—' && <CopyValueButton value={locationStr} label="location" />}
                    </Box>

                    {finding.confidence && (
                      <Box sx={{ display: 'flex', alignItems: 'center', gap: 0.75 }}>
                        <Typography variant="caption" color="text.secondary">
                          Confidence
                        </Typography>
                        <Typography variant="caption" sx={{ fontWeight: 500, color: 'text.primary' }}>
                          {finding.confidence}
                        </Typography>
                      </Box>
                    )}
                  </Box>

                  {/* CWE tags */}
                  {finding.cwe && Array.isArray(finding.cwe) && finding.cwe.length > 0 && (
                    <Box sx={{ display: 'flex', gap: 0.75, flexWrap: 'wrap', alignItems: 'center', my: 1.25 }}>
                      <Typography variant="caption" color="text.secondary">
                        CWE
                      </Typography>
                      {finding.cwe.map((cweId, idx) => (
                        <Chip
                          key={idx}
                          label={cweId}
                          size="small"
                          variant="outlined"
                          sx={{
                            height: 'auto',
                            minHeight: 20,
                            maxWidth: '100%',
                            py: 0.25,
                            '& .MuiChip-label': { whiteSpace: 'normal', overflowWrap: 'anywhere' },
                            fontSize: '0.6875rem',
                            fontFamily: '"JetBrains Mono", monospace',
                            borderColor: 'rgba(157, 78, 221, 0.35)',
                            color: '#c77dff',
                            bgcolor: 'rgba(157, 78, 221, 0.08)',
                          }}
                        />
                      ))}
                    </Box>
                  )}

                  {/* Fingerprint */}
                  {finding.fingerprint && (
                    <Box sx={{ mt: 1 }}>
                      <Typography variant="caption" color="text.secondary" sx={{ display: 'block' }}>
                        Fingerprint:{' '}
                        <Typography
                          component="span"
                          variant="caption"
                          sx={{
                            fontFamily: '"JetBrains Mono", monospace',
                            color: 'text.primary',
                            fontSize: '0.6875rem',
                            wordBreak: 'break-all',
                          }}
                        >
                          {finding.fingerprint}
                        </Typography>
                      </Typography>
                    </Box>
                  )}
                </Grid>

                {/* Code Snippet — Terminal Viewport */}
                {finding.code_snippet && (
                  <Grid item xs={12}>
                    <Box
                      sx={{
                        borderRadius: '6px',
                        border: '1px solid rgba(0, 212, 255, 0.14)',
                        bgcolor: '#000814',
                        overflow: 'hidden',
                      }}
                    >
                      <Box
                        sx={{
                          px: 1.5,
                          py: 0.75,
                          borderBottom: '1px solid rgba(255, 255, 255, 0.06)',
                          bgcolor: 'rgba(0, 212, 255, 0.04)',
                          display: 'flex',
                          alignItems: 'center',
                          justifyContent: 'space-between',
                        }}
                      >
                        <Typography
                          variant="caption"
                          sx={{
                            fontFamily: '"JetBrains Mono", monospace',
                            fontSize: '0.6875rem',
                            color: 'text.secondary',
                          }}
                        >
                          Code Snippet · {locationStr}
                        </Typography>
                      </Box>
                      <Box
                        component="pre"
                        sx={{
                          p: 1.5,
                          fontFamily: '"JetBrains Mono", monospace',
                          fontSize: '0.75rem',
                          lineHeight: 1.5,
                          overflowX: 'auto',
                          maxHeight: 220,
                          whiteSpace: 'pre-wrap',
                          wordBreak: 'break-word',
                          m: 0,
                          color: 'text.primary',
                        }}
                      >
                        {finding.code_snippet}
                      </Box>
                    </Box>
                  </Grid>
                )}

                {/* External References */}
                {finding.references && Array.isArray(finding.references) && finding.references.length > 0 && (
                  <Grid item xs={12}>
                    <Typography variant="caption" sx={{ fontWeight: 600, color: 'text.secondary', display: 'block', mb: 0.5 }}>
                      References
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
                            sx={{
                              color: 'primary.main',
                              wordBreak: 'break-all',
                              display: 'inline-block',
                              fontSize: '0.75rem',
                              fontFamily: '"JetBrains Mono", monospace',
                            }}
                          >
                            {ref}
                          </Link>
                        ) : (
                          <Typography key={idx} variant="caption" color="text.secondary" sx={{ wordBreak: 'break-all', fontSize: '0.75rem' }}>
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

// ── Main FindingsTable Component ─────────────────────────────────────────────

function FindingsTable({ scanId, scanStatus = 'completed' }) {
  const [findings, setFindings] = useState([]);
  const [loading, setLoading] = useState(true);
  const [loadingMore, setLoadingMore] = useState(false);
  const [error, setError] = useState(null);
  const [severity, setSeverity] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [hasMore, setHasMore] = useState(false);
  const [offset, setOffset] = useState(0);

  const isFetchingRef = useRef(false);

  useEffect(() => {
    setFindings([]);
    setOffset(0);
    setHasMore(false);
    setError(null);
  }, [scanId]);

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

  const filteredFindings = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return findings;
    return findings.filter((f) => {
      const ruleId = (f.rule_id || '').toLowerCase();
      const msg = (f.message || '').toLowerCase();
      const filePath = (f.file_path || '').toLowerCase();
      const scanner = (f.scanner_name || '').toLowerCase();
      const cweList = Array.isArray(f.cwe) ? f.cwe.join(' ').toLowerCase() : '';
      return (
        ruleId.includes(q) ||
        msg.includes(q) ||
        filePath.includes(q) ||
        scanner.includes(q) ||
        cweList.includes(q)
      );
    });
  }, [findings, searchQuery]);

  return (
    <Box
      sx={{
        p: 2.5,
        bgcolor: 'background.raised',
        borderRadius: '8px',
        border: '1px solid rgba(255, 255, 255, 0.07)',
      }}
    >
      {/* Header & Search/Filter Controls */}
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
          <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
            Scan Findings
          </Typography>
          <Typography variant="caption" color="text.secondary">
            Click any row to inspect full context, code snippet, and references
          </Typography>
        </Box>

        <Box sx={{ display: 'flex', gap: 1.25, flexWrap: 'wrap', alignItems: 'center', width: { xs: '100%', sm: 'auto' } }}>
          <TextField
            size="small"
            placeholder="Search CVE, rule ID, or file..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            aria-label="Search findings"
            sx={{ minWidth: { xs: '100%', sm: 230 }, flexGrow: { xs: 1, sm: 0 } }}
            InputProps={{
              startAdornment: (
                <InputAdornment position="start" sx={{ color: 'text.secondary' }}>
                  <SearchIcon />
                </InputAdornment>
              ),
              endAdornment: searchQuery ? (
                <InputAdornment position="end">
                  <Button
                    size="small"
                    onClick={() => setSearchQuery('')}
                    sx={{ minWidth: 'auto', px: 0.5, py: 0, fontSize: '0.75rem', color: 'text.secondary' }}
                  >
                    Clear
                  </Button>
                </InputAdornment>
              ) : null,
            }}
          />

          <FormControl size="small" sx={{ minWidth: { xs: '100%', sm: 165 } }}>
            <InputLabel id="findings-severity-filter-label" sx={{ fontSize: '0.8125rem' }}>Severity Filter</InputLabel>
            <Select
              labelId="findings-severity-filter-label"
              value={severity}
              label="Severity Filter"
              onChange={(e) => setSeverity(e.target.value)}
              sx={{ fontSize: '0.8125rem' }}
            >
              {SEVERITY_OPTIONS.map((opt) => (
                <MenuItem key={opt.value} value={opt.value} sx={{ fontSize: '0.8125rem' }}>
                  {opt.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>
        </Box>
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
          <CircularProgress size={26} sx={{ mb: 1.5 }} />
          <Typography variant="body2" color="text.secondary" sx={{ fontFamily: '"JetBrains Mono", monospace' }}>
            Loading findings...
          </Typography>
        </Box>
      )}

      {/* In-Progress State */}
      {!loading && (scanStatus === 'queued' || scanStatus === 'running') && (
        <Box sx={{ textAlign: 'center', py: 5 }}>
          <CircularProgress size={24} sx={{ mb: 1.5 }} />
          <Typography variant="body2" color="text.secondary">
            Scan is currently {scanStatus}. Findings will appear here automatically once scanning completes.
          </Typography>
        </Box>
      )}

      {/* Empty State */}
      {!loading && filteredFindings.length === 0 && !error && scanStatus !== 'queued' && scanStatus !== 'running' && (
        <Box sx={{ textAlign: 'center', py: 5 }}>
          <Typography variant="body2" color="text.secondary">
            {scanStatus === 'failed'
              ? 'No findings are available because the scan failed. Review the scanner diagnostics below for failure reasons.'
              : searchQuery.trim()
              ? `No loaded findings match "${searchQuery.trim()}".`
              : severity
              ? `No ${severity} findings detected in this scan.`
              : 'No security findings were detected in this scan.'}
          </Typography>
          {(severity || searchQuery.trim()) && (
            <Button
              size="small"
              variant="outlined"
              onClick={() => { setSeverity(''); setSearchQuery(''); }}
              sx={{ mt: 1.5 }}
            >
              Clear filters
            </Button>
          )}
        </Box>
      )}

      {/* Findings Table */}
      {!loading && filteredFindings.length > 0 && (
        <React.Fragment>
          <TableContainer
            sx={{
              border: '1px solid rgba(0, 212, 255, 0.12)',
              borderRadius: '6px',
              bgcolor: 'background.paper',
            }}
          >
            <Table size="small" aria-label="scan findings table">
              <TableHead>
                <TableRow>
                  <TableCell sx={{ width: 40, px: 1 }} />
                  <TableCell>Severity</TableCell>
                  <TableCell>Scanner</TableCell>
                  <TableCell>Rule ID</TableCell>
                  <TableCell>Message</TableCell>
                  <TableCell sx={{ textAlign: 'left' }}>Location</TableCell>
                </TableRow>
              </TableHead>
              <TableBody>
                {filteredFindings.map((finding) => (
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
            <Typography
              variant="caption"
              color="text.secondary"
              sx={{ fontFamily: '"JetBrains Mono", monospace', fontVariantNumeric: 'tabular-nums' }}
            >
              Showing {filteredFindings.length}
              {searchQuery.trim() ? ` of ${findings.length} loaded` : ''} finding{filteredFindings.length !== 1 ? 's' : ''}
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
                {loadingMore ? <CircularProgress size={14} color="inherit" /> : 'Load More'}
              </Button>
            )}
          </Box>
        </React.Fragment>
      )}
    </Box>
  );
}

export default FindingsTable;
