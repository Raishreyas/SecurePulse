import React, { useEffect, useState, useCallback, useRef } from 'react';
import {
  Box,
  Typography,
  Button,
  CircularProgress,
  Alert,
  Tooltip,
  IconButton,
  MenuItem,
  Select,
  FormControl,
  InputLabel,
  Collapse,
} from '@mui/material';
import { getRepositories, listScans, triggerScan, ApiError } from '../api/client';
import ScanSummary from './ScanSummary';

// ── Constants ────────────────────────────────────────────────────────────────

const SCAN_STATUSES = [
  { value: '', label: 'All Statuses' },
  { value: 'queued', label: 'Queued' },
  { value: 'running', label: 'Running' },
  { value: 'completed', label: 'Completed' },
  { value: 'failed', label: 'Failed' },
];

const STATUS_META = {
  queued:    { label: 'Queued',    color: '#7a9cc0', bg: 'rgba(122, 156, 192, 0.10)', border: 'rgba(122, 156, 192, 0.25)' },
  running:   { label: 'Running',   color: '#00d4ff', bg: 'rgba(0, 212, 255, 0.10)',   border: 'rgba(0, 212, 255, 0.28)' },
  completed: { label: 'Completed', color: '#00e5a0', bg: 'rgba(0, 229, 160, 0.10)',   border: 'rgba(0, 229, 160, 0.25)' },
  partial:   { label: 'Partial',   color: '#ffb800', bg: 'rgba(255, 184, 0, 0.10)',   border: 'rgba(255, 184, 0, 0.28)' },
  failed:    { label: 'Failed',    color: '#ff2d55', bg: 'rgba(255, 45, 85, 0.10)',    border: 'rgba(255, 45, 85, 0.25)' },
};

// ── Helpers & Icons ──────────────────────────────────────────────────────────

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

function summarizeScannerError(rawError) {
  if (!rawError) return '';
  const lower = rawError.toLowerCase();
  if (lower.includes('too much memory') || lower.includes('max-memory') || lower.includes('pthread_create')) {
    return 'Partial Scanner Failure: Memory or thread limit exceeded';
  }
  if (lower.includes('timed out') || lower.includes('timeout')) {
    return 'Partial Scanner Failure: Scanner execution timed out';
  }
  const toolMatch = rawError.match(/partial scanner failure:\s*([a-z0-9_-]+)/i);
  if (toolMatch) {
    return `Partial Scanner Failure: ${toolMatch[1]} reported an error`;
  }
  return 'Scanner Error: Review diagnostic logs for details';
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

function PlayIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <polygon points="5 3 19 12 5 21 5 3" />
    </svg>
  );
}

function ArrowRightIcon() {
  return (
    <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <line x1="5" y1="12" x2="19" y2="12" />
      <polyline points="12 5 19 12 12 19" />
    </svg>
  );
}

function WarningIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
      <path d="M10.29 3.86L1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z" />
      <line x1="12" y1="9" x2="12" y2="13" />
      <line x1="12" y1="17" x2="12.01" y2="17" />
    </svg>
  );
}

function ChevronIcon({ open }) {
  return (
    <svg
      width="12"
      height="12"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
      strokeLinecap="round"
      strokeLinejoin="round"
      style={{ transform: open ? 'rotate(180deg)' : 'rotate(0deg)', transition: 'transform 0.15s ease' }}
    >
      <polyline points="6 9 12 15 18 9" />
    </svg>
  );
}

// ── Scan Row Card ─────────────────────────────────────────────────────────────

function ScanCard({ scan, repoLabel, onSelect }) {
  const [logsOpen, setLogsOpen] = useState(false);

  const hasError = Boolean(scan.sanitized_error);
  const effectiveStatus = scan.status === 'completed' && hasError ? 'partial' : scan.status;
  const statusMeta = STATUS_META[effectiveStatus] || {
    label: scan.status,
    color: '#7a9cc0',
    bg: 'rgba(255,255,255,0.05)',
    border: 'rgba(255,255,255,0.12)',
  };

  const isScanActive = scan.status === 'queued' || scan.status === 'running';
  const finishedAt = formatCompactDatetime(scan.completed_at);
  const startedAt = formatCompactDatetime(scan.started_at);
  const queuedAt = formatCompactDatetime(scan.created_at);
  const duration = formatDuration(scan.started_at, scan.completed_at);
  const findingsCount = scan.findings_count ?? 0;
  const errorSummary = hasError ? summarizeScannerError(scan.sanitized_error) : '';

  let timestampLine = null;
  if (finishedAt) {
    timestampLine = duration
      ? `Finished: ${finishedAt} (Duration: ${duration})`
      : `Finished: ${finishedAt}`;
  } else if (startedAt) {
    timestampLine = `Started: ${startedAt}`;
  } else if (queuedAt) {
    timestampLine = `Queued: ${queuedAt}`;
  }

  return (
    <Box
      onClick={() => onSelect && onSelect(scan.id)}
      role="button"
      tabIndex={0}
      onKeyDown={(e) => {
        if ((e.key === 'Enter' || e.key === ' ') && onSelect) {
          e.preventDefault();
          onSelect(scan.id);
        }
      }}
      sx={{
        px: 2.5,
        py: 2,
        bgcolor: 'background.raised',
        border: '1px solid',
        borderColor: isScanActive
          ? 'rgba(0, 212, 255, 0.24)'
          : effectiveStatus === 'partial'
          ? 'rgba(255, 184, 0, 0.18)'
          : 'rgba(255, 255, 255, 0.07)',
        borderRadius: '8px',
        cursor: 'pointer',
        transition: 'border-color 0.15s ease, background-color 0.15s ease',
        '&:hover': {
          borderColor: 'rgba(0, 212, 255, 0.35)',
          bgcolor: 'rgba(0, 212, 255, 0.03)',
        },
        '&:focus-visible': {
          outline: '2px solid #00d4ff',
          outlineOffset: '2px',
        },
      }}
    >
      <Box
        sx={{
          display: 'flex',
          alignItems: { xs: 'flex-start', sm: 'center' },
          justifyContent: 'space-between',
          gap: { xs: 2, sm: 4 },
          flexWrap: { xs: 'wrap', sm: 'nowrap' },
        }}
      >
        {/* Left: identity, scannable timestamp, and concise error state */}
        <Box sx={{ minWidth: 0, flex: { xs: '1 1 100%', sm: '1 1 0%' }, maxWidth: { sm: 760 } }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap', mb: 0.5 }}>
            <Typography
              variant="subtitle2"
              sx={{
                fontWeight: 600,
                fontFamily: '"JetBrains Mono", monospace',
                fontSize: '0.875rem',
                color: 'text.primary',
                fontVariantNumeric: 'tabular-nums',
              }}
            >
              Scan #{scan.id}
            </Typography>

            {/* Status badge */}
            <Box
              sx={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 0.75,
                px: 1,
                py: 0.25,
                borderRadius: '4px',
                bgcolor: statusMeta.bg,
                border: `1px solid ${statusMeta.border}`,
              }}
            >
              <Box
                component="span"
                className={isScanActive ? 'sp-pulse' : undefined}
                sx={{
                  width: 6,
                  height: 6,
                  borderRadius: '50%',
                  bgcolor: statusMeta.color,
                  flexShrink: 0,
                }}
              />
              <Typography
                variant="caption"
                sx={{
                  fontSize: '0.6875rem',
                  fontWeight: 500,
                  color: statusMeta.color,
                  lineHeight: 1.2,
                }}
              >
                {statusMeta.label}
              </Typography>
            </Box>

            {repoLabel && (
              <Typography
                variant="caption"
                sx={{
                  fontFamily: '"JetBrains Mono", monospace',
                  fontSize: '0.75rem',
                  color: 'text.secondary',
                }}
              >
                {repoLabel}
              </Typography>
            )}
          </Box>

          {timestampLine && (
            <Typography
              variant="caption"
              color="text.secondary"
              sx={{
                display: 'block',
                fontFamily: '"JetBrains Mono", monospace',
                fontSize: '0.6875rem',
              }}
            >
              {timestampLine}
            </Typography>
          )}

          {hasError && (
            <Box sx={{ mt: 1, display: 'flex', alignItems: 'center', gap: 1.25, flexWrap: 'wrap' }}>
              <Box
                sx={{
                  display: 'inline-flex',
                  alignItems: 'center',
                  gap: 0.75,
                  color: scan.status === 'failed' ? '#ff6b80' : '#ffb800',
                }}
              >
                <WarningIcon />
                <Typography
                  variant="caption"
                  sx={{
                    fontFamily: '"JetBrains Mono", monospace',
                    fontSize: '0.75rem',
                    fontWeight: 500,
                    color: 'inherit',
                    lineHeight: 1.4,
                  }}
                >
                  {errorSummary}
                </Typography>
              </Box>

              <Button
                size="small"
                variant="text"
                endIcon={<ChevronIcon open={logsOpen} />}
                onClick={(e) => {
                  e.stopPropagation();
                  setLogsOpen((prev) => !prev);
                }}
                sx={{
                  py: 0,
                  px: 0.75,
                  minWidth: 'auto',
                  fontSize: '0.6875rem',
                  fontFamily: '"JetBrains Mono", monospace',
                  color: 'text.secondary',
                  '&:hover': { color: 'primary.main', bgcolor: 'rgba(0, 212, 255, 0.06)' },
                }}
              >
                {logsOpen ? 'Hide Logs' : 'View Logs'}
              </Button>
            </Box>
          )}
        </Box>

        {/* Right: findings metric badge & View Summary action */}
        <Box
          sx={{
            flexShrink: 0,
            display: 'flex',
            alignItems: 'center',
            gap: 1.5,
          }}
        >
          <Box
            sx={{
              display: 'inline-flex',
              alignItems: 'baseline',
              gap: 0.75,
              px: 1.5,
              py: 0.625,
              borderRadius: '6px',
              bgcolor: 'rgba(255, 255, 255, 0.03)',
              border: '1px solid rgba(255, 255, 255, 0.07)',
            }}
          >
            <Typography
              component="span"
              sx={{
                fontSize: '1rem',
                fontWeight: 600,
                lineHeight: 1,
                fontFamily: '"JetBrains Mono", monospace',
                fontVariantNumeric: 'tabular-nums',
                color: findingsCount > 0 ? 'text.primary' : 'text.disabled',
              }}
            >
              {findingsCount}
            </Typography>
            <Typography
              component="span"
              variant="caption"
              color="text.secondary"
              sx={{ fontSize: '0.75rem', fontWeight: 400 }}
            >
              findings
            </Typography>
          </Box>

          <Button
            size="small"
            variant="outlined"
            endIcon={<ArrowRightIcon />}
            onClick={(e) => {
              e.stopPropagation();
              onSelect && onSelect(scan.id);
            }}
            sx={{
              fontSize: '0.75rem',
              py: 0.625,
              px: 1.5,
              minWidth: 'auto',
              borderColor: 'rgba(0, 212, 255, 0.22)',
              whiteSpace: 'nowrap',
            }}
          >
            View Summary
          </Button>
        </Box>
      </Box>

      {/* Expandable Diagnostic Log Panel */}
      {hasError && (
        <Collapse in={logsOpen} timeout="auto" unmountOnExit>
          <Box
            onClick={(e) => e.stopPropagation()}
            sx={{
              mt: 1.75,
              p: 1.5,
              borderRadius: '6px',
              bgcolor: '#000814',
              border: '1px solid rgba(255, 184, 0, 0.22)',
              maxHeight: 160,
              overflowY: 'auto',
              cursor: 'text',
            }}
          >
            <Typography
              component="pre"
              variant="caption"
              sx={{
                m: 0,
                fontFamily: '"JetBrains Mono", monospace',
                fontSize: '0.6875rem',
                lineHeight: 1.55,
                color: '#fda4af',
                whiteSpace: 'pre-wrap',
                wordBreak: 'break-word',
              }}
            >
              {scan.sanitized_error}
            </Typography>
          </Box>
        </Collapse>
      )}
    </Box>
  );
}

// ── Trigger Scan Panel ────────────────────────────────────────────────────────

function TriggerScanPanel({ repositories, onScanTriggered }) {
  const [selectedRepoId, setSelectedRepoId] = useState('');
  const [triggering, setTriggering] = useState(false);
  const [triggerMsg, setTriggerMsg] = useState(null);
  const msgTimerRef = useRef(null);

  useEffect(() => {
    return () => {
      if (msgTimerRef.current) clearTimeout(msgTimerRef.current);
    };
  }, []);

  const showMessage = useCallback((type, text) => {
    setTriggerMsg({ type, text });
    if (msgTimerRef.current) clearTimeout(msgTimerRef.current);
    msgTimerRef.current = setTimeout(() => setTriggerMsg(null), 7000);
  }, []);

  const handleTrigger = async () => {
    if (!selectedRepoId || triggering) return;
    setTriggering(true);
    setTriggerMsg(null);
    try {
      const scan = await triggerScan(Number(selectedRepoId));
      showMessage(
        'success',
        `Scan #${scan.id} created for repository ${selectedRepoId}. Status: ${scan.status}.`
      );
      onScanTriggered();
    } catch (err) {
      const msg = err instanceof ApiError
        ? err.message
        : 'Failed to trigger scan. Please try again.';
      showMessage('error', msg);
    } finally {
      setTriggering(false);
    }
  };

  return (
    <Box
      sx={{
        mb: 2.5,
        px: 2.5,
        py: 1.75,
        bgcolor: 'background.raised',
        border: '1px solid rgba(0, 212, 255, 0.14)',
        borderRadius: '8px',
      }}
    >
      <Box
        sx={{
          display: 'flex',
          alignItems: { xs: 'stretch', md: 'center' },
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Typography variant="subtitle2" sx={{ fontWeight: 600, color: 'text.primary', flexShrink: 0 }}>
          Trigger a New Scan
        </Typography>

        <Box
          sx={{
            display: 'flex',
            gap: 1.5,
            flexWrap: 'wrap',
            alignItems: 'center',
            flexGrow: { xs: 1, md: 0 },
          }}
        >
          <FormControl size="small" sx={{ minWidth: { xs: '100%', sm: 260 }, flexGrow: { xs: 1, sm: 0 } }} disabled={triggering}>
            <InputLabel id="trigger-repo-label">Select Repository</InputLabel>
            <Select
              labelId="trigger-repo-label"
              value={selectedRepoId}
              label="Select Repository"
              onChange={(e) => setSelectedRepoId(e.target.value)}
            >
              {repositories.map((repo) => (
                <MenuItem key={repo.id} value={repo.id}>
                  {repo.owner}/{repo.name}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          <Button
            variant="contained"
            size="small"
            onClick={handleTrigger}
            disabled={!selectedRepoId || triggering}
            startIcon={!triggering ? <PlayIcon /> : undefined}
            sx={{ minWidth: 132, height: 38 }}
          >
            {triggering ? <CircularProgress size={16} color="inherit" /> : 'Start Scan'}
          </Button>

          <Typography
            variant="caption"
            sx={{
              fontFamily: '"JetBrains Mono", monospace',
              fontSize: '0.6875rem',
              color: 'text.secondary',
              whiteSpace: 'nowrap',
            }}
          >
            Semgrep · OSV-Scanner · Gitleaks
          </Typography>
        </Box>
      </Box>

      {repositories.length === 0 && (
        <Typography variant="caption" color="text.secondary" sx={{ mt: 1, display: 'block' }}>
          No repositories registered. Add a repository in the Repositories tab first.
        </Typography>
      )}

      {triggerMsg && (
        <Alert
          severity={triggerMsg.type}
          sx={{ mt: 1.5 }}
          onClose={() => {
            if (msgTimerRef.current) clearTimeout(msgTimerRef.current);
            setTriggerMsg(null);
          }}
        >
          {triggerMsg.text}
        </Alert>
      )}
    </Box>
  );
}

// ── Main ScanHistory View ─────────────────────────────────────────────────────

function ScanHistory() {
  const [repos, setRepos] = useState([]);
  const [repoMap, setRepoMap] = useState({});
  const [reposLoading, setReposLoading] = useState(false);
  const [reposError, setReposError] = useState(null);

  const [scans, setScans] = useState([]);
  const [scansLoading, setScansLoading] = useState(false);
  const [scansError, setScansError] = useState(null);

  // Filters
  const [filterRepoId, setFilterRepoId] = useState('');
  const [filterStatus, setFilterStatus] = useState('');

  // Selected scan for summary view
  const [selectedScanId, setSelectedScanId] = useState(null);

  // In-flight guard
  const isFetchingScansRef = useRef(false);

  const hasActiveScans = scans.some((s) => s.status === 'queued' || s.status === 'running');

  const fetchRepos = useCallback(async () => {
    setReposLoading(true);
    setReposError(null);
    try {
      const data = await getRepositories();
      const list = Array.isArray(data) ? data : [];
      setRepos(list);
      const map = {};
      list.forEach((r) => { map[r.id] = r; });
      setRepoMap(map);
    } catch (err) {
      setReposError(err.message || 'Failed to load repositories.');
      setRepos([]);
      setRepoMap({});
    } finally {
      setReposLoading(false);
    }
  }, []);

  const fetchScans = useCallback(async ({ silent = false } = {}) => {
    if (isFetchingScansRef.current) return;
    isFetchingScansRef.current = true;
    if (!silent) {
      setScansLoading(true);
      setScansError(null);
    }
    try {
      const params = {};
      if (filterRepoId) params.repositoryId = Number(filterRepoId);
      if (filterStatus) params.status = filterStatus;
      const data = await listScans(params);
      setScans(Array.isArray(data) ? data : []);
    } catch (err) {
      if (!silent) {
        setScansError(err.message || 'Failed to load scan history.');
        setScans([]);
      }
    } finally {
      isFetchingScansRef.current = false;
      if (!silent) {
        setScansLoading(false);
      }
    }
  }, [filterRepoId, filterStatus]);

  useEffect(() => {
    fetchRepos();
  }, [fetchRepos]);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  useEffect(() => {
    if (!hasActiveScans || selectedScanId) return;
    const intervalId = setInterval(() => {
      fetchScans({ silent: true });
    }, 3000);
    return () => clearInterval(intervalId);
  }, [hasActiveScans, selectedScanId, fetchScans]);

  const handleRefresh = () => {
    fetchRepos();
    fetchScans({ silent: false });
  };

  const repoLabel = (scan) => {
    const r = repoMap[scan.repository_id];
    return r ? `${r.owner}/${r.name}` : `Repo #${scan.repository_id}`;
  };

  const isLoading = reposLoading || scansLoading;

  if (selectedScanId) {
    return (
      <Box sx={{ maxWidth: 1280, mx: 'auto' }}>
        <ScanSummary
          scanId={selectedScanId}
          onBack={() => setSelectedScanId(null)}
        />
      </Box>
    );
  }

  return (
    <Box className="sp-fade-in" sx={{ maxWidth: 1280, mx: 'auto' }}>
      {/* Header row */}
      <Box sx={{ mb: 2.5 }}>
        <Typography variant="h5" sx={{ fontWeight: 600, letterSpacing: '-0.01em', mb: 0.25 }}>
          Scans &amp; History
        </Typography>
        {!isLoading && scans.length > 0 && (
          <Typography
            variant="caption"
            color="text.secondary"
            sx={{ fontFamily: '"JetBrains Mono", monospace' }}
          >
            {scans.length} scan{scans.length !== 1 ? 's' : ''}
            {hasActiveScans ? ' · live polling active' : ''}
          </Typography>
        )}
      </Box>

      {/* Trigger panel */}
      {!reposError && (
        <TriggerScanPanel repositories={repos} onScanTriggered={fetchScans} />
      )}

      {/* Errors */}
      {reposError && (
        <Alert
          severity="error"
          sx={{ mb: 2 }}
          action={
            <Button color="inherit" size="small" onClick={fetchRepos}>
              Retry
            </Button>
          }
        >
          Could not load repositories: {reposError}
        </Alert>
      )}

      {scansError && (
        <Alert
          severity="error"
          sx={{ mb: 2 }}
          action={
            <Button color="inherit" size="small" onClick={fetchScans}>
              Retry
            </Button>
          }
        >
          {scansError}
        </Alert>
      )}

      {/* Dedicated Toolbar attached to Scan List */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 1.5,
          flexWrap: 'wrap',
          px: 2,
          py: 1.25,
          mb: 1.5,
          bgcolor: 'background.paper',
          border: '1px solid rgba(255, 255, 255, 0.07)',
          borderRadius: '8px',
        }}
      >
        <Typography
          variant="caption"
          color="text.secondary"
          sx={{ fontFamily: '"JetBrains Mono", monospace', fontWeight: 500 }}
        >
          Scan History ({scans.length})
        </Typography>

        <Box sx={{ display: 'flex', gap: 1.25, flexWrap: 'wrap', alignItems: 'center', ml: 'auto' }}>
          <FormControl size="small" sx={{ minWidth: { xs: 140, sm: 190 } }}>
            <InputLabel id="filter-repo-label">Repository</InputLabel>
            <Select
              labelId="filter-repo-label"
              value={filterRepoId}
              label="Repository"
              onChange={(e) => setFilterRepoId(e.target.value)}
            >
              <MenuItem value="">All Repositories</MenuItem>
              {repos.map((repo) => (
                <MenuItem key={repo.id} value={repo.id}>
                  {repo.owner}/{repo.name}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          <FormControl size="small" sx={{ minWidth: { xs: 120, sm: 150 } }}>
            <InputLabel id="filter-status-label">Status</InputLabel>
            <Select
              labelId="filter-status-label"
              value={filterStatus}
              label="Status"
              onChange={(e) => setFilterStatus(e.target.value)}
            >
              {SCAN_STATUSES.map((s) => (
                <MenuItem key={s.value} value={s.value}>
                  {s.label}
                </MenuItem>
              ))}
            </Select>
          </FormControl>

          {(filterRepoId || filterStatus) && (
            <Button
              size="small"
              color="inherit"
              variant="outlined"
              onClick={() => { setFilterRepoId(''); setFilterStatus(''); }}
              sx={{ height: 36 }}
            >
              Clear
            </Button>
          )}

          <Tooltip title="Refresh scans">
            <span>
              <IconButton
                onClick={handleRefresh}
                disabled={isLoading}
                size="small"
                aria-label="Refresh scans"
                sx={{ border: '1px solid rgba(255,255,255,0.08)', width: 36, height: 36 }}
              >
                {isLoading ? (
                  <CircularProgress size={14} color="inherit" />
                ) : (
                  <RefreshIcon />
                )}
              </IconButton>
            </span>
          </Tooltip>
        </Box>
      </Box>

      {/* Loading state */}
      {scansLoading && scans.length === 0 && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
          <CircularProgress size={28} />
        </Box>
      )}

      {/* Empty state */}
      {!scansLoading && !scansError && scans.length === 0 && (
        <Box
          sx={{
            textAlign: 'center',
            py: 8,
            px: 4,
            bgcolor: 'background.raised',
            border: '1px solid rgba(255,255,255,0.06)',
            borderRadius: '10px',
          }}
        >
          <Typography variant="body2" color="text.secondary">
            {filterRepoId || filterStatus
              ? 'No scans match the selected filters.'
              : 'No scans have been run yet. Trigger a scan above to get started.'}
          </Typography>
          {(filterRepoId || filterStatus) && (
            <Button
              size="small"
              variant="outlined"
              sx={{ mt: 2 }}
              onClick={() => { setFilterRepoId(''); setFilterStatus(''); }}
            >
              Clear filters
            </Button>
          )}
        </Box>
      )}

      {/* Scan list */}
      {scans.length > 0 && (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.25 }}>
          {scans.map((scan) => (
            <ScanCard
              key={scan.id}
              scan={scan}
              repoLabel={repoLabel(scan)}
              onSelect={setSelectedScanId}
            />
          ))}
        </Box>
      )}
    </Box>
  );
}

export default ScanHistory;
