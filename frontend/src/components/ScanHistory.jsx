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
  MenuItem,
  Select,
  FormControl,
  InputLabel,
  Stack,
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

const STATUS_CHIP = {
  queued:    { label: 'Queued',    color: 'default' },
  running:   { label: 'Running',   color: 'info' },
  completed: { label: 'Completed', color: 'success' },
  failed:    { label: 'Failed',    color: 'error' },
};

// ── Helpers ──────────────────────────────────────────────────────────────────

function formatDatetime(isoString) {
  if (!isoString) return null;
  try {
    return new Date(isoString).toLocaleString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
      hour: '2-digit',
      minute: '2-digit',
    });
  } catch {
    return null;
  }
}

function RefreshIcon() {
  return (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
      <path d="M17.65 6.35A7.958 7.958 0 0 0 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08A5.99 5.99 0 0 1 12 18c-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z" />
    </svg>
  );
}

// ── Scan Row Card ─────────────────────────────────────────────────────────────

function ScanCard({ scan, repoLabel, onSelect }) {
  const statusMeta = STATUS_CHIP[scan.status] || { label: scan.status, color: 'default' };
  const isScanActive = scan.status === 'queued' || scan.status === 'running';
  const createdAt = formatDatetime(scan.created_at);
  const startedAt = formatDatetime(scan.started_at);
  const completedAt = formatDatetime(scan.completed_at);

  return (
    <Card
      sx={{
        px: 2,
        py: 1.5,
        '&:hover': { borderColor: 'primary.dark' },
        transition: 'border-color 0.15s',
      }}
    >
      <Box
        sx={{
          display: 'flex',
          alignItems: 'flex-start',
          justifyContent: 'space-between',
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        {/* Left: identity and timestamps */}
        <Box sx={{ minWidth: 0, flexGrow: 1 }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 0.5 }}>
            <Typography variant="subtitle2" sx={{ fontWeight: 600 }}>
              Scan #{scan.id}
            </Typography>
            <Chip
              label={statusMeta.label}
              color={statusMeta.color}
              size="small"
              icon={isScanActive ? <CircularProgress size={12} color="inherit" /> : undefined}
              sx={{ height: 20, fontSize: 11 }}
            />
            {repoLabel && (
              <Typography variant="caption" color="text.secondary">
                {repoLabel}
              </Typography>
            )}
          </Box>

          <Stack spacing={0.25}>
            {createdAt && (
              <Typography variant="caption" color="text.secondary">
                Queued: {createdAt}
              </Typography>
            )}
            {startedAt && (
              <Typography variant="caption" color="text.secondary">
                Started: {startedAt}
              </Typography>
            )}
            {completedAt && (
              <Typography variant="caption" color="text.secondary">
                Finished: {completedAt}
              </Typography>
            )}
          </Stack>

          {scan.sanitized_error && (
            <Typography variant="caption" color="error.main" sx={{ mt: 0.5, display: 'block' }}>
              {scan.sanitized_error}
            </Typography>
          )}
        </Box>

        {/* Right: findings count & actions */}
        <Box sx={{ flexShrink: 0, textAlign: 'right', display: 'flex', flexDirection: 'column', alignItems: 'flex-end', gap: 1 }}>
          <Box>
            <Typography variant="h6" sx={{ fontWeight: 700, lineHeight: 1 }}>
              {scan.findings_count ?? 0}
            </Typography>
            <Typography variant="caption" color="text.secondary">
              findings
            </Typography>
          </Box>
          <Button
            size="small"
            variant="outlined"
            onClick={() => onSelect && onSelect(scan.id)}
            sx={{ fontSize: 11, py: 0.25, px: 1, minWidth: 'auto' }}
          >
            View Summary
          </Button>
        </Box>
      </Box>
    </Card>
  );
}

// ── Trigger Scan Panel ────────────────────────────────────────────────────────

function TriggerScanPanel({ repositories, reposLoading, onScanTriggered }) {
  const [selectedRepoId, setSelectedRepoId] = useState('');
  const [triggering, setTriggering] = useState(false);
  const [triggerMsg, setTriggerMsg] = useState(null); // { type: 'success'|'error', text: string }
  const msgTimerRef = useRef(null);

  // Cleanup timer on unmount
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
    <Card sx={{ mb: 3 }}>
      <CardContent>
        <Typography variant="subtitle1" sx={{ fontWeight: 600, mb: 1.5 }}>
          Trigger a New Scan
        </Typography>
        <Box
          sx={{
            display: 'flex',
            gap: 2,
            flexWrap: 'wrap',
            alignItems: 'flex-start',
          }}
        >
          <FormControl size="small" sx={{ minWidth: 260 }} disabled={triggering}>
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
            sx={{ minWidth: 140, alignSelf: 'center' }}
          >
            {triggering ? <CircularProgress size={16} color="inherit" /> : 'Start Scan'}
          </Button>
        </Box>

        {repositories.length === 0 && (
          <Typography variant="caption" color="text.secondary" sx={{ mt: 1, display: 'block' }}>
            No repositories registered. Add a repository in the Repositories tab first.
          </Typography>
        )}

        {triggerMsg && (
          <Alert
            severity={triggerMsg.type}
            sx={{ mt: 2 }}
            onClose={() => {
              if (msgTimerRef.current) clearTimeout(msgTimerRef.current);
              setTriggerMsg(null);
            }}
          >
            {triggerMsg.text}
          </Alert>
        )}
      </CardContent>
    </Card>
  );
}

// ── Main ScanHistory View ─────────────────────────────────────────────────────

function ScanHistory() {
  const [repos, setRepos] = useState([]);
  const [repoMap, setRepoMap] = useState({});        // id -> { owner, name }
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

  // In-flight guard to prevent overlapping scan requests
  const isFetchingScansRef = useRef(false);

  // Determine whether any scan is currently queued or running
  const hasActiveScans = scans.some((s) => s.status === 'queued' || s.status === 'running');

  // ── Fetch repositories ──────────────────────────────────────────────────────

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

  // ── Fetch scans ─────────────────────────────────────────────────────────────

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

  // ── Initial load ────────────────────────────────────────────────────────────

  useEffect(() => {
    fetchRepos();
  }, [fetchRepos]);

  useEffect(() => {
    fetchScans();
  }, [fetchScans]);

  // ── Active Scans Polling ────────────────────────────────────────────────────
  // Poll scan history every 3 seconds while at least one scan has status queued or running.
  // Stops automatically when all scans reach terminal states, or when viewing summary / unmount.
  useEffect(() => {
    if (!hasActiveScans || selectedScanId) return;
    const intervalId = setInterval(() => {
      fetchScans({ silent: true });
    }, 3000);
    return () => clearInterval(intervalId);
  }, [hasActiveScans, selectedScanId, fetchScans]);

  // Re-fetch scans when filters change (fetchScans already has them as deps)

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
      <ScanSummary
        scanId={selectedScanId}
        onBack={() => setSelectedScanId(null)}
      />
    );
  }

  return (
    <Box>
      {/* Header row */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          mb: 2,
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Typography variant="h5" sx={{ fontWeight: 600 }}>
          Scans &amp; History
          {!isLoading && scans.length > 0 && (
            <Typography component="span" variant="body2" color="text.secondary" sx={{ ml: 1.5 }}>
              {scans.length} scan{scans.length !== 1 ? 's' : ''}
            </Typography>
          )}
        </Typography>

        <Tooltip title="Refresh">
          <span>
            <IconButton
              onClick={handleRefresh}
              disabled={isLoading}
              size="small"
              sx={{ border: 1, borderColor: 'divider' }}
              aria-label="Refresh scans"
            >
              {isLoading ? (
                <CircularProgress size={16} color="inherit" />
              ) : (
                <RefreshIcon />
              )}
            </IconButton>
          </span>
        </Tooltip>
      </Box>

      {/* Trigger panel */}
      {!reposError && (
        <TriggerScanPanel repositories={repos} onScanTriggered={fetchScans} />
      )}

      {/* Filters */}
      <Box sx={{ display: 'flex', gap: 2, mb: 2.5, flexWrap: 'wrap', alignItems: 'center' }}>
        <FormControl size="small" sx={{ minWidth: 200 }}>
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

        <FormControl size="small" sx={{ minWidth: 160 }}>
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
            sx={{ height: 40 }}
          >
            Clear filters
          </Button>
        )}
      </Box>

      {/* Repositories error */}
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

      {/* Scans error */}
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

      {/* Loading state (initial only — no existing items yet) */}
      {scansLoading && scans.length === 0 && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
          <CircularProgress />
        </Box>
      )}

      {/* Empty state */}
      {!scansLoading && !scansError && scans.length === 0 && (
        <Card>
          <CardContent sx={{ textAlign: 'center', py: 6 }}>
            <Typography variant="body1" color="text.secondary">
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
          </CardContent>
        </Card>
      )}

      {/* Scan list */}
      {scans.length > 0 && (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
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

