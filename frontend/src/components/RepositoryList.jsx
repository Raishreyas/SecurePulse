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
  Link,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
} from '@mui/material';
import { getRepositories, createRepository, ApiError } from '../api/client';

// ── Icons ─────────────────────────────────────────────────────────────────────
function RefreshIcon() {
  return (
    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <polyline points="23 4 23 10 17 10"/>
      <polyline points="1 20 1 14 7 14"/>
      <path d="M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15"/>
    </svg>
  );
}

function PlusIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
      <line x1="12" y1="5" x2="12" y2="19"/><line x1="5" y1="12" x2="19" y2="12"/>
    </svg>
  );
}

function RepoIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M9 19c-5 1.5-5-2.5-7-3m14 6v-3.87a3.37 3.37 0 0 0-.94-2.61c3.14-.35 6.44-1.54 6.44-7A5.44 5.44 0 0 0 20 4.77 5.07 5.07 0 0 0 19.91 1S18.73.65 16 2.48a13.38 13.38 0 0 0-7 0C6.27.65 5.09 1 5.09 1A5.07 5.07 0 0 0 5 4.77a5.44 5.44 0 0 0-1.5 3.78c0 5.42 3.3 6.61 6.44 7A3.37 3.37 0 0 0 9 18.13V22"/>
    </svg>
  );
}

function ExternalLinkIcon() {
  return (
    <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>
      <polyline points="15 3 21 3 21 9"/><line x1="10" y1="14" x2="21" y2="3"/>
    </svg>
  );
}

// ── Helpers ───────────────────────────────────────────────────────────────────
function formatDate(isoString) {
  if (!isoString) return null;
  try {
    return new Date(isoString).toLocaleDateString(undefined, {
      year: 'numeric', month: 'short', day: 'numeric',
    });
  } catch { return null; }
}

function isValidGitHubUrl(url) {
  try {
    const u = new URL(url.trim());
    if (u.protocol !== 'https:') return false;
    if (u.hostname !== 'github.com') return false;
    if (u.port || u.username || u.password || u.search || u.hash) return false;
    const parts = u.pathname.replace(/^\//, '').replace(/\.git$/, '').replace(/\/$/, '').split('/');
    return parts.length === 2 && parts[0].length > 0 && parts[1].length > 0;
  } catch { return false; }
}

// ── Add Repository Dialog ──────────────────────────────────────────────────────
function AddRepositoryDialog({ open, onClose, onSuccess }) {
  const [url, setUrl] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const urlTrimmed = url.trim();
  const urlValid   = urlTrimmed.length === 0 || isValidGitHubUrl(urlTrimmed);
  const canSubmit  = isValidGitHubUrl(urlTrimmed) && !submitting;

  const handleClose = () => {
    if (submitting) return;
    setUrl(''); setError(null); onClose();
  };

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setSubmitting(true); setError(null);
    try {
      const repo = await createRepository(urlTrimmed);
      setUrl(''); setError(null); onSuccess(repo); onClose();
    } catch (err) {
      setError(
        err instanceof ApiError && err.status === 409
          ? 'This repository is already registered.'
          : err.message || 'Failed to register repository.'
      );
    } finally { setSubmitting(false); }
  };

  return (
    <Dialog open={open} onClose={handleClose} maxWidth="sm" fullWidth>
      <DialogTitle sx={{ fontWeight: 600, fontSize: '1rem', pb: 1 }}>
        Register repository
      </DialogTitle>
      <DialogContent sx={{ pt: 1 }}>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
          Enter a public GitHub HTTPS URL to register it for security scanning.
        </Typography>
        <TextField
          autoFocus
          fullWidth
          label="GitHub URL"
          placeholder="https://github.com/owner/repository"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={(e) => e.key === 'Enter' && handleSubmit()}
          disabled={submitting}
          error={urlTrimmed.length > 0 && !urlValid}
          helperText={
            urlTrimmed.length > 0 && !urlValid
              ? 'Must be https://github.com/owner/repo'
              : ' '
          }
          size="small"
          sx={{ mt: 0.5 }}
        />
        {error && <Alert severity="error" sx={{ mt: 1.5 }}>{error}</Alert>}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2.5, gap: 1 }}>
        <Button onClick={handleClose} disabled={submitting} variant="outlined" size="small" color="inherit">
          Cancel
        </Button>
        <Button
          onClick={handleSubmit}
          disabled={!canSubmit}
          variant="contained"
          size="small"
          sx={{ minWidth: 130 }}
        >
          {submitting ? <CircularProgress size={15} color="inherit" /> : 'Add repository'}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

// ── Repository row ─────────────────────────────────────────────────────────────
function RepositoryCard({ repo }) {
  const displayDate = formatDate(repo.created_at);
  return (
    <Box
      sx={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        px: 2.5,
        py: 2,
        gap: 2,
        bgcolor: 'background.raised',
        border: '1px solid rgba(255,255,255,0.07)',
        borderRadius: '8px',
        transition: 'border-color 0.15s, background-color 0.15s',
        '&:hover': {
          borderColor: 'rgba(0,212,255,0.25)',
          bgcolor: 'rgba(0,212,255,0.03)',
        },
      }}
    >
      {/* Left: identity */}
      <Box sx={{ display: 'flex', alignItems: 'center', gap: 2, minWidth: 0, flexGrow: 1 }}>
        {/* Repo icon */}
        <Box
          sx={{
            flexShrink: 0,
            width: 32,
            height: 32,
            borderRadius: '6px',
            border: '1px solid rgba(0,212,255,0.14)',
            bgcolor: 'rgba(0,212,255,0.06)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'center',
            color: 'rgba(0,212,255,0.7)',
          }}
        >
          <RepoIcon />
        </Box>

        <Box sx={{ minWidth: 0 }}>
          {/* owner / name */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, mb: 0.25, flexWrap: 'wrap', minWidth: 0 }}>
            <Typography
              variant="body2"
              sx={{
                fontWeight: 600,
                fontFamily: '"JetBrains Mono", monospace',
                fontSize: '0.8125rem',
                color: 'text.primary',
                overflowWrap: 'anywhere',
                wordBreak: 'break-word',
              }}
            >
              <Box component="span" sx={{ color: 'text.secondary', fontWeight: 400 }}>
                {repo.owner}
              </Box>
              <Box component="span" sx={{ color: 'text.disabled', mx: 0.5 }}>/</Box>
              {repo.name}
            </Typography>
            <Chip label="github" size="small" sx={{ height: 18, fontSize: '0.6rem', letterSpacing: '0.03em' }} />
          </Box>

          {/* URL */}
          <Link
            href={repo.github_url}
            target="_blank"
            rel="noopener noreferrer"
            variant="caption"
            sx={{
              color: 'text.disabled',
              fontSize: '0.6875rem',
              textDecoration: 'none',
              display: 'inline',
              fontFamily: '"JetBrains Mono", monospace',
              '&:hover': { color: 'primary.main' },
              overflowWrap: 'anywhere',
              wordBreak: 'break-all',
            }}
          >
            {repo.github_url}
            <Box component="span" sx={{ display: 'inline-flex', verticalAlign: 'middle', ml: 0.5, opacity: 0.65 }}>
              <ExternalLinkIcon />
            </Box>
          </Link>
        </Box>
      </Box>

      {/* Right: date */}
      {displayDate && (
        <Typography
          variant="caption"
          color="text.disabled"
          sx={{
            flexShrink: 0,
            fontFamily: '"JetBrains Mono", monospace',
            fontSize: '0.6875rem',
            whiteSpace: 'nowrap',
          }}
        >
          {displayDate}
        </Typography>
      )}
    </Box>
  );
}

// ── Empty state ────────────────────────────────────────────────────────────────
function EmptyRepos({ onAdd }) {
  return (
    <Box
      sx={{
        textAlign: 'center',
        py: 10,
        px: 4,
        bgcolor: 'background.raised',
        border: '1px solid rgba(255,255,255,0.06)',
        borderRadius: '10px',
      }}
    >
      <Box sx={{ mb: 2, color: 'text.disabled', display: 'flex', justifyContent: 'center' }}>
        <RepoIcon />
      </Box>
      <Typography variant="body2" color="text.secondary" sx={{ mb: 2.5 }}>
        No repositories registered yet
      </Typography>
      <Button variant="outlined" size="small" onClick={onAdd}>
        Register first repository
      </Button>
    </Box>
  );
}

// ── Main view ─────────────────────────────────────────────────────────────────
function RepositoryList() {
  const [repos, setRepos]       = useState([]);
  const [loading, setLoading]   = useState(false);
  const [error, setError]       = useState(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [successMsg, setSuccessMsg] = useState(null);
  const successTimerRef = useRef(null);

  const fetchRepos = useCallback(async () => {
    setLoading(true); setError(null);
    try {
      const data = await getRepositories();
      setRepos(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err.message || 'Failed to load repositories.');
      setRepos([]);
    } finally { setLoading(false); }
  }, []);

  useEffect(() => { fetchRepos(); }, [fetchRepos]);
  useEffect(() => () => { if (successTimerRef.current) clearTimeout(successTimerRef.current); }, []);

  const handleSuccess = (newRepo) => {
    setSuccessMsg(`"${newRepo.owner}/${newRepo.name}" registered.`);
    fetchRepos();
    if (successTimerRef.current) clearTimeout(successTimerRef.current);
    successTimerRef.current = setTimeout(() => setSuccessMsg(null), 5000);
  };

  return (
    <Box className="sp-fade-in" sx={{ maxWidth: 1280, mx: 'auto' }}>
      {/* ── Header ── */}
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          mb: 3,
          gap: 2,
          flexWrap: 'wrap',
        }}
      >
        <Box>
          <Typography variant="h5" sx={{ fontWeight: 600, letterSpacing: '-0.01em', mb: 0.25 }}>
            Repositories
          </Typography>
          {!loading && repos.length > 0 && (
            <Typography variant="caption" color="text.secondary" sx={{ fontFamily: '"JetBrains Mono", monospace' }}>
              {repos.length} registered
            </Typography>
          )}
        </Box>

        <Box sx={{ display: 'flex', gap: 1 }}>
          <Tooltip title="Refresh">
            <span>
              <IconButton
                onClick={fetchRepos}
                disabled={loading}
                size="small"
                aria-label="Refresh repositories"
                sx={{ border: '1px solid rgba(255,255,255,0.08)', width: 32, height: 32 }}
              >
                {loading
                  ? <CircularProgress size={14} color="inherit" />
                  : <RefreshIcon />
                }
              </IconButton>
            </span>
          </Tooltip>

          <Button
            variant="contained"
            size="small"
            onClick={() => setDialogOpen(true)}
            startIcon={<PlusIcon />}
            sx={{ px: 2 }}
          >
            Add repository
          </Button>
        </Box>
      </Box>

      {/* Alerts */}
      {successMsg && (
        <Alert severity="success" sx={{ mb: 2.5 }} onClose={() => setSuccessMsg(null)}>
          {successMsg}
        </Alert>
      )}
      {error && (
        <Alert
          severity="error"
          sx={{ mb: 2.5 }}
          action={<Button color="inherit" size="small" onClick={fetchRepos}>Retry</Button>}
        >
          {error}
        </Alert>
      )}

      {/* Loading */}
      {loading && repos.length === 0 && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 8 }}>
          <CircularProgress size={28} />
        </Box>
      )}

      {/* Empty state */}
      {!loading && !error && repos.length === 0 && (
        <EmptyRepos onAdd={() => setDialogOpen(true)} />
      )}

      {/* Repository list */}
      {repos.length > 0 && (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {repos.map((repo) => (
            <RepositoryCard key={repo.id} repo={repo} />
          ))}
        </Box>
      )}

      <AddRepositoryDialog
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        onSuccess={handleSuccess}
      />
    </Box>
  );
}

export default RepositoryList;
