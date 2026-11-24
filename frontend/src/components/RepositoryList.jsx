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
  Link,
  Dialog,
  DialogTitle,
  DialogContent,
  DialogActions,
  TextField,
} from '@mui/material';
import { getRepositories, createRepository, ApiError } from '../api/client';

// ── Helpers ─────────────────────────────────────────────────────────────────

function formatDate(isoString) {
  if (!isoString) return null;
  try {
    return new Date(isoString).toLocaleDateString(undefined, {
      year: 'numeric',
      month: 'short',
      day: 'numeric',
    });
  } catch {
    return null;
  }
}

/** Client-side pre-check mirroring backend validate_github_url rules */
function isValidGitHubUrl(url) {
  try {
    const u = new URL(url.trim());
    if (u.protocol !== 'https:') return false;
    if (u.hostname !== 'github.com') return false;
    if (u.port) return false;                    // no custom ports
    if (u.username || u.password) return false;  // no embedded credentials
    if (u.search || u.hash) return false;        // no query string or fragment
    const parts = u.pathname
      .replace(/^\//, '')
      .replace(/\.git$/, '')
      .replace(/\/$/, '')
      .split('/');
    return parts.length === 2 && parts[0].length > 0 && parts[1].length > 0;
  } catch {
    return false;
  }
}

// ── Add Repository Dialog ────────────────────────────────────────────────────

function AddRepositoryDialog({ open, onClose, onSuccess }) {
  const [url, setUrl] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState(null);

  const urlTrimmed = url.trim();
  const urlValid = urlTrimmed.length === 0 || isValidGitHubUrl(urlTrimmed);
  const canSubmit = isValidGitHubUrl(urlTrimmed) && !submitting;

  const handleClose = () => {
    if (submitting) return;
    setUrl('');
    setError(null);
    onClose();
  };

  const handleSubmit = async () => {
    if (!canSubmit) return;
    setSubmitting(true);
    setError(null);
    try {
      const repo = await createRepository(urlTrimmed);
      setUrl('');
      setError(null);
      onSuccess(repo);
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setError('This repository is already registered.');
      } else {
        setError(err.message || 'Failed to register repository. Please try again.');
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleKeyDown = (e) => {
    if (e.key === 'Enter') handleSubmit();
  };

  return (
    <Dialog
      open={open}
      onClose={handleClose}
      maxWidth="sm"
      fullWidth
      PaperProps={{ sx: { bgcolor: 'background.paper', border: 1, borderColor: 'divider' } }}
    >
      <DialogTitle sx={{ fontWeight: 600 }}>Add Repository</DialogTitle>
      <DialogContent sx={{ pt: 1 }}>
        <Typography variant="body2" color="text.secondary" sx={{ mb: 2 }}>
          Enter a public GitHub repository HTTPS URL to register it for scanning.
        </Typography>
        <TextField
          autoFocus
          fullWidth
          label="GitHub Repository URL"
          placeholder="https://github.com/owner/repository"
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          onKeyDown={handleKeyDown}
          disabled={submitting}
          error={urlTrimmed.length > 0 && !urlValid}
          helperText={
            urlTrimmed.length > 0 && !urlValid
              ? 'Must be a valid HTTPS GitHub URL (https://github.com/owner/repo)'
              : ' '
          }
          size="small"
          sx={{ mt: 1 }}
        />
        {error && (
          <Alert severity="error" sx={{ mt: 1 }}>
            {error}
          </Alert>
        )}
      </DialogContent>
      <DialogActions sx={{ px: 3, pb: 2, gap: 1 }}>
        <Button onClick={handleClose} disabled={submitting} color="inherit" variant="outlined" size="small">
          Cancel
        </Button>
        <Button
          onClick={handleSubmit}
          disabled={!canSubmit}
          variant="contained"
          size="small"
          sx={{ minWidth: 120 }}
        >
          {submitting ? <CircularProgress size={16} color="inherit" /> : 'Add Repository'}
        </Button>
      </DialogActions>
    </Dialog>
  );
}

// ── Repository Card ──────────────────────────────────────────────────────────

function RepositoryCard({ repo }) {
  const displayDate = formatDate(repo.created_at);
  return (
    <Card
      sx={{
        display: 'flex',
        alignItems: 'center',
        justifyContent: 'space-between',
        px: 2,
        py: 1.5,
        gap: 2,
        '&:hover': { borderColor: 'primary.dark' },
        transition: 'border-color 0.15s',
      }}
    >
      <Box sx={{ minWidth: 0, flexGrow: 1 }}>
        <Box sx={{ display: 'flex', alignItems: 'center', gap: 1, flexWrap: 'wrap', mb: 0.25 }}>
          <Typography variant="subtitle2" sx={{ fontWeight: 600, whiteSpace: 'nowrap' }}>
            {repo.owner}
            <Typography component="span" sx={{ color: 'text.secondary', fontWeight: 400 }}>
              {' / '}
            </Typography>
            {repo.name}
          </Typography>
          <Chip label="GitHub" size="small" variant="outlined" sx={{ height: 20, fontSize: 11 }} />
        </Box>
        <Link
          href={repo.github_url}
          target="_blank"
          rel="noopener noreferrer"
          variant="caption"
          color="text.secondary"
          underline="hover"
          sx={{ wordBreak: 'break-all' }}
        >
          {repo.github_url}
        </Link>
      </Box>
      <Box sx={{ flexShrink: 0, textAlign: 'right' }}>
        {displayDate && (
          <Typography variant="caption" color="text.secondary">
            Added {displayDate}
          </Typography>
        )}
      </Box>
    </Card>
  );
}

// ── Main RepositoryList View ─────────────────────────────────────────────────

function RepositoryList() {
  const [repos, setRepos] = useState([]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [successMsg, setSuccessMsg] = useState(null);
  const successTimerRef = useRef(null);

  const fetchRepos = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await getRepositories();
      setRepos(Array.isArray(data) ? data : []);
    } catch (err) {
      setError(err.message || 'Failed to load repositories.');
      setRepos([]);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchRepos();
  }, [fetchRepos]);

  // Cancel any pending success-banner timer on unmount
  useEffect(() => {
    return () => {
      if (successTimerRef.current) clearTimeout(successTimerRef.current);
    };
  }, []);

  const handleSuccess = (newRepo) => {
    setSuccessMsg(`"${newRepo.owner}/${newRepo.name}" registered successfully.`);
    fetchRepos();
    if (successTimerRef.current) clearTimeout(successTimerRef.current);
    successTimerRef.current = setTimeout(() => setSuccessMsg(null), 5000);
  };

  return (
    <Box>
      {/* Header row */}
      <Box sx={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', mb: 2, gap: 2, flexWrap: 'wrap' }}>
        <Typography variant="h5" sx={{ fontWeight: 600 }}>
          Repositories
          {!loading && repos.length > 0 && (
            <Typography component="span" variant="body2" color="text.secondary" sx={{ ml: 1.5 }}>
              {repos.length} registered
            </Typography>
          )}
        </Typography>
        <Box sx={{ display: 'flex', gap: 1 }}>
          <Tooltip title="Refresh list">
            <span>
              <IconButton
                onClick={fetchRepos}
                disabled={loading}
                size="small"
                sx={{ border: 1, borderColor: 'divider' }}
                aria-label="Refresh repositories"
              >
                {loading ? (
                  <CircularProgress size={16} color="inherit" />
                ) : (
                  /* Simple refresh SVG inline — no icon package needed */
                  <svg width="16" height="16" viewBox="0 0 24 24" fill="currentColor">
                    <path d="M17.65 6.35A7.958 7.958 0 0 0 12 4c-4.42 0-7.99 3.58-7.99 8s3.57 8 7.99 8c3.73 0 6.84-2.55 7.73-6h-2.08A5.99 5.99 0 0 1 12 18c-3.31 0-6-2.69-6-6s2.69-6 6-6c1.66 0 3.14.69 4.22 1.78L13 11h7V4l-2.35 2.35z" />
                  </svg>
                )}
              </IconButton>
            </span>
          </Tooltip>
          <Button
            variant="contained"
            size="small"
            onClick={() => setDialogOpen(true)}
            sx={{ px: 2 }}
          >
            + Add Repository
          </Button>
        </Box>
      </Box>

      {/* Success banner */}
      {successMsg && (
        <Alert severity="success" sx={{ mb: 2 }} onClose={() => setSuccessMsg(null)}>
          {successMsg}
        </Alert>
      )}

      {/* Error state */}
      {error && (
        <Alert
          severity="error"
          sx={{ mb: 2 }}
          action={
            <Button color="inherit" size="small" onClick={fetchRepos}>
              Retry
            </Button>
          }
        >
          {error}
        </Alert>
      )}

      {/* Loading skeleton */}
      {loading && repos.length === 0 && (
        <Box sx={{ display: 'flex', justifyContent: 'center', py: 6 }}>
          <CircularProgress />
        </Box>
      )}

      {/* Empty state */}
      {!loading && !error && repos.length === 0 && (
        <Card>
          <CardContent sx={{ textAlign: 'center', py: 6 }}>
            <Typography variant="body1" color="text.secondary" sx={{ mb: 2 }}>
              No repositories registered yet.
            </Typography>
            <Button variant="outlined" size="small" onClick={() => setDialogOpen(true)}>
              Add your first repository
            </Button>
          </CardContent>
        </Card>
      )}

      {/* Repository list */}
      {repos.length > 0 && (
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 1.5 }}>
          {repos.map((repo) => (
            <RepositoryCard key={repo.id} repo={repo} />
          ))}
        </Box>
      )}

      {/* Add dialog */}
      <AddRepositoryDialog
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        onSuccess={handleSuccess}
      />
    </Box>
  );
}

export default RepositoryList;

