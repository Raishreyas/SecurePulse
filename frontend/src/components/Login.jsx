import React, { useState, useRef } from 'react';
import {
  Box,
  Typography,
  TextField,
  Button,
  Alert,
  CircularProgress,
  InputAdornment,
  IconButton,
} from '@mui/material';
import { useAuth } from '../auth/AuthContext';

// ── Shield SVG (matches App.jsx mark) ─────────────────────────────────────────
function ShieldLogo({ size = 40 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2L4 5.5v5.5c0 4.8 3.4 9.3 8 10.4 4.6-1.1 8-5.6 8-10.4V5.5L12 2z"
        fill="rgba(0,212,255,0.08)"
        stroke="#00d4ff"
        strokeWidth="1.5"
        strokeLinejoin="round"
      />
      <path
        d="M9 12l2 2 4-4"
        stroke="#00d4ff"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function EyeIcon({ open }) {
  return open ? (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
      <circle cx="12" cy="12" r="3"/>
    </svg>
  ) : (
    <svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"/>
      <line x1="1" y1="1" x2="23" y2="23"/>
    </svg>
  );
}

export default function Login() {
  const { login, isLoading } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [errorMessage, setErrorMessage] = useState('');
  const isSubmittingRef = useRef(false);

  const handleSubmit = async (e) => {
    if (e) e.preventDefault();
    if (isLoading || isSubmittingRef.current) return;
    setErrorMessage('');

    const cleanUsername = username.trim();
    if (!cleanUsername) { setErrorMessage('Please enter your administrator username.'); return; }
    if (!password)      { setErrorMessage('Please enter your password.'); return; }

    isSubmittingRef.current = true;
    try {
      await login(cleanUsername, password);
    } catch (err) {
      setErrorMessage(err.message || 'Authentication failed. Please check your credentials.');
    } finally {
      isSubmittingRef.current = false;
    }
  };

  const handleKeyDown = (e) => { if (e.key === 'Enter') handleSubmit(e); };

  return (
    <Box
      sx={{
        display: 'flex',
        flexDirection: 'column',
        justifyContent: 'center',
        alignItems: 'center',
        minHeight: '78vh',
        px: 2,
        // Subtle radial glow behind the form — not on a surface, just atmosphere
        background: 'radial-gradient(ellipse 600px 400px at 50% 40%, rgba(0,212,255,0.04) 0%, transparent 70%)',
      }}
    >
      {/* Card */}
      <Box
        component="form"
        onSubmit={handleSubmit}
        noValidate
        sx={{
          width: '100%',
          maxWidth: 400,
          bgcolor: 'background.raised',
          border: '1px solid rgba(0,212,255,0.14)',
          borderRadius: '10px',
          p: { xs: 3, sm: 4 },
          boxShadow: '0 24px 80px rgba(0,0,0,0.6), 0 0 0 1px rgba(0,212,255,0.08)',
        }}
        className="sp-fade-in"
      >
        {/* Header */}
        <Box sx={{ textAlign: 'center', mb: 4 }}>
          <Box sx={{ mb: 2, display: 'flex', justifyContent: 'center' }}>
            <ShieldLogo size={44} />
          </Box>
          <Typography
            variant="h6"
            sx={{
              fontWeight: 600,
              color: 'text.primary',
              letterSpacing: '-0.01em',
              mb: 0.5,
            }}
          >
            SecurePulse
          </Typography>
          <Typography
            variant="caption"
            sx={{
              color: 'text.disabled',
              fontFamily: '"JetBrains Mono", monospace',
              letterSpacing: '0.04em',
              fontSize: '0.6875rem',
            }}
          >
            Administrator access
          </Typography>
        </Box>

        {/* Error */}
        {errorMessage && (
          <Alert
            severity="error"
            onClose={() => setErrorMessage('')}
            sx={{ mb: 3, fontSize: '0.8125rem' }}
          >
            {errorMessage}
          </Alert>
        )}

        {/* Fields */}
        <Box sx={{ display: 'flex', flexDirection: 'column', gap: 2.5 }}>
          <TextField
            id="login-username"
            name="username"
            label="Username"
            variant="outlined"
            fullWidth
            autoComplete="username"
            autoFocus
            disabled={isLoading}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            onKeyDown={handleKeyDown}
            size="small"
            InputLabelProps={{ shrink: true }}
          />

          <TextField
            id="login-password"
            name="password"
            label="Password"
            variant="outlined"
            type={showPassword ? 'text' : 'password'}
            fullWidth
            autoComplete="current-password"
            disabled={isLoading}
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            onKeyDown={handleKeyDown}
            size="small"
            InputLabelProps={{ shrink: true }}
            InputProps={{
              endAdornment: (
                <InputAdornment position="end">
                  <IconButton
                    aria-label={showPassword ? 'Hide password' : 'Show password'}
                    onClick={() => setShowPassword(!showPassword)}
                    edge="end"
                    size="small"
                    sx={{ color: 'text.disabled', '&:hover': { color: 'text.secondary' } }}
                  >
                    <EyeIcon open={showPassword} />
                  </IconButton>
                </InputAdornment>
              ),
            }}
          />

          <Button
            type="submit"
            variant="contained"
            fullWidth
            size="large"
            disabled={isLoading}
            sx={{ mt: 0.5, py: 1.25, fontWeight: 600, letterSpacing: '0.02em' }}
          >
            {isLoading ? <CircularProgress size={20} color="inherit" /> : 'Sign in'}
          </Button>
        </Box>
      </Box>

      {/* Sub-caption */}
      <Typography
        variant="caption"
        sx={{
          mt: 3,
          color: 'text.disabled',
          fontFamily: '"JetBrains Mono", monospace',
          fontSize: '0.6875rem',
          letterSpacing: '0.02em',
        }}
      >
        Restricted access — authorized personnel only
      </Typography>
    </Box>
  );
}
