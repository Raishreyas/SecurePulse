import React, { useEffect, useState } from 'react';
import { Box, Tooltip, Typography } from '@mui/material';
import { getHealth } from '../api/client';

function HealthStatus() {
  const [status, setStatus] = useState('loading'); // 'loading' | 'connected' | 'disconnected'
  const [details, setDetails] = useState('');

  const checkHealth = async () => {
    setStatus('loading');
    try {
      const data = await getHealth();
      if (data && data.status === 'ok') {
        setStatus('connected');
        setDetails(`Backend v${data.version || '0.1.0'} operational`);
      } else {
        setStatus('disconnected');
        setDetails('Backend returned unexpected status');
      }
    } catch (err) {
      setStatus('disconnected');
      setDetails(err.message || 'Connection failed');
    }
  };

  useEffect(() => {
    checkHealth();
    const interval = setInterval(checkHealth, 30000);
    return () => clearInterval(interval);
  }, []);

  const DOT_COLORS = {
    loading:      'rgba(0,212,255,0.4)',
    connected:    '#00e5a0',
    disconnected: '#ff2d55',
  };

  const LABELS = {
    loading:      'Connecting',
    connected:    'Connected',
    disconnected: 'Disconnected',
  };

  const isActive = status === 'loading';
  const dotColor = DOT_COLORS[status] || DOT_COLORS.loading;
  const label    = LABELS[status]    || status;

  return (
    <Tooltip title={details || label} arrow placement="bottom">
      <Box
        sx={{
          display: 'flex',
          alignItems: 'center',
          gap: 0.75,
          cursor: status === 'disconnected' ? 'pointer' : 'default',
          px: 1.25,
          py: 0.5,
          borderRadius: '4px',
          border: '1px solid rgba(255,255,255,0.07)',
          bgcolor: 'rgba(0,0,0,0.2)',
          transition: 'border-color 0.15s',
          '&:hover': { borderColor: 'rgba(0,212,255,0.2)' },
        }}
        onClick={status === 'disconnected' ? checkHealth : undefined}
        role={status === 'disconnected' ? 'button' : undefined}
        aria-label={status === 'disconnected' ? 'Retry backend connection' : undefined}
      >
        {/* Status dot — pulse only when active */}
        <Box
          component="span"
          className={isActive ? 'sp-pulse' : undefined}
          sx={{
            width: 6,
            height: 6,
            borderRadius: '50%',
            bgcolor: dotColor,
            flexShrink: 0,
            transition: 'background-color 0.3s',
          }}
        />
        <Typography
          variant="caption"
          sx={{
            fontFamily: '"JetBrains Mono", monospace',
            fontSize: '0.6875rem',
            color: status === 'disconnected' ? 'error.main' : 'text.disabled',
            letterSpacing: '0.01em',
            display: { xs: 'none', sm: 'block' },
          }}
        >
          {label}
        </Typography>
      </Box>
    </Tooltip>
  );
}

export default HealthStatus;
