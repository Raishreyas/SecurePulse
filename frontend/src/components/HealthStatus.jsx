import React, { useEffect, useState } from 'react';
import { Box, Chip, CircularProgress, Tooltip } from '@mui/material';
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
    // Refresh status periodically every 30 seconds
    const interval = setInterval(checkHealth, 30000);
    return () => clearInterval(interval);
  }, []);

  if (status === 'loading') {
    return (
      <Chip
        size="small"
        icon={<CircularProgress size={12} color="inherit" />}
        label="Connecting..."
        variant="outlined"
        sx={{ color: 'text.secondary', borderColor: 'divider' }}
      />
    );
  }

  if (status === 'connected') {
    return (
      <Tooltip title={details} arrow>
        <Chip
          size="small"
          label="Backend Connected"
          color="success"
          variant="outlined"
          sx={{ fontWeight: 500 }}
        />
      </Tooltip>
    );
  }

  return (
    <Tooltip title={details} arrow>
      <Chip
        size="small"
        label="Backend Disconnected"
        color="error"
        variant="outlined"
        onClick={checkHealth}
        sx={{ cursor: 'pointer', fontWeight: 500 }}
      />
    </Tooltip>
  );
}

export default HealthStatus;
