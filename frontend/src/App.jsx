import React, { useState } from 'react';
import {
  ThemeProvider,
  CssBaseline,
  Box,
  AppBar,
  Toolbar,
  Typography,
  Container,
  Tabs,
  Tab,
  Button,
  Chip,
} from '@mui/material';
import theme from './theme';
import HealthStatus from './components/HealthStatus';
import RepositoryList from './components/RepositoryList';
import ScanHistory from './components/ScanHistory';
import Login from './components/Login';
import { AuthProvider, useAuth } from './auth/AuthContext';

function DashboardContent() {
  const { isAuthenticated, user, logout } = useAuth();
  const [currentTab, setCurrentTab] = useState(0);

  const handleTabChange = (event, newValue) => {
    setCurrentTab(newValue);
  };

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', minHeight: '100vh', bgcolor: 'background.default' }}>
      {/* Navigation Header */}
      <AppBar position="static" elevation={0}>
        <Toolbar sx={{ justifyContent: 'space-between', px: { xs: 2, md: 4 } }}>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
            <Typography variant="h6" component="div" sx={{ fontWeight: 700, color: 'primary.light' }}>
              SecurePulse
            </Typography>
            <Typography variant="body2" sx={{ color: 'text.secondary', display: { xs: 'none', sm: 'block' } }}>
              Intelligent DevSecOps Risk Platform
            </Typography>
          </Box>
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 2 }}>
            <HealthStatus />
            {isAuthenticated && (
              <>
                <Chip
                  label={user?.username || 'Admin'}
                  size="small"
                  variant="outlined"
                  color="primary"
                  sx={{ display: { xs: 'none', sm: 'inline-flex' }, fontWeight: 500 }}
                />
                <Button
                  color="inherit"
                  variant="outlined"
                  size="small"
                  onClick={logout}
                  sx={{ borderColor: 'divider', textTransform: 'none' }}
                >
                  Sign Out
                </Button>
              </>
            )}
          </Box>
        </Toolbar>

        {isAuthenticated && (
          <Box sx={{ borderTop: 1, borderColor: 'divider', px: { xs: 2, md: 4 } }}>
            <Tabs
              value={currentTab}
              onChange={handleTabChange}
              textColor="primary"
              indicatorColor="primary"
              aria-label="navigation tabs"
            >
              <Tab label="Repositories" id="tab-repositories" aria-controls="tabpanel-repositories" />
              <Tab label="Scans &amp; History" id="tab-scans" aria-controls="tabpanel-scans" />
            </Tabs>
          </Box>
        )}
      </AppBar>

      {/* Central Content Area */}
      <Container maxWidth="lg" sx={{ mt: 4, mb: 4, flexGrow: 1 }}>
        {!isAuthenticated ? (
          <Login />
        ) : (
          <>
            {currentTab === 0 && <RepositoryList />}
            {currentTab === 1 && <ScanHistory />}
          </>
        )}
      </Container>

      {/* Footer */}
      <Box component="footer" sx={{ py: 2, px: 2, mt: 'auto', borderTop: 1, borderColor: 'divider', textAlign: 'center' }}>
        <Typography variant="caption" color="text.secondary">
          SecurePulse &mdash; DevSecOps Risk Analysis Platform
        </Typography>
      </Box>
    </Box>
  );
}

function App() {
  return (
    <ThemeProvider theme={theme}>
      <CssBaseline />
      <AuthProvider>
        <DashboardContent />
      </AuthProvider>
    </ThemeProvider>
  );
}

export default App;
