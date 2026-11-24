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
} from '@mui/material';
import theme from './theme';
import HealthStatus from './components/HealthStatus';
import RepositoryList from './components/RepositoryList';
import ScanHistory from './components/ScanHistory';
import Login from './components/Login';
import { AuthProvider, useAuth } from './auth/AuthContext';

// ── SVG Logo mark ──────────────────────────────────────────────────────────────
function ShieldMark({ size = 24 }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M12 2L4 5.5v5.5c0 4.8 3.4 9.3 8 10.4 4.6-1.1 8-5.6 8-10.4V5.5L12 2z"
        fill="none"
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

// ── Sign-out icon ──────────────────────────────────────────────────────────────
function SignOutIcon() {
  return (
    <svg width="14" height="14" viewBox="0 0 24 24" fill="none" aria-hidden="true">
      <path
        d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4M16 17l5-5-5-5M21 12H9"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function DashboardContent() {
  const { isAuthenticated, user, logout } = useAuth();
  const [currentTab, setCurrentTab] = useState(0);

  return (
    <Box sx={{ display: 'flex', flexDirection: 'column', minHeight: '100vh', bgcolor: 'background.default' }}>

      {/* ── Top navigation bar ── */}
      <AppBar position="sticky" elevation={0}>
        <Toolbar
          sx={{
            justifyContent: 'space-between',
            px: { xs: 2, md: 4 },
            minHeight: { xs: 52, sm: 56 },
            gap: 2,
          }}
        >
          {/* Brand */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5, flexShrink: 0 }}>
            <ShieldMark size={22} />
            <Box sx={{ display: 'flex', alignItems: 'baseline', gap: 1 }}>
              <Typography
                variant="h6"
                component="div"
                sx={{
                  fontWeight: 600,
                  color: 'text.primary',
                  letterSpacing: '-0.02em',
                  lineHeight: 1,
                  fontSize: '1rem',
                }}
              >
                SecurePulse
              </Typography>
              <Typography
                variant="caption"
                sx={{
                  color: 'text.disabled',
                  display: { xs: 'none', sm: 'block' },
                  borderLeft: '1px solid rgba(0,212,255,0.15)',
                  pl: 1.5,
                  letterSpacing: '0.02em',
                  fontSize: '0.6875rem',
                  fontFamily: '"JetBrains Mono", monospace',
                }}
              >
                DevSecOps Intelligence
              </Typography>
            </Box>
          </Box>

          {/* Right controls */}
          <Box sx={{ display: 'flex', alignItems: 'center', gap: 1.5 }}>
            <HealthStatus />
            {isAuthenticated && (
              <>
                {/* User identifier */}
                <Box
                  sx={{
                    display: { xs: 'none', sm: 'flex' },
                    alignItems: 'center',
                    gap: 0.75,
                    px: 1.25,
                    py: 0.5,
                    borderRadius: '4px',
                    border: '1px solid rgba(0,212,255,0.12)',
                    bgcolor: 'rgba(0,212,255,0.04)',
                  }}
                >
                  {/* Tiny operator dot */}
                  <Box
                    component="span"
                    sx={{
                      width: 6,
                      height: 6,
                      borderRadius: '50%',
                      bgcolor: '#00e5a0',
                      flexShrink: 0,
                    }}
                  />
                  <Typography
                    variant="caption"
                    sx={{
                      fontFamily: '"JetBrains Mono", monospace',
                      fontSize: '0.6875rem',
                      color: 'text.secondary',
                      letterSpacing: '0.02em',
                    }}
                  >
                    {user?.username || 'admin'}
                  </Typography>
                </Box>

                <Button
                  size="small"
                  variant="text"
                  onClick={logout}
                  startIcon={<SignOutIcon />}
                  sx={{
                    color: 'text.disabled',
                    fontSize: '0.75rem',
                    px: 1.25,
                    py: 0.5,
                    minWidth: 'auto',
                    gap: 0.5,
                    '&:hover': { color: 'text.secondary', bgcolor: 'action.hover' },
                  }}
                >
                  <Box component="span" sx={{ display: { xs: 'none', sm: 'inline' } }}>
                    Sign out
                  </Box>
                </Button>
              </>
            )}
          </Box>
        </Toolbar>

        {/* ── Tab navigation ── */}
        {isAuthenticated && (
          <Box sx={{ borderTop: '1px solid rgba(0,212,255,0.08)', px: { xs: 2, md: 4 } }}>
            <Tabs
              value={currentTab}
              onChange={(_, v) => setCurrentTab(v)}
              textColor="inherit"
              aria-label="navigation tabs"
            >
              <Tab
                label="Repositories"
                id="tab-repositories"
                aria-controls="tabpanel-repositories"
              />
              <Tab
                label="Scans &amp; History"
                id="tab-scans"
                aria-controls="tabpanel-scans"
              />
            </Tabs>
          </Box>
        )}
      </AppBar>

      {/* ── Main content ── */}
      <Box
        component="main"
        sx={{ flexGrow: 1, py: { xs: 3, sm: 4 }, px: { xs: 2, sm: 0 } }}
        role="main"
      >
        <Container maxWidth="xl" sx={{ px: { xs: 0, sm: 3, md: 4 } }}>
          {!isAuthenticated ? (
            <Login />
          ) : (
            <>
              {currentTab === 0 && (
                <Box className="sp-fade-in" role="tabpanel" id="tabpanel-repositories">
                  <RepositoryList />
                </Box>
              )}
              {currentTab === 1 && (
                <Box className="sp-fade-in" role="tabpanel" id="tabpanel-scans">
                  <ScanHistory />
                </Box>
              )}
            </>
          )}
        </Container>
      </Box>

      {/* ── Footer ── */}
      <Box
        component="footer"
        sx={{
          py: 2,
          px: 4,
          borderTop: '1px solid rgba(255,255,255,0.05)',
          display: 'flex',
          alignItems: 'center',
          justifyContent: 'space-between',
          gap: 2,
        }}
      >
        <Typography
          variant="caption"
          sx={{
            color: 'text.disabled',
            fontFamily: '"JetBrains Mono", monospace',
            fontSize: '0.6875rem',
            letterSpacing: '0.02em',
          }}
        >
          SecurePulse — DevSecOps Risk Telemetry
        </Typography>
        <Box
          sx={{
            display: 'flex',
            alignItems: 'center',
            gap: 0.75,
          }}
        >
          <Box
            sx={{
              width: 5,
              height: 5,
              borderRadius: '50%',
              bgcolor: 'rgba(0,212,255,0.4)',
            }}
          />
          <Typography
            variant="caption"
            sx={{
              color: 'text.disabled',
              fontFamily: '"JetBrains Mono", monospace',
              fontSize: '0.6875rem',
            }}
          >
            v0.1.0
          </Typography>
        </Box>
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
