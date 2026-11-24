import { createTheme } from '@mui/material/styles';

/**
 * SecurePulse — Futuristic Cybersecurity Theme
 *
 * Direction: Precise, vigilant, technical.
 * World: Night-ops command center. Deep navy-black surfaces, electric cyan targeting
 *        accents, neon violet threat indicators.
 * Moment: Risk score hero + findings telemetry table.
 * Signature: Cyan pulse dot on active scan status.
 *
 * Color system:
 *   #000814  ink-black base (deepest bg)
 *   #030b1a  navy-black default background
 *   #060f22  panel surface
 *   #0a1628  raised surface / card
 *   #0d1f38  interactive hover surface
 *   rgba(0,212,255,0.08–0.16)  cyan glow layers (kept minimal — surfaces only)
 *
 * Accent: Electric cyan #00d4ff (contrast > 7:1 on #030b1a)
 * Secondary accent: Neon violet #9d4edd (threat / high-risk)
 *
 * Severity:
 *   Critical  #ff2d55  red
 *   High      #ff6b2b  orange-red
 *   Medium    #ffb800  amber
 *   Low       #00d4ff  cyan (matches primary — informational)
 *   Info      #6b7fa3  slate-muted
 */

const INK      = '#000814';
const NAVY     = '#030b1a';
const PANEL    = '#060f22';
const CARD     = '#0a1628';
const RAISED   = '#0d1f38';
const HOVER    = 'rgba(0, 212, 255, 0.04)';
const SELECTED = 'rgba(0, 212, 255, 0.10)';
const BORDER   = 'rgba(0, 212, 255, 0.12)';
const BORDER_SUBTLE = 'rgba(255, 255, 255, 0.07)';

const CYAN   = '#00d4ff';
const CYAN_L = '#66e8ff';
const CYAN_D = '#0098c0';

const VIOLET   = '#9d4edd';
const VIOLET_L = '#c77dff';

const TEXT_PRIMARY   = '#e8f0fe';   // blue-tinted white — crisp on navy
const TEXT_SECONDARY = '#9bb7d6';   // accessible steel blue (~8.0:1 on #0a1628)
const TEXT_MUTED     = '#7b98b8';   // accessible muted text (~5.4:1 on #0a1628)

const SEV_CRITICAL = '#ff2d55';
const SEV_HIGH     = '#ff6b2b';
const SEV_MEDIUM   = '#ffb800';
const SEV_LOW      = '#00d4ff';
const SEV_INFO     = '#6b7fa3';

const theme = createTheme({
  palette: {
    mode: 'dark',
    primary: {
      main: CYAN,
      light: CYAN_L,
      dark: CYAN_D,
      contrastText: '#000814',
    },
    secondary: {
      main: VIOLET,
      light: VIOLET_L,
      dark: '#6a0dad',
      contrastText: '#e8f0fe',
    },
    error: {
      main: SEV_CRITICAL,
      light: '#ff6b80',
      dark: '#c0001f',
    },
    warning: {
      main: SEV_MEDIUM,
      light: '#ffd54f',
      dark: '#c68b00',
    },
    info: {
      main: CYAN,
      light: CYAN_L,
      dark: CYAN_D,
    },
    success: {
      main: '#00e5a0',
      light: '#52ffca',
      dark: '#00a870',
    },
    background: {
      default: NAVY,
      paper: PANEL,
      raised: CARD,
    },
    text: {
      primary: TEXT_PRIMARY,
      secondary: TEXT_SECONDARY,
      disabled: TEXT_MUTED,
    },
    divider: BORDER_SUBTLE,
    action: {
      hover: HOVER,
      selected: SELECTED,
      disabled: TEXT_MUTED,
      disabledBackground: 'rgba(255,255,255,0.03)',
    },
    // Custom severity tokens for direct reference in components
    severity: {
      critical: SEV_CRITICAL,
      high:     SEV_HIGH,
      medium:   SEV_MEDIUM,
      low:      SEV_LOW,
      info:     SEV_INFO,
    },
  },

  typography: {
    fontFamily: [
      'Inter',
      '-apple-system',
      'BlinkMacSystemFont',
      '"Segoe UI"',
      'system-ui',
      'sans-serif',
    ].join(','),
    fontFamilyMono: [
      '"JetBrains Mono"',
      '"Geist Mono"',
      '"Roboto Mono"',
      'Consolas',
      'monospace',
    ].join(','),
    h1: { fontWeight: 500, letterSpacing: '-0.02em', fontVariantNumeric: 'tabular-nums' },
    h2: { fontWeight: 500, letterSpacing: '-0.02em', fontVariantNumeric: 'tabular-nums' },
    h3: { fontWeight: 500, letterSpacing: '-0.01em', fontVariantNumeric: 'tabular-nums' },
    h4: { fontWeight: 500, letterSpacing: '-0.01em', fontVariantNumeric: 'tabular-nums' },
    h5: { fontWeight: 600, letterSpacing: '-0.01em' },
    h6: { fontWeight: 600, letterSpacing: '0em' },
    subtitle1: { fontWeight: 500, fontVariantNumeric: 'tabular-nums' },
    subtitle2: { fontWeight: 500, fontVariantNumeric: 'tabular-nums' },
    body1: { fontWeight: 400, fontVariantNumeric: 'tabular-nums' },
    body2: { fontWeight: 400, fontVariantNumeric: 'tabular-nums' },
    button: { textTransform: 'none', fontWeight: 500, letterSpacing: '0.01em' },
    caption: { fontWeight: 400, letterSpacing: '0.01em', fontVariantNumeric: 'tabular-nums' },
    overline: { textTransform: 'none', fontWeight: 500, fontVariantNumeric: 'tabular-nums' },
  },

  shape: { borderRadius: 6 },

  components: {
    MuiCssBaseline: {
      styleOverrides: {
        '*, *::before, *::after': { boxSizing: 'border-box' },
        html: { scrollBehavior: 'smooth' },
        body: {
          backgroundColor: NAVY,
          color: TEXT_PRIMARY,
          fontFeatureSettings: '"cv02", "cv03", "cv04", "cv11"',
          // Thin custom scrollbar
          scrollbarWidth: 'thin',
          scrollbarColor: `${BORDER} transparent`,
        },
        '::-webkit-scrollbar': { width: 6, height: 6 },
        '::-webkit-scrollbar-track': { background: 'transparent' },
        '::-webkit-scrollbar-thumb': { background: BORDER, borderRadius: 3 },
        '::-webkit-scrollbar-thumb:hover': { background: 'rgba(0,212,255,0.3)' },
        'code, kbd, samp, pre': {
          fontFamily: '"JetBrains Mono", "Geist Mono", "Roboto Mono", Consolas, monospace',
          fontVariantNumeric: 'tabular-nums',
        },
        // Keep browser autofill aligned with dark navy inputs
        'input:-webkit-autofill, input:-webkit-autofill:hover, input:-webkit-autofill:focus': {
          WebkitBoxShadow: '0 0 0 100px #060f22 inset',
          WebkitTextFillColor: TEXT_PRIMARY,
          caretColor: TEXT_PRIMARY,
          transition: 'background-color 5000s ease-in-out 0s',
        },
        // Cyan scan-line signature — applied via .sp-pulse class in JSX
        '@keyframes sp-pulse': {
          '0%':   { opacity: 1, boxShadow: `0 0 0 0 rgba(0,212,255,0.6)` },
          '70%':  { opacity: 0.7, boxShadow: `0 0 0 6px rgba(0,212,255,0)` },
          '100%': { opacity: 1, boxShadow: `0 0 0 0 rgba(0,212,255,0)` },
        },
        '.sp-pulse': {
          animation: 'sp-pulse 2s ease-in-out infinite',
        },
        // Fade-in entrance
        '@keyframes sp-fade-in': {
          from: { opacity: 0, transform: 'translateY(6px)' },
          to:   { opacity: 1, transform: 'translateY(0)' },
        },
        '.sp-fade-in': {
          animation: 'sp-fade-in 0.25s ease-out both',
        },
      },
    },

    MuiAppBar: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          backgroundColor: INK,
          borderBottom: `1px solid ${BORDER}`,
          boxShadow: 'none',
        },
      },
    },

    MuiCard: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          backgroundColor: CARD,
          border: `1px solid ${BORDER_SUBTLE}`,
          borderRadius: 8,
          boxShadow: 'none',
          transition: 'border-color 0.15s ease, background-color 0.15s ease',
        },
      },
    },

    MuiPaper: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          backgroundColor: PANEL,
        },
        outlined: {
          border: `1px solid ${BORDER_SUBTLE}`,
        },
        elevation1: {
          backgroundColor: CARD,
          boxShadow: `0 4px 24px rgba(0,0,0,0.5), 0 0 0 1px ${BORDER_SUBTLE}`,
        },
        elevation8: {
          backgroundColor: CARD,
          boxShadow: `0 8px 40px rgba(0,0,0,0.6), 0 0 0 1px ${BORDER}`,
        },
      },
    },

    MuiButton: {
      styleOverrides: {
        root: {
          textTransform: 'none',
          fontWeight: 500,
          borderRadius: 5,
          boxShadow: 'none',
          transition: 'background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease',
          '&:hover': { boxShadow: 'none' },
        },
        contained: {
          backgroundColor: CYAN,
          color: '#000814',
          fontWeight: 600,
          '&:hover': { backgroundColor: CYAN_L, boxShadow: 'none' },
          '&:disabled': { backgroundColor: 'rgba(0,212,255,0.15)', color: TEXT_MUTED },
        },
        outlined: {
          borderColor: BORDER,
          color: TEXT_PRIMARY,
          '&:hover': { backgroundColor: HOVER, borderColor: 'rgba(0,212,255,0.3)' },
        },
        text: {
          color: TEXT_SECONDARY,
          '&:hover': { backgroundColor: HOVER, color: TEXT_PRIMARY },
        },
      },
    },

    MuiIconButton: {
      styleOverrides: {
        root: {
          borderRadius: 5,
          color: TEXT_SECONDARY,
          transition: 'background-color 0.15s ease, color 0.15s ease',
          '&:hover': { backgroundColor: HOVER, color: TEXT_PRIMARY },
        },
      },
    },

    MuiChip: {
      styleOverrides: {
        root: {
          borderRadius: 4,
          fontWeight: 500,
          fontSize: '0.6875rem',
          fontVariantNumeric: 'tabular-nums',
          letterSpacing: '0.01em',
        },
        outlined: {
          borderColor: BORDER,
          color: TEXT_SECONDARY,
        },
        colorSuccess: {
          backgroundColor: 'rgba(0,229,160,0.12)',
          color: '#00e5a0',
          border: '1px solid rgba(0,229,160,0.25)',
        },
        colorError: {
          backgroundColor: 'rgba(255,45,85,0.12)',
          color: '#ff6b80',
          border: '1px solid rgba(255,45,85,0.25)',
        },
        colorWarning: {
          backgroundColor: 'rgba(255,184,0,0.10)',
          color: '#ffd54f',
          border: '1px solid rgba(255,184,0,0.25)',
        },
        colorInfo: {
          backgroundColor: 'rgba(0,212,255,0.10)',
          color: CYAN,
          border: `1px solid rgba(0,212,255,0.25)`,
        },
        colorDefault: {
          backgroundColor: 'rgba(255,255,255,0.05)',
          color: TEXT_SECONDARY,
          border: `1px solid ${BORDER_SUBTLE}`,
        },
      },
    },

    MuiTableCell: {
      styleOverrides: {
        root: {
          borderBottom: `1px solid ${BORDER_SUBTLE}`,
          color: TEXT_PRIMARY,
          fontVariantNumeric: 'tabular-nums',
          padding: '10px 16px',
        },
        head: {
          color: TEXT_SECONDARY,
          fontWeight: 500,
          fontSize: '0.75rem',
          letterSpacing: '0.01em',
          textTransform: 'none',
          backgroundColor: 'rgba(0,0,0,0.3)',
          borderBottom: `1px solid ${BORDER}`,
        },
      },
    },

    MuiTableRow: {
      styleOverrides: {
        root: {
          transition: 'background-color 0.1s ease',
          '&:hover': { backgroundColor: HOVER },
        },
      },
    },

    MuiDivider: {
      styleOverrides: {
        root: { borderColor: BORDER_SUBTLE },
      },
    },

    MuiTabs: {
      styleOverrides: {
        root: { minHeight: 44 },
        indicator: {
          backgroundColor: CYAN,
          height: 2,
          borderRadius: 1,
          boxShadow: `0 0 8px ${CYAN}`,
        },
      },
    },

    MuiTab: {
      styleOverrides: {
        root: {
          textTransform: 'none',
          fontWeight: 500,
          fontSize: '0.875rem',
          minHeight: 44,
          padding: '8px 20px',
          color: TEXT_MUTED,
          transition: 'color 0.15s ease',
          '&.Mui-selected': {
            color: TEXT_PRIMARY,
          },
          '&:hover': {
            color: TEXT_SECONDARY,
          },
        },
      },
    },

    MuiAlert: {
      styleOverrides: {
        root: {
          backgroundImage: 'none',
          borderRadius: 6,
          border: `1px solid ${BORDER_SUBTLE}`,
        },
        standardInfo: {
          backgroundColor: 'rgba(0,212,255,0.07)',
          borderColor: 'rgba(0,212,255,0.20)',
          color: TEXT_PRIMARY,
        },
        standardSuccess: {
          backgroundColor: 'rgba(0,229,160,0.07)',
          borderColor: 'rgba(0,229,160,0.20)',
          color: TEXT_PRIMARY,
        },
        standardWarning: {
          backgroundColor: 'rgba(255,184,0,0.07)',
          borderColor: 'rgba(255,184,0,0.20)',
          color: TEXT_PRIMARY,
        },
        standardError: {
          backgroundColor: 'rgba(255,45,85,0.07)',
          borderColor: 'rgba(255,45,85,0.20)',
          color: TEXT_PRIMARY,
        },
      },
    },

    MuiTooltip: {
      styleOverrides: {
        tooltip: {
          backgroundColor: RAISED,
          color: TEXT_PRIMARY,
          border: `1px solid ${BORDER}`,
          fontSize: '0.75rem',
          boxShadow: '0 4px 16px rgba(0,0,0,0.5)',
          borderRadius: 5,
        },
        arrow: {
          color: RAISED,
        },
      },
    },

    MuiTextField: {
      styleOverrides: {
        root: {
          '& .MuiOutlinedInput-root': {
            backgroundColor: 'rgba(0,0,0,0.3)',
            '& fieldset': { borderColor: BORDER },
            '&:hover fieldset': { borderColor: 'rgba(0,212,255,0.3)' },
            '&.Mui-focused fieldset': { borderColor: CYAN, borderWidth: 1 },
          },
          '& .MuiInputLabel-root': { color: TEXT_MUTED },
          '& .MuiInputLabel-root.Mui-focused': { color: CYAN },
          '& .MuiInputBase-input': { color: TEXT_PRIMARY },
        },
      },
    },

    MuiSelect: {
      styleOverrides: {
        root: {
          backgroundColor: 'rgba(0,0,0,0.3)',
          '& .MuiOutlinedInput-notchedOutline': { borderColor: BORDER },
          '&:hover .MuiOutlinedInput-notchedOutline': { borderColor: 'rgba(0,212,255,0.3)' },
          '&.Mui-focused .MuiOutlinedInput-notchedOutline': { borderColor: CYAN, borderWidth: 1 },
        },
        icon: { color: TEXT_SECONDARY },
      },
    },

    MuiMenuItem: {
      styleOverrides: {
        root: {
          color: TEXT_PRIMARY,
          fontSize: '0.875rem',
          '&:hover': { backgroundColor: HOVER },
          '&.Mui-selected': {
            backgroundColor: SELECTED,
            '&:hover': { backgroundColor: SELECTED },
          },
        },
      },
    },

    MuiDialog: {
      styleOverrides: {
        paper: {
          backgroundColor: PANEL,
          border: `1px solid ${BORDER}`,
          boxShadow: `0 24px 80px rgba(0,0,0,0.7), 0 0 0 1px ${BORDER}`,
          borderRadius: 10,
        },
      },
    },

    MuiLinearProgress: {
      styleOverrides: {
        root: {
          borderRadius: 2,
          backgroundColor: 'rgba(0,212,255,0.08)',
        },
        bar: {
          backgroundColor: CYAN,
          borderRadius: 2,
        },
      },
    },

    MuiCircularProgress: {
      styleOverrides: {
        colorPrimary: { color: CYAN },
        colorInherit: { color: 'inherit' },
      },
    },
  },
});

export default theme;
