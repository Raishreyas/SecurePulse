import React, { createContext, useContext, useState, useEffect, useCallback } from 'react';
import { loginApi, getCurrentUserApi, setAuthToken, setOnUnauthorized } from '../api/client';

const AuthContext = createContext(null);

export function AuthProvider({ children }) {
  // Purely in-memory React state (never written to localStorage or sessionStorage)
  const [accessToken, setAccessToken] = useState(null);
  const [user, setUser] = useState(null);
  const [isLoading, setIsLoading] = useState(false);

  const logout = useCallback(() => {
    setAuthToken(null);
    setAccessToken(null);
    setUser(null);
  }, []);

  // Register the 401 callback with the API client so expired tokens automatically trigger clean logout
  useEffect(() => {
    setOnUnauthorized(() => {
      logout();
    });
    return () => {
      setOnUnauthorized(null);
    };
  }, [logout]);

  const login = useCallback(async (username, password) => {
    setIsLoading(true);
    try {
      // 1. Request access token
      const tokenData = await loginApi(username, password);
      const token = tokenData?.access_token;
      if (!token) {
        throw new Error('Authentication failed: Missing token in response.');
      }

      // 2. Set token in client memory to authenticate the profile request
      setAuthToken(token);

      // 3. Fetch current user profile to verify token and load user identity
      try {
        const userData = await getCurrentUserApi();
        setAccessToken(token);
        setUser(userData);
        return { success: true, user: userData };
      } catch (profileErr) {
        // If profile fetch fails, rollback token immediately
        setAuthToken(null);
        setAccessToken(null);
        setUser(null);
        throw profileErr;
      }
    } finally {
      setIsLoading(false);
    }
  }, []);

  const value = {
    accessToken,
    user,
    isAuthenticated: Boolean(accessToken && user),
    isLoading,
    login,
    logout,
  };

  return (
    <AuthContext.Provider value={value}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth() {
  const context = useContext(AuthContext);
  if (!context) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}

