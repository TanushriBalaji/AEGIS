"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from "react";
import { useRouter } from "next/navigation";

import { ApiError, apiClient, configureApiAuth } from "@/lib/api/client";
import type { AuthUser } from "@/lib/api/types";

const SESSION_TOKEN_KEY = "aegis_auth_token";

export interface AuthContextValue {
  user: AuthUser | null;
  token: string | null;
  isLoading: boolean;
  isAuthenticated: boolean;
  isAdmin: boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => void;
  expireSession: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function readSessionToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    const val = window.sessionStorage.getItem(SESSION_TOKEN_KEY);
    return val && val.trim() ? val.trim() : null;
  } catch {
    return null;
  }
}

function writeSessionToken(token: string | null): void {
  if (typeof window === "undefined") return;
  try {
    if (token) {
      window.sessionStorage.setItem(SESSION_TOKEN_KEY, token);
    } else {
      window.sessionStorage.removeItem(SESSION_TOKEN_KEY);
    }
  } catch {
    // Ignore storage quota or private-mode restrictions; memory token remains active.
  }
}

export function AuthProvider({ children }: { children: ReactNode }) {
  const router = useRouter();
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  const tokenRef = useRef<string | null>(null);

  const clearAuth = useCallback(() => {
    tokenRef.current = null;
    setToken(null);
    setUser(null);
    writeSessionToken(null);
  }, []);

  const expireSession = useCallback(() => {
    clearAuth();
    router.replace("/login?reason=expired");
  }, [clearAuth, router]);

  const logout = useCallback(() => {
    clearAuth();
    router.replace("/login");
  }, [clearAuth, router]);

  useEffect(() => {
    configureApiAuth({
      getToken: () => tokenRef.current,
      onUnauthorized: expireSession,
    });
  }, [expireSession]);

  useEffect(() => {
    const controller = new AbortController();
    const existing = readSessionToken();
    if (!existing) {
      setIsLoading(false);
      return;
    }

    tokenRef.current = existing;
    setToken(existing);

    apiClient
      .getMe(controller.signal, existing)
      .then((me) => {
        if (!controller.signal.aborted) {
          setUser(me);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted) return;
        clearAuth();
        if (err instanceof ApiError && err.status === 401) {
          router.replace("/login?reason=expired");
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) {
          setIsLoading(false);
        }
      });

    return () => controller.abort();
  }, [clearAuth, router]);

  const login = useCallback(
    async (email: string, password: string) => {
      const tokenResp = await apiClient.login(email, password);
      const nextToken = tokenResp.access_token;
      const me = await apiClient.getMe(undefined, nextToken);
      tokenRef.current = nextToken;
      setToken(nextToken);
      setUser(me);
      writeSessionToken(nextToken);
      router.replace("/");
    },
    [router]
  );

  const value = useMemo<AuthContextValue>(
    () => ({
      user,
      token,
      isLoading,
      isAuthenticated: Boolean(user && token),
      isAdmin: user?.role === "admin",
      login,
      logout,
      expireSession,
    }),
    [user, token, isLoading, login, logout, expireSession]
  );

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within an AuthProvider");
  }
  return ctx;
}
