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

import { useAuth } from "@/lib/auth/auth-context";
import {
  IncidentStreamClient,
  MAX_LIVE_BUFFER,
  type IncidentLiveSummary,
  type StreamConnectionStatus,
} from "./incident-stream";

type EventSubscriber = (event: IncidentLiveSummary) => void;

export interface IncidentStreamContextValue {
  status: StreamConnectionStatus;
  events: IncidentLiveSummary[];
  lastEventAt: string | null;
  reconnectGeneration: number;
  subscribe: (listener: EventSubscriber) => () => void;
}

const IncidentStreamContext = createContext<IncidentStreamContextValue | null>(
  null
);

export function IncidentStreamProvider({ children }: { children: ReactNode }) {
  const { token, isAuthenticated, expireSession } = useAuth();
  const [status, setStatus] = useState<StreamConnectionStatus>("idle");
  const [events, setEvents] = useState<IncidentLiveSummary[]>([]);
  const [lastEventAt, setLastEventAt] = useState<string | null>(null);
  const [reconnectGeneration, setReconnectGeneration] = useState(0);

  const tokenRef = useRef<string | null>(token);
  tokenRef.current = token;
  const subscribersRef = useRef<Set<EventSubscriber>>(new Set());

  const subscribe = useCallback((listener: EventSubscriber) => {
    subscribersRef.current.add(listener);
    return () => {
      subscribersRef.current.delete(listener);
    };
  }, []);

  useEffect(() => {
    if (!isAuthenticated || !token) {
      setStatus("idle");
      setEvents([]);
      setLastEventAt(null);
      return;
    }

    const client = new IncidentStreamClient({
      getToken: () => tokenRef.current,
      onStatus: setStatus,
      onAuthenticated: (isReconnect) => {
        if (isReconnect) {
          setReconnectGeneration((prev) => prev + 1);
        }
      },
      onEvent: (event) => {
        setLastEventAt(event.received_at);
        setEvents((prev) => [event, ...prev].slice(0, MAX_LIVE_BUFFER));
        for (const listener of subscribersRef.current) {
          listener(event);
        }
      },
      onAuthFailure: () => {
        expireSession();
      },
    });

    client.start();
    return () => {
      client.stop();
    };
  }, [isAuthenticated, token, expireSession]);

  const value = useMemo<IncidentStreamContextValue>(
    () => ({
      status,
      events,
      lastEventAt,
      reconnectGeneration,
      subscribe,
    }),
    [status, events, lastEventAt, reconnectGeneration, subscribe]
  );

  return (
    <IncidentStreamContext.Provider value={value}>
      {children}
    </IncidentStreamContext.Provider>
  );
}

export function useIncidentStream(): IncidentStreamContextValue {
  const ctx = useContext(IncidentStreamContext);
  if (!ctx) {
    throw new Error(
      "useIncidentStream must be used within an IncidentStreamProvider"
    );
  }
  return ctx;
}
