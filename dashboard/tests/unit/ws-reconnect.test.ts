import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  IncidentStreamClient,
  WS_KEEPALIVE_MS,
  computeReconnectDelayMs,
  type SocketLike,
  type StreamConnectionStatus,
} from "@/lib/ws/incident-stream";
import { TelemetryStreamClient } from "@/lib/ws/telemetry-stream";

class FakeSocket implements SocketLike {
  readyState = 1;
  readonly url: string;
  readonly sent: string[] = [];
  closedWith: { code?: number; reason?: string } | null = null;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: { data: unknown }) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onclose: ((ev: { code: number; reason?: string }) => void) | null = null;

  constructor(url: string) {
    this.url = url;
  }

  send(data: string): void {
    this.sent.push(data);
  }

  close(code?: number, reason?: string): void {
    this.closedWith = { code, reason };
    this.readyState = 3;
  }

  emitOpen(): void {
    this.onopen?.(new Event("open"));
  }

  emitJson(payload: unknown): void {
    this.onmessage?.({ data: JSON.stringify(payload) });
  }

  emitClose(code: number, reason = ""): void {
    this.readyState = 3;
    this.onclose?.({ code, reason });
  }
}

describe("computeReconnectDelayMs", () => {
  it("applies bounded exponential backoff with jitter", () => {
    expect(computeReconnectDelayMs(0, 0.5)).toBe(1000);
    expect(computeReconnectDelayMs(1, 0.5)).toBe(2000);
    expect(computeReconnectDelayMs(2, 0.5)).toBe(4000);
    // Capped at 30s * 1.2 max jitter = 36s
    expect(computeReconnectDelayMs(20, 1.0)).toBeLessThanOrEqual(36_000);
    expect(computeReconnectDelayMs(20, 0.0)).toBeGreaterThanOrEqual(24_000);
  });
});

describe("IncidentStreamClient with fake socket", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("authenticates via first message (never query string), pings on keepalive, and reconnects on close", () => {
    const sockets: FakeSocket[] = [];
    const statuses: StreamConnectionStatus[] = [];
    const authCalls: boolean[] = [];
    const events: unknown[] = [];
    const onAuthFailure = vi.fn();

    const client = new IncidentStreamClient(
      {
        getToken: () => "jwt-secret-token",
        onStatus: (s) => statuses.push(s),
        onAuthenticated: (isReconnect) => authCalls.push(isReconnect),
        onEvent: (ev) => events.push(ev),
        onAuthFailure,
        createSocket: (url) => {
          const sock = new FakeSocket(url);
          sockets.push(sock);
          return sock;
        },
      },
      "ws://127.0.0.1:8000/api/v1/incidents/stream"
    );

    client.start();
    expect(sockets).toHaveLength(1);
    expect(sockets[0]!.url).not.toContain("token=");
    expect(sockets[0]!.url).not.toContain("jwt-secret-token");

    sockets[0]!.emitOpen();
    expect(JSON.parse(sockets[0]!.sent[0]!)).toEqual({
      type: "auth",
      token: "jwt-secret-token",
    });

    sockets[0]!.emitJson({ type: "auth_ok" });
    expect(statuses).toContain("connected");
    expect(authCalls).toEqual([false]);

    // Keepalive ping fires after WS_KEEPALIVE_MS
    vi.advanceTimersByTime(WS_KEEPALIVE_MS);
    expect(JSON.parse(sockets[0]!.sent[1]!)).toEqual({ type: "ping" });

    // Deliver incident event
    sockets[0]!.emitJson({
      type: "incident_event",
      event: {
        incident_id: 42,
        service: "demo-app",
        status: "DETECTED",
        severity: "SEV-2",
        action: "created",
      },
    });
    expect(events).toHaveLength(1);

    // Drop connection (1006) -> transitions to reconnecting and opens socket #2
    sockets[0]!.emitClose(1006, "Abnormal closure");
    expect(statuses[statuses.length - 1]).toBe("reconnecting");

    vi.advanceTimersByTime(2000);
    expect(sockets).toHaveLength(2);
    sockets[1]!.emitOpen();
    sockets[1]!.emitJson({ type: "auth_ok" });
    expect(authCalls).toEqual([false, true]);
    expect(onAuthFailure).not.toHaveBeenCalled();

    client.stop();
  });

  it("stops reconnecting and triggers onAuthFailure on close code 1008", () => {
    const sockets: FakeSocket[] = [];
    const onAuthFailure = vi.fn();

    const client = new IncidentStreamClient(
      {
        getToken: () => "bad-token",
        onStatus: vi.fn(),
        onAuthenticated: vi.fn(),
        onEvent: vi.fn(),
        onAuthFailure,
        createSocket: (url) => {
          const sock = new FakeSocket(url);
          sockets.push(sock);
          return sock;
        },
      },
      "ws://127.0.0.1:8000/api/v1/incidents/stream"
    );

    client.start();
    sockets[0]!.emitOpen();
    sockets[0]!.emitClose(1008, "Authentication failed");

    expect(onAuthFailure).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(60_000);
    expect(sockets).toHaveLength(1);
  });
});

describe("TelemetryStreamClient with fake socket", () => {
  beforeEach(() => {
    vi.useFakeTimers();
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it("authenticates via first message, replies pong to server ping, and reconnects after disconnect", () => {
    const sockets: FakeSocket[] = [];
    const authCalls: boolean[] = [];

    const client = new TelemetryStreamClient(
      {
        getToken: () => "telemetry-jwt",
        onStatus: vi.fn(),
        onAuthenticated: (isReconnect) => authCalls.push(isReconnect),
        onEvent: vi.fn(),
        onAuthFailure: vi.fn(),
        createSocket: (url) => {
          const sock = new FakeSocket(url);
          sockets.push(sock);
          return sock;
        },
      },
      "ws://127.0.0.1:8000/api/v1/telemetry/stream"
    );

    client.start();
    expect(sockets[0]!.url).not.toContain("token=");
    sockets[0]!.emitOpen();
    expect(JSON.parse(sockets[0]!.sent[0]!)).toEqual({
      type: "auth",
      token: "telemetry-jwt",
    });

    sockets[0]!.emitJson({ type: "auth_ok" });
    sockets[0]!.emitJson({ type: "ping" });
    expect(JSON.parse(sockets[0]!.sent[1]!)).toEqual({ type: "pong" });

    sockets[0]!.emitClose(1006);
    vi.advanceTimersByTime(2000);
    expect(sockets).toHaveLength(2);
    sockets[1]!.emitOpen();
    sockets[1]!.emitJson({ type: "auth_ok" });
    expect(authCalls).toEqual([false, true]);

    client.stop();
  });
});
