export type IncidentLiveAction =
  | "created"
  | "updated"
  | "severity_changed"
  | "evidence_added"
  | "acknowledged"
  | "assigned"
  | "resolved"
  | "closed"
  | "reopened";

export interface IncidentLiveSummary {
  incident_id: number;
  incident_key?: string;
  service: string;
  rule_id?: string;
  status: string;
  severity: string;
  action: string;
  last_seen_at?: string;
  received_at: string;
}

export type StreamConnectionStatus =
  | "idle"
  | "connecting"
  | "connected"
  | "reconnecting"
  | "disconnected";

export const MAX_LIVE_BUFFER = 200;
export const WS_KEEPALIVE_MS = 45_000;
export const WS_BASE_RECONNECT_MS = 1_000;
export const WS_MAX_RECONNECT_MS = 30_000;

export function computeReconnectDelayMs(
  attempt: number,
  randomFactor = Math.random()
): number {
  const exp = Math.min(
    WS_MAX_RECONNECT_MS,
    WS_BASE_RECONNECT_MS * Math.pow(2, Math.max(0, attempt))
  );
  // +/- 20% jitter so reconnecting tabs do not stampede.
  const jitter = 0.8 + randomFactor * 0.4;
  return Math.round(exp * jitter);
}

export function getIncidentWsUrl(): string {
  const base = (
    process.env.NEXT_PUBLIC_WS_BASE_URL ?? "ws://127.0.0.1:8000"
  ).replace(/\/+$/, "");
  return `${base}/api/v1/incidents/stream`;
}

export function parseIncidentLiveEvent(raw: unknown): IncidentLiveSummary | null {
  if (typeof raw !== "object" || raw === null) return null;
  const rec = raw as Record<string, unknown>;
  if (
    typeof rec.incident_id !== "number" ||
    !Number.isFinite(rec.incident_id) ||
    typeof rec.service !== "string" ||
    typeof rec.status !== "string" ||
    typeof rec.severity !== "string" ||
    typeof rec.action !== "string"
  ) {
    return null;
  }
  return {
    incident_id: rec.incident_id,
    incident_key: typeof rec.incident_key === "string" ? rec.incident_key : undefined,
    service: rec.service,
    rule_id: typeof rec.rule_id === "string" ? rec.rule_id : undefined,
    status: rec.status,
    severity: rec.severity,
    action: rec.action,
    last_seen_at: typeof rec.last_seen_at === "string" ? rec.last_seen_at : undefined,
    received_at: new Date().toISOString(),
  };
}

export interface SocketLike {
  readyState: number;
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((ev: Event) => void) | null;
  onmessage: ((ev: { data: unknown }) => void) | null;
  onerror: ((ev: Event) => void) | null;
  onclose: ((ev: { code: number; reason?: string }) => void) | null;
}

export interface IncidentSocketCallbacks {
  getToken: () => string | null;
  onStatus: (status: StreamConnectionStatus) => void;
  onAuthenticated: (isReconnect: boolean) => void;
  onEvent: (event: IncidentLiveSummary) => void;
  onAuthFailure: () => void;
  createSocket?: (url: string) => SocketLike;
}

export class IncidentStreamClient {
  private socket: SocketLike | null = null;
  private keepaliveTimer: ReturnType<typeof setInterval> | null = null;
  private reconnectTimer: ReturnType<typeof setTimeout> | null = null;
  private attempt = 0;
  private hasConnectedOnce = false;
  private stopped = false;
  private readonly url: string;
  private readonly cb: IncidentSocketCallbacks;

  constructor(callbacks: IncidentSocketCallbacks, url = getIncidentWsUrl()) {
    this.cb = callbacks;
    this.url = url;
  }

  start(): void {
    this.stopped = false;
    this.connect();
  }

  stop(): void {
    this.stopped = true;
    this.clearTimers();
    if (this.socket) {
      const sock = this.socket;
      this.socket = null;
      sock.onopen = null;
      sock.onmessage = null;
      sock.onerror = null;
      sock.onclose = null;
      try {
        sock.close(1000, "Client closed");
      } catch {
        // Ignore close errors on already-closed sockets.
      }
    }
    this.cb.onStatus("idle");
  }

  private clearTimers(): void {
    if (this.keepaliveTimer !== null) {
      clearInterval(this.keepaliveTimer);
      this.keepaliveTimer = null;
    }
    if (this.reconnectTimer !== null) {
      clearTimeout(this.reconnectTimer);
      this.reconnectTimer = null;
    }
  }

  private connect(): void {
    if (this.stopped) return;
    const token = this.cb.getToken();
    if (!token) {
      this.cb.onStatus("idle");
      return;
    }

    this.clearTimers();
    this.cb.onStatus(this.hasConnectedOnce ? "reconnecting" : "connecting");

    const factory: (target: string) => SocketLike =
      this.cb.createSocket ?? ((target: string) => new WebSocket(target) as unknown as SocketLike);
    const ws: SocketLike = factory(this.url);
    this.socket = ws;

    ws.onopen = () => {
      if (this.stopped || this.socket !== ws) return;
      const currentToken = this.cb.getToken();
      if (!currentToken) {
        ws.close(1000, "No token");
        return;
      }
      // First-message auth only; never put JWT in query string.
      ws.send(JSON.stringify({ type: "auth", token: currentToken }));
    };

    ws.onmessage = (ev) => {
      if (this.stopped || this.socket !== ws) return;
      if (typeof ev.data !== "string") return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(ev.data);
      } catch {
        return;
      }
      if (typeof parsed !== "object" || parsed === null) return;
      const frame = parsed as Record<string, unknown>;
      const type = frame.type;

      if (type === "auth_ok") {
        const wasReconnect = this.hasConnectedOnce;
        this.hasConnectedOnce = true;
        this.attempt = 0;
        this.cb.onStatus("connected");
        this.cb.onAuthenticated(wasReconnect);
        this.startKeepalive(ws);
      } else if (type === "incident_event") {
        const event = parseIncidentLiveEvent(frame.event);
        if (event) {
          this.cb.onEvent(event);
        }
      } else if (type === "ping") {
        try {
          ws.send(JSON.stringify({ type: "ping" }));
        } catch {
          // Ignore send error; onclose handles reconnect.
        }
      }
    };

    ws.onerror = () => {
      // onclose always follows onerror in browsers and triggers backoff reconnect.
    };

    ws.onclose = (ev) => {
      if (this.socket === ws) {
        this.socket = null;
      }
      this.clearTimers();
      if (this.stopped) return;

      if (ev.code === 1008) {
        this.stopped = true;
        this.cb.onStatus("disconnected");
        this.cb.onAuthFailure();
        return;
      }

      const delay = computeReconnectDelayMs(this.attempt);
      this.attempt += 1;
      this.cb.onStatus("reconnecting");
      this.reconnectTimer = setTimeout(() => {
        this.reconnectTimer = null;
        this.connect();
      }, delay);
    };
  }

  private startKeepalive(ws: SocketLike): void {
    if (this.keepaliveTimer !== null) {
      clearInterval(this.keepaliveTimer);
    }
    this.keepaliveTimer = setInterval(() => {
      if (this.stopped || this.socket !== ws) return;
      try {
        ws.send(JSON.stringify({ type: "ping" }));
      } catch {
        // onclose handles reconnect.
      }
    }, WS_KEEPALIVE_MS);
  }
}
