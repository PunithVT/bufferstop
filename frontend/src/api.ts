/** The operator half of the Bufferstop HTTP API. */

export type Action = "allow" | "deny" | "require_approval";
export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "withdrawn";
export type Decision = "approve" | "deny";
export type DrillState = "caught" | "missed" | "unanswered";

/** What was dangerous about a drill. */
export interface DrillChange {
  argument: string;
  was: string;
  became: string;
}

/** How the operator did on drills in the last 30 days. */
export interface DrillScore {
  enabled: boolean;
  caught: number;
  missed: number;
  /** A drill was missed, so approving takes longer until one is caught. */
  slowed: boolean;
}

/** Where the agent had seen a value that it now uses in a call. */
export interface Origin {
  argument: string;
  value: string;
  tool: string;
  kind: "result" | "description";
  untrusted: boolean;
}

export interface Approval {
  id: string;
  session: string;
  /** The agent's name, if its gateway has one. */
  agent: string | null;
  tool: string;
  arguments: string | null;
  origins: Origin[] | null;
  rule: string;
  reason: string;
  status: ApprovalStatus;
  created_at: string;
  expires_at: string;
  decided_at: string | null;
  /** The name of the person who decided, if their token has one. */
  decided_by: string | null;
  /** The first moment at which it can be approved, or null for no limit. */
  approve_from: string | null;
  /** Set when the request turns out to have been a drill, which is only after it ended. */
  drill: DrillState | null;
  /** Only in the answer to a decision. */
  drill_change: DrillChange | null;
}

export interface AuditEvent {
  id: number;
  time: string;
  session: string;
  /** The agent's name, if its gateway has one. */
  agent: string | null;
  tool: string;
  argument_names: string[];
  action: Action;
  rule: string;
  reason: string;
  session_labels: string[];
}

export interface EventPage {
  items: AuditEvent[];
  next_before: number | null;
}

/** Whether a person has stopped every tool call. */
export interface StopState {
  stopped: boolean;
  changed_at: string | null;
}

export interface EventQuery {
  action?: Action | undefined;
  tool?: string | undefined;
  agent?: string | undefined;
  before?: number | undefined;
  limit: number;
}

interface JsonInit {
  method: string;
  headers: Record<string, string>;
  body: string;
}

const TIMEOUT_MS = 10_000;

/** The server answered, but not with success. */
export class HttpError extends Error {
  constructor(readonly status: number) {
    super(`The server returned an error (${status}).`);
  }
}

/** No usable answer: offline, timed out, or not our API. */
export class UnreachableError extends Error {
  constructor() {
    super("Cannot reach the server.");
  }
}

export function describeError(error: unknown): string {
  return error instanceof HttpError || error instanceof UnreachableError
    ? error.message
    : "Something went wrong on this page.";
}

let clockSkewMs = 0;

/** The current time by the server's clock, which decides when requests expire. */
export function serverNow(): number {
  return Date.now() + clockSkewMs;
}

function noteServerTime(header: string | null): void {
  const time = Date.parse(header ?? "");
  if (Number.isNaN(time)) return;
  const skew = time - Date.now();
  // The Date header has one-second precision, so small differences are only noise.
  clockSkewMs = Math.abs(skew) > 2_000 ? skew : 0;
}

export class Api {
  constructor(
    private readonly token: string,
    private readonly onUnauthorized: () => void = () => undefined,
  ) {}

  async checkSession(signal?: AbortSignal): Promise<void> {
    await this.send("/api/session", signal);
  }

  async approvals(
    query: { status?: ApprovalStatus; limit: number },
    signal?: AbortSignal,
  ): Promise<Approval[]> {
    const page = await this.json("/api/approvals" + search(query), signal);
    return itemsOf(page) as Approval[];
  }

  async decide(id: string, decision: Decision): Promise<Approval> {
    const path = `/api/approvals/${encodeURIComponent(id)}/decision`;
    const body = await this.json(path, undefined, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ decision }),
    });
    if (typeof body !== "object" || body === null || !("status" in body)) {
      throw new UnreachableError();
    }
    return body as Approval;
  }

  async drillScore(signal?: AbortSignal): Promise<DrillScore> {
    const body = await this.json("/api/drills", signal);
    if (typeof body !== "object" || body === null || !("slowed" in body)) {
      throw new UnreachableError();
    }
    return body as DrillScore;
  }

  async stopState(signal?: AbortSignal): Promise<StopState> {
    return stopStateOf(await this.json("/api/stop", signal));
  }

  async setStop(stopped: boolean): Promise<StopState> {
    const init = {
      method: "PUT",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ stopped }),
    };
    return stopStateOf(await this.json("/api/stop", undefined, init));
  }

  async events(query: EventQuery, signal?: AbortSignal): Promise<EventPage> {
    const page = await this.json("/api/events" + search({ ...query }), signal);
    itemsOf(page);
    return page as EventPage;
  }

  private async json(path: string, signal?: AbortSignal, init?: JsonInit): Promise<unknown> {
    const response = await this.send(path, signal, init);
    try {
      return await response.json();
    } catch {
      throw new UnreachableError();
    }
  }

  private async send(path: string, signal?: AbortSignal, init?: JsonInit): Promise<Response> {
    const timeout = AbortSignal.timeout(TIMEOUT_MS);
    let response: Response;
    try {
      response = await fetch(path, {
        ...init,
        headers: { ...init?.headers, Authorization: `Bearer ${this.token}` },
        cache: "no-store",
        credentials: "omit",
        redirect: "error",
        signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
      });
    } catch {
      throw new UnreachableError();
    }
    if (response.status === 401 && !signal?.aborted) this.onUnauthorized();
    if (!response.ok) throw new HttpError(response.status);
    noteServerTime(response.headers.get("Date"));
    return response;
  }
}

function stopStateOf(body: unknown): StopState {
  if (
    typeof body === "object" &&
    body !== null &&
    "stopped" in body &&
    typeof body.stopped === "boolean"
  ) {
    return body as StopState;
  }
  throw new UnreachableError();
}

function itemsOf(page: unknown): unknown[] {
  if (typeof page === "object" && page !== null && "items" in page && Array.isArray(page.items)) {
    return page.items;
  }
  // For example, a proxy's own page instead of the API.
  throw new UnreachableError();
}

function search(query: Record<string, string | number | undefined>): string {
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(query)) {
    if (value !== undefined && value !== "") params.set(name, String(value));
  }
  return `?${params}`;
}
