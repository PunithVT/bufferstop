import { vi } from "vitest";

import type { Approval, AuditEvent, DrillChange, DrillScore, StopState } from "../api";

export const TOKEN = "operator-token";

export function approval(id: string, change: Partial<Approval> = {}): Approval {
  return {
    id,
    session: "0a1b2c3d-4e5f-6789",
    agent: null,
    tool: `tool_${id}`,
    arguments: `{"id": "${id}"}`,
    origins: [],
    rule: "tool_requires_approval",
    reason: "Tool requires human approval.",
    status: "pending",
    created_at: new Date(Date.now()).toISOString(),
    expires_at: new Date(Date.now() + 300_000).toISOString(),
    decided_at: null,
    decided_by: null,
    approve_from: null,
    drill: null,
    drill_change: null,
    ...change,
  };
}

export function auditEvent(id: number, change: Partial<AuditEvent> = {}): AuditEvent {
  return {
    id,
    time: "2026-01-01T10:00:00+00:00",
    session: "s1",
    agent: null,
    tool: `tool_${id}`,
    argument_names: ["to"],
    action: "allow",
    rule: "tool_allowed",
    reason: "Allowed by the policy.",
    session_labels: [],
    ...change,
  };
}

export interface Call {
  method: string;
  url: URL;
  body: unknown;
}

/** An in-memory stand-in for the operator API, installed as `fetch`. */
export class FakeServer {
  approvals: Approval[] = [];
  events: AuditEvent[] = [];
  stop: StopState = { stopped: false, changed_at: null };
  drillScore: DrillScore = { enabled: false, caught: 0, missed: 0, slowed: false };
  /** The requests that are drills, by id. */
  drills = new Map<string, DrillChange>();
  calls: Call[] = [];
  offline = false;
  token = TOKEN;
  /** Replaces the normal answer when it returns a response. */
  intercept: (call: Call) => Response | Promise<Response> | undefined = () => undefined;

  constructor() {
    vi.stubGlobal("fetch", (path: string, init: RequestInit) => this.handle(path, init));
  }

  private async handle(path: string, init: RequestInit): Promise<Response> {
    const call: Call = {
      method: init.method ?? "GET",
      url: new URL(path, "http://test"),
      body: typeof init.body === "string" ? JSON.parse(init.body) : null,
    };
    this.calls.push(call);
    if (this.offline) throw new TypeError("Failed to fetch");
    const replaced = await this.intercept(call);
    if (replaced) return replaced;
    if (new Headers(init.headers).get("Authorization") !== `Bearer ${this.token}`) {
      return json(401, { detail: "Unauthorized" });
    }
    return this.answer(call);
  }

  private answer({ url, body, method }: Call): Response {
    if (url.pathname === "/api/session") return new Response(null, { status: 204 });
    if (url.pathname === "/api/stop") {
      if (method === "PUT") {
        const { stopped } = body as { stopped: boolean };
        this.stop = { stopped, changed_at: new Date(Date.now()).toISOString() };
      }
      return json(200, this.stop);
    }
    if (url.pathname === "/api/drills") return json(200, this.drillScore);
    const limit = Number(url.searchParams.get("limit") ?? 50);

    if (url.pathname === "/api/approvals") {
      const status = url.searchParams.get("status");
      const items = this.approvals.filter((item) => status === null || item.status === status);
      if (status !== "pending") items.reverse();
      return json(200, { items: items.slice(0, limit) });
    }

    if (url.pathname === "/api/events") {
      const before = Number(url.searchParams.get("before") ?? Infinity);
      const action = url.searchParams.get("action");
      const tool = url.searchParams.get("tool");
      const agent = url.searchParams.get("agent");
      const matches = this.events
        .filter((event) => event.id < before)
        .filter((event) => action === null || event.action === action)
        .filter((event) => tool === null || event.tool === tool)
        .filter((event) => agent === null || event.agent === agent)
        .sort((a, b) => b.id - a.id);
      const items = matches.slice(0, limit);
      const more = matches.length > limit;
      return json(200, { items, next_before: more ? items.at(-1)?.id : null });
    }

    const id = /^\/api\/approvals\/([^/]+)\/decision$/.exec(url.pathname)?.[1];
    const found = this.approvals.find((item) => item.id === id);
    if (!found) return json(404, { detail: "Unknown approval" });
    if (found.status !== "pending") return json(409, { detail: "Already decided" });
    found.status = (body as { decision: string }).decision === "approve" ? "approved" : "denied";
    found.decided_at = new Date(Date.now()).toISOString();
    const change = this.drills.get(found.id);
    if (change === undefined) return json(200, found);
    found.drill = found.status === "denied" ? "caught" : "missed";
    this.drillScore[found.drill] += 1;
    this.drillScore.slowed = found.drill === "missed";
    return json(200, { ...found, drill_change: change });
  }
}

export function json(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status });
}
