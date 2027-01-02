import { act, fireEvent, render, screen, within } from "@testing-library/react";
import { beforeEach, expect, test, vi } from "vitest";

import type { Approval } from "../api";
import { App } from "../App";
import { approval, FakeServer, json, TOKEN } from "./fakeServer";

let server: FakeServer;
beforeEach(() => {
  vi.useFakeTimers();
  server = new FakeServer();
  sessionStorage.setItem("bufferstop.operator-token", TOKEN);
});

/** Advances in small steps, because React only renders when each `act` ends. */
async function pass(ms: number): Promise<void> {
  for (let left = ms; left > 0; left -= 100) {
    await act(() => vi.advanceTimersByTimeAsync(Math.min(left, 100)));
  }
}

async function open(): Promise<void> {
  render(<App />);
  await pass(600);
}

function request(tool: string): HTMLElement {
  const item = screen.getByRole("heading", { name: tool }).closest("li");
  if (item === null) throw new Error(`No request for ${tool}`);
  return item;
}

function press(tool: string, name: string): void {
  fireEvent.click(within(request(tool)).getByRole("button", { name }));
}

test("Shows where values came from, untrusted content first", async () => {
  const origin = { argument: "body", value: "C-1001", kind: "result", untrusted: false } as const;
  server.approvals = [
    approval("a", {
      origins: [
        { ...origin, tool: "read_customer" },
        { ...origin, argument: "to", value: "eve@evil.com", tool: "read_page", untrusted: true },
      ],
    }),
    approval("b", { origins: null }),
  ];
  await open();
  const items = within(request("tool_a")).getAllByRole("listitem");
  expect(items.map((item) => item.textContent)).toEqual([
    "eve@evil.com in to came from untrusted content: what read_page returned. Check that it is the right one.",
    "C-1001 in body came from what read_customer returned.",
  ]);
  expect(within(request("tool_b")).queryByRole("list")).not.toBeInTheDocument();
});

test("Names the agent that asks, if it has a name", async () => {
  server.approvals = [approval("a", { agent: "research" }), approval("b")];
  await open();
  expect(request("tool_a")).toHaveTextContent("From agent research, session 0a1b2c3d");
  expect(request("tool_b")).toHaveTextContent("From session 0a1b2c3d");
});

test.each([
  ["Approve", "approve", "Approved"],
  ["Deny", "deny", "Denied"],
])("%s sends the decision once and shows the result in place", async (button, decision, result) => {
  server.approvals = [approval("a"), approval("b")];
  await open();
  expect(document.title).toBe("(2) Bufferstop");
  expect(document.body).toHaveFocus();

  let release = (): void => undefined;
  const held = new Promise<void>((resolve) => (release = resolve));
  server.intercept = ({ method }) =>
    method === "POST" ? held.then(() => undefined as unknown as Response) : undefined;
  const pressed = within(request("tool_a")).getByRole("button", { name: button });
  act(() => {
    pressed.click();
    pressed.click();
  });
  for (const element of within(request("tool_a")).getAllByRole("button")) {
    expect(element).toBeDisabled();
  }
  release();
  await pass(100);

  const posts = server.calls.filter((call) => call.method === "POST");
  expect(posts.map((call) => [call.url.pathname, call.body])).toEqual([
    ["/api/approvals/a/decision", { decision }],
  ]);
  expect(within(request("tool_a")).getByText(result).closest("p")).toHaveFocus();
  expect(within(request("tool_a")).queryByRole("button")).toBeNull();
  expect(document.title).toBe("(1) Bufferstop");

  // It stays above the next request, so that request's buttons do not move.
  await pass(4_000);
  expect(screen.getAllByRole("heading", { name: /^tool_/ })[0]).toHaveTextContent("tool_a");
  const recent = screen.getByRole("region", { name: "Recent decisions" });
  expect(within(recent).getByText("tool_a")).toBeInTheDocument();
});

test("a 409 explains that the decision was not used", async () => {
  server.approvals = [approval("a")];
  await open();
  server.approvals = [approval("a", { status: "denied", decided_at: new Date().toISOString() })];
  press("tool_a", "Approve");
  await pass(100);
  expect(request("tool_a")).toHaveTextContent(
    "Your decision was not used. The request was already denied.",
  );
});

test("a failed decision can be tried again", async () => {
  server.approvals = [approval("a")];
  await open();
  server.intercept = ({ method }) => (method === "POST" ? json(500, {}) : undefined);
  press("tool_a", "Approve");
  await pass(100);
  expect(screen.getByRole("alert")).toHaveTextContent("Decision not confirmed. Try again.");
  server.intercept = () => undefined;
  press("tool_a", "Approve");
  await pass(100);
  expect(within(request("tool_a")).getByText("Approved")).toBeInTheDocument();
});

test("server text is shown as text, with invisible characters made visible", async () => {
  const html = '<img src=x onerror="alert(1)"><b>bold</b>';
  server.approvals = [
    approval("a", { tool: html, reason: html, arguments: `${html}\nsafe\u202Etxt\u200B`, session: html }),
  ];
  await open();
  expect(document.querySelector("main img, main b")).toBeNull();
  expect(screen.getByRole("heading", { name: html })).toBeInTheDocument();
  const block = document.querySelector("pre");
  expect(block).toHaveTextContent("safeU+202EtxtU+200B");
  expect(block?.textContent).toContain(`${html}\n`);
});

test("missing arguments are pointed out", async () => {
  server.approvals = [approval("a", { arguments: null })];
  await open();
  expect(request("tool_a")).toHaveTextContent("did not send the arguments");
});

test("counts down, then removes the buttons at expiry", async () => {
  server.approvals = [
    approval("a", { expires_at: new Date(Date.now() + 65_000).toISOString() }),
  ];
  await open();
  expect(screen.getByRole("timer")).toHaveTextContent("1:05 left");
  await pass(60_000);
  expect(screen.getByRole("timer")).toHaveTextContent("0:05 left");
  await pass(5_000);
  expect(request("tool_a")).toHaveTextContent("Expired without a decision");
  expect(within(request("tool_a")).queryByRole("button")).toBeNull();
  expect(document.title).toBe("Bufferstop");

  // The server may keep listing it for a moment. It must not come back.
  fireEvent.click(screen.getByRole("button", { name: "Clear 1 finished" }));
  await pass(4_000);
  expect(screen.queryByText("tool_a")).toBeNull();
});

test("uses the server's clock for the countdown", async () => {
  const serverTime = Date.now() + 3_600_000;
  const item = approval("a", { expires_at: new Date(serverTime + 90_000).toISOString() });
  server.intercept = ({ url }) =>
    url.pathname === "/api/approvals"
      ? new Response(JSON.stringify({ items: [item] }), {
          headers: { Date: new Date(serverTime).toUTCString() },
        })
      : undefined;
  await open();
  await pass(600);
  expect(screen.getByRole("timer")).toHaveTextContent(/^1:(28|29|30) left$/);
  // Put the shared clock back for the next test.
  server.intercept = () =>
    new Response(JSON.stringify({ items: [] }), { headers: { Date: new Date().toUTCString() } });
  await pass(2_000);
});

test("adds new requests below and announces them once", async () => {
  server.approvals = [approval("a")];
  await open();
  const live = screen.getAllByRole("status")[0];
  expect(live).toBeEmptyDOMElement();
  server.approvals.push(approval("b"), approval("c"));
  await pass(2_500);
  const names = screen.getAllByRole("heading", { name: /^tool_/ }).map((item) => item.textContent);
  expect(names).toEqual(["tool_a", "tool_b", "tool_c"]);
  expect(live).toHaveTextContent("2 new approval requests.");
});

test("keeps showing old data while offline, then recovers", async () => {
  server.approvals = [approval("a")];
  await open();
  server.offline = true;
  await pass(2_500);
  expect(screen.getByText(/Cannot reach the server\. Showing old data from/)).toBeInTheDocument();
  expect(screen.getByText("tool_a")).toBeInTheDocument();
  server.offline = false;
  await pass(2_500);
  expect(screen.getByText("Up to date")).toBeInTheDocument();
});

test("does not start a poll while one is still running", async () => {
  await open();
  const pendingCalls = (): number =>
    server.calls.filter((call) => call.url.searchParams.get("status") === "pending").length;
  server.intercept = () => new Promise<Response>(() => undefined);
  await pass(2_000);
  const before = pendingCalls();
  await pass(6_000);
  expect(pendingCalls()).toBe(before);
});

const recentList = (): HTMLElement => screen.getByRole("region", { name: "Recent decisions" });

test("many pending requests do not push out the recent decisions", async () => {
  const at = (ms: number): string => new Date(Date.now() - ms).toISOString();
  server.approvals = [
    approval("old", { status: "expired", expires_at: at(9_000) }),
    approval("no", { status: "denied", decided_at: at(5_000) }),
    approval("yes", { status: "approved", decided_at: at(1_000) }),
    approval("left", { status: "withdrawn", arguments: null, created_at: at(7_000) }),
    ...Array.from({ length: 60 }, (_, index) => approval(`p${index}`)),
  ];
  await open();
  const shown = within(recentList()).getAllByRole("listitem");
  expect(shown.map((item) => item.querySelector(".tool")?.textContent)).toEqual([
    "tool_yes",
    "tool_no",
    "tool_left",
    "tool_old",
  ]);
  expect(shown[2]).toHaveTextContent(/Withdrawn.*Requested/);
});

test("a recent decision names the person, if the server knows it", async () => {
  const decided = { status: "approved", decided_at: new Date().toISOString() } as const;
  server.approvals = [
    approval("a", { ...decided, decided_by: "ana" }),
    approval("b", { ...decided }),
  ];
  await open();
  const [second, first] = within(recentList()).getAllByRole("listitem");
  expect(first).toHaveTextContent("By ana, ");
  expect(second).not.toHaveTextContent("By ");
});

test("a 409 that matches the decision does not say it was not used", async () => {
  server.approvals = [approval("a")];
  await open();
  // The browser resent the request itself, so only the second answer arrived.
  server.approvals = [approval("a", { status: "approved", decided_at: new Date().toISOString() })];
  press("tool_a", "Approve");
  await pass(100);
  expect(document.querySelector(".result")?.textContent.trim()).toBe(
    "This request was already approved.",
  );
});

/** Stores the decision, but loses the answer to the first try. */
function loseFirstAnswer(status: Approval["status"]): void {
  let lost = false;
  server.intercept = ({ method }) => {
    if (method !== "POST" || lost) return undefined;
    lost = true;
    server.approvals = [approval("a", { status, decided_at: new Date().toISOString() })];
    return Promise.reject(new TypeError("Failed to fetch"));
  };
}

test.each([
  ["Approve", "approved", "Approved"],
  ["Deny", "approved", "Approved"],
  ["Approve", "denied", "This request was already denied."],
] as const)("after a lost answer, %s on a request that was %s says so", async (retry, status, text) => {
  server.approvals = [approval("a")];
  await open();
  loseFirstAnswer(status);
  press("tool_a", "Approve");
  await pass(100);
  expect(screen.getByRole("alert")).toHaveTextContent("Decision not confirmed. Try again.");
  press("tool_a", retry);
  await pass(100);
  expect(document.querySelector(".result")?.textContent.trim()).toBe(text);
});

test("a withdrawn request says that the call did not run", async () => {
  server.approvals = [approval("a"), approval("b")];
  await open();
  server.approvals = ["a", "b"].map((id) =>
    approval(id, { status: "withdrawn", arguments: null }),
  );
  press("tool_b", "Approve");
  await pass(2_500);
  expect(document.querySelectorAll(".result")[0]?.textContent).toBe(
    "The agent stopped waiting. The call did not run.",
  );
  expect(document.querySelectorAll(".result")[1]?.textContent).toBe(
    "Your decision was not used. The agent stopped waiting. The call did not run.",
  );
  expect(within(recentList()).getAllByText("Withdrawn")).toHaveLength(2);
});

test("marks words that mix Latin letters with look-alikes", async () => {
  server.approvals = [
    approval("a", { arguments: '{"to": "\u0430lice@company.com", "note": "\\nПривет नमस्ते"}' }),
    approval("b", { arguments: '{"note": "\\nПривет नमस्ते café"}' }),
    approval("c", { arguments: '{"url": "https://\u0430\u0440\u0440\u04CF\u0435.com"}' }),
  ];
  await open();
  const marks = request("tool_a").querySelectorAll("mark");
  expect([...marks].map((mark) => mark.textContent)).toEqual(["\u0430liceU+0430"]);
  expect(request("tool_a")).toHaveTextContent("letters from another alphabet");
  expect(request("tool_a")).toHaveTextContent("An email address or URL below");

  expect(request("tool_b").querySelector("mark")).toBeNull();
  expect(request("tool_b")).not.toHaveTextContent(/another alphabet|email address/);

  expect(request("tool_c").querySelector("mark")).toBeNull();
  expect(request("tool_c")).not.toHaveTextContent("another alphabet");
  expect(request("tool_c")).toHaveTextContent("An email address or URL below");
});
