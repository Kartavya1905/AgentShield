import { afterEach, describe, expect, it, vi } from "vitest";
import { api, ApiError, parseSse, setToken } from "./api";

const frame = (id: number, type: string) =>
  `id: ${id}\nevent: ${type}\ndata: ${JSON.stringify({ seq: id, event_type: type, payload: {}, correlation: {} })}\n\n`;

describe("parseSse", () => {
  it("parses complete frames and keeps the partial remainder", () => {
    const text = frame(1, "decision.made") + ": keep-alive\n\n" + frame(2, "execution.started").slice(0, 20);
    const { messages, rest } = parseSse(text);
    expect(messages.map((m) => [m.id, m.event])).toEqual([[1, "decision.made"]]);
    expect(rest).toBe(frame(2, "execution.started").slice(0, 20));
    const next = parseSse(rest + frame(2, "execution.started").slice(20));
    expect(next.messages.map((m) => m.id)).toEqual([2]);
  });

  it("ignores frames without an id or data", () => {
    expect(parseSse("event: x\n\n: comment\n\n").messages).toEqual([]);
  });
});

describe("request", () => {
  afterEach(() => vi.unstubAllGlobals());

  it("sends the bearer token and surfaces the error envelope", async () => {
    setToken("secret-token");
    const fetchMock = vi.fn().mockResolvedValue(
      new Response(JSON.stringify({ error: { code: "UNAUTHORIZED", message: "invalid or missing token" } }), {
        status: 401,
      }),
    );
    vi.stubGlobal("fetch", fetchMock);
    await expect(api.overview()).rejects.toEqual(new ApiError(401, "UNAUTHORIZED", "invalid or missing token"));
    const [url, init] = fetchMock.mock.calls[0];
    expect(url).toBe("/api/v1/overview");
    expect(init.headers.Authorization).toBe("Bearer secret-token");
  });

  it("builds filtered queries without empty values", async () => {
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({ actions: [] })));
    vi.stubGlobal("fetch", fetchMock);
    await api.actions({ status: "REJECTED", agent_id: "", limit: 5 });
    expect(fetchMock.mock.calls[0][0]).toBe("/api/v1/actions?status=REJECTED&limit=5");
  });
});
