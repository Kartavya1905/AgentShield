import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, followEvents, setToken, type StreamStatus } from "./api";
import { Agents, Tasks } from "./pages/Agents";
import Contracts from "./pages/Contracts";
import Decisions from "./pages/Decisions";
import Environment from "./pages/Environment";
import { Benchmarks, Scenarios } from "./pages/Evaluate";
import { Conflicts, Incidents, Replay } from "./pages/Investigate";
import Live from "./pages/Live";
import Overview from "./pages/Overview";
import Policies from "./pages/Policies";
import SoftwareWorkspace from "./pages/SoftwareWorkspace";
import type { AuditEvent, Overview as OverviewData, Role } from "./types";
import { ErrorNote } from "./ui";

const BASE_SECTIONS = [
  ["overview", "Overview"],
  ["live", "Live execution"],
  ["decisions", "Decisions"],
  ["environment", "Digital twin & graph"],
  ["conflicts", "Conflicts"],
  ["incidents", "Incidents"],
  ["replay", "Event replay"],
  ["benchmarks", "Benchmarks"],
  ["scenarios", "Scenarios & environment"],
  ["agents", "Agents"],
  ["tasks", "Tasks"],
  ["contracts", "Contracts"],
  ["policies", "Policies"],
] as const;

type BaseSection = (typeof BASE_SECTIONS)[number][0];
type Section = BaseSection | "software";

const MAX_EVENTS = 500;

function buildSections(
  env: string | undefined,
): readonly (readonly [string, string])[] {
  if (env !== "software") return BASE_SECTIONS;
  // Insert "Software workspace" after "environment".
  const idx = BASE_SECTIONS.findIndex(([id]) => id === "environment");
  const copy: (readonly [string, string])[] = [...BASE_SECTIONS];
  copy.splice(idx + 1, 0, ["software", "Software workspace"] as const);
  return copy;
}

// Derive the active section from a raw hash string and the current section list.
// If the hash names a section not in the list, fall back to "overview".
function sectionFromHash(
  sections: readonly (readonly [string, string])[],
  hash: string,
): Section {
  const id = hash.replace(/^#\/?/, "");
  return (sections.find(([s]) => s === id)?.[0] ?? "overview") as Section;
}

function rawHash(): string {
  return window.location.hash;
}

function Login({ onLogin }: { onLogin: (role: Role) => void }) {
  const [token, setValue] = useState("");
  const [error, setError] = useState<unknown>(null);
  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setToken(token.trim());
    try {
      onLogin((await api.whoami()).role);
    } catch (e) {
      setToken("");
      setError(e);
    }
  };
  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-900 p-4">
      <form onSubmit={submit} className="w-full max-w-sm space-y-4 rounded-lg bg-white p-6 shadow-xl">
        <div>
          <h1 className="text-lg font-semibold">AgentShield Command Center</h1>
          <p className="mt-1 text-sm text-slate-600">
            Paste the operator or viewer token from <code className="text-xs">backend/data/</code>. It is kept for this tab only.
          </p>
        </div>
        <label className="block">
          <span className="label">Token</span>
          <input className="field font-mono" type="password" value={token} onChange={(e) => setValue(e.target.value)} required autoFocus />
        </label>
        <ErrorNote error={error} />
        <button className="btn w-full justify-center">Sign in</button>
      </form>
    </main>
  );
}

export default function App() {
  const [role, setRole] = useState<Role | null>(null);
  // Store the raw hash string; the active section is computed from it on every render
  // so it always uses the current section list (which may include "software").
  const [hash, setHash] = useState<string>(rawHash);
  const [version, setVersion] = useState(0);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [status, setStatus] = useState<StreamStatus>("connecting");
  const [selected, setSelected] = useState<string | null>(null);
  const [overview, setOverview] = useState<OverviewData | null>(null);
  const pending = useRef<number | undefined>(undefined);

  const sections = buildSections(overview?.environment);
  const section = sectionFromHash(sections, hash);

  useEffect(() => {
    api.whoami().then((r) => setRole(r.role)).catch(() => setRole(null));
    const onHash = () => setHash(rawHash());
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, []);

  useEffect(() => {
    if (!role) return;
    let stop = () => {};
    let cancelled = false;
    api.overview().then((o) => {
      if (cancelled) return;
      setOverview(o);
      // If the hash names "software" but the environment is not software, redirect home.
      if (rawHash().replace(/^#\/?/, "") === "software" && o.environment !== "software") {
        window.location.hash = "/overview";
        setHash("/overview");
      }
      stop = followEvents(
        (message) => {
          setEvents((all) => [...all.slice(-(MAX_EVENTS - 1)), message.data]);
          // Coalesce bursts so pages refetch at most a few times per second.
          window.clearTimeout(pending.current);
          pending.current = window.setTimeout(() => setVersion((v) => v + 1), 200);
        },
        setStatus,
        Math.max(0, o.events.head_seq - 150),
      );
    });
    return () => {
      cancelled = true;
      stop();
    };
  }, [role]);

  if (!role) return <Login onLogin={setRole} />;

  const go = (id: Section) => {
    const h = `#/${id}`;
    window.location.hash = h;
    setHash(h);
  };
  const open = (actionId: string) => {
    setSelected(actionId);
    go("decisions");
  };
  const page = {
    overview: <Overview version={version} open={open} />,
    live: <Live version={version} role={role} events={events} status={status} open={open} />,
    decisions: <Decisions version={version} selected={selected} select={setSelected} />,
    environment: <Environment version={version} selected={selected} select={setSelected} />,
    software: <SoftwareWorkspace version={version} selected={selected} select={setSelected} open={open} />,
    conflicts: <Conflicts version={version} open={open} />,
    incidents: <Incidents version={version} open={open} />,
    replay: <Replay version={version} />,
    benchmarks: <Benchmarks version={version} role={role} />,
    scenarios: <Scenarios version={version} role={role} open={open} />,
    agents: <Agents version={version} role={role} />,
    tasks: <Tasks version={version} role={role} />,
    contracts: <Contracts version={version} role={role} />,
    policies: <Policies version={version} role={role} />,
  }[section];

  return (
    <div className="min-h-screen md:flex">
      <nav className="bg-slate-900 text-slate-200 md:w-56 md:shrink-0">
        <div className="flex items-center justify-between px-4 py-3 md:block">
          <div>
            <div className="text-sm font-semibold text-white">AgentShield</div>
            <div className="text-xs text-slate-400">Safety Command Center</div>
          </div>
          <span className={`text-xs md:mt-2 md:block ${status === "live" ? "text-emerald-400" : "text-amber-400"}`}>● {status}</span>
        </div>
        <ul className="flex gap-1 overflow-x-auto px-2 pb-2 md:block md:space-y-0.5 md:pb-4">
          {sections.map(([id, label]) => (
            <li key={id}>
              <button
                onClick={() => go(id as Section)}
                className={`w-full whitespace-nowrap rounded-md px-3 py-1.5 text-left text-sm ${section === id ? "bg-slate-700 text-white" : "hover:bg-slate-800"}`}
              >
                {label}
              </button>
            </li>
          ))}
        </ul>
        <div className="hidden px-4 pb-4 text-xs text-slate-400 md:block">
          Signed in as {role}
          <button
            className="ml-2 underline hover:text-white"
            onClick={() => {
              setToken("");
              setRole(null);
            }}
          >
            sign out
          </button>
        </div>
      </nav>
      <main className="min-w-0 flex-1 p-4 md:p-6">
        <h1 className="mb-4 text-lg font-semibold">{sections.find(([id]) => id === section)?.[1]}</h1>
        {page}
      </main>
    </div>
  );
}
