import { useState } from "react";
import { api } from "../api";
import type { Role } from "../types";
import { Badge, Card, ErrorNote, Table, short, useLoad } from "../ui";

export default function Policies({ version, role }: { version: number; role: Role }) {
  const policies = useLoad(api.policies, version);
  const [document, setDocument] = useState("");
  const [result, setResult] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  const upload = async () => {
    try {
      const loaded = await api.uploadPolicy(document);
      setResult(`Activated ${loaded.policy_set} (version ${short(loaded.version, 12)}). Outstanding decisions under the old version are now stale.`);
      setError(null);
      policies.reload();
    } catch (e) {
      setResult(null);
      setError(e);
    }
  };

  return (
    <div className="space-y-4">
      <ErrorNote error={policies.error} />
      {policies.data && (
        <p className="text-sm text-slate-600">
          Active policy registry version <span className="font-mono">{short(policies.data.version, 16)}</span>
        </p>
      )}
      {policies.data?.sets.map((set) => (
        <Card key={set.policy_set} title={`${set.policy_set} (v${set.document_version})`} actions={<span className="font-mono text-xs text-slate-500">{short(set.version, 12)}</span>}>
          <Table head={["Invariant", "Severity", "Rule", "Description"]}>
            {set.invariants.map((inv) => (
              <tr key={inv.id}>
                <td className="px-3 py-2 font-mono text-xs">{inv.id}</td>
                <td className="px-3 py-2">
                  <Badge value={inv.severity === "hard" ? "BLOCK" : "APPROVAL_REQUIRED"} />
                  <span className="ml-1 text-xs text-slate-500">{inv.severity}</span>
                </td>
                <td className="px-3 py-2 font-mono text-xs">{inv.kind}</td>
                <td className="min-w-[16rem] px-3 py-2 text-slate-600">{inv.description || "—"}</td>
              </tr>
            ))}
          </Table>
        </Card>
      ))}
      {role === "operator" && (
        <Card title="Load or replace a policy set">
          <p className="mb-2 text-sm text-slate-600">
            YAML is validated by the server (safe tags only, no aliases or duplicate keys). A set with an existing name replaces it.
          </p>
          <textarea
            aria-label="Policy YAML"
            className="field h-48 font-mono text-xs"
            value={document}
            onChange={(e) => setDocument(e.target.value)}
            placeholder={"policy_set: my_rules\nversion: 1\ninvariants:\n  - id: ...\n    severity: hard\n    rule: {kind: count, ...}"}
          />
          <div className="mt-2 flex items-center gap-3">
            <button className="btn" onClick={upload} disabled={!document.trim()}>
              Validate and activate
            </button>
            {result && <span className="text-sm text-emerald-700">{result}</span>}
          </div>
          <div className="mt-2">
            <ErrorNote error={error} />
          </div>
        </Card>
      )}
    </div>
  );
}
