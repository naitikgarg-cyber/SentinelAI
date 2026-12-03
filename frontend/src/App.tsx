import { useEffect, useState } from "react";
import "./App.css";

const API = "http://127.0.0.1:8000";

type Finding = {
  id: string;
  type: string;
  severity: string;
  title: string;
  description: string;
  file_path: string;
  line_number: number | null;
  tool: string;
  rule_id: string | null;
  guidance?: { meaning: string; attack: string; fix: string };
};

type ScanSummary = {
  id: number;
  repo_url: string;
  status: string;
  created_at: string;
  finding_count: number;
  risk_score: number;
  risk_label: string;
};

type ScanDetail = ScanSummary & {
  errors: Record<string, string>;
  findings: Finding[];
};

const SEVERITIES = ["critical", "high", "medium", "low", "info"];

function App() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [scan, setScan] = useState<ScanDetail | null>(null);
  const [history, setHistory] = useState<ScanSummary[]>([]);
  const [filter, setFilter] = useState<string | null>(null);
  const [selected, setSelected] = useState<Finding | null>(null);

  useEffect(() => {
    const root = document.documentElement;
    let frame = 0;
    function onMove(e: MouseEvent) {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        root.style.setProperty("--mx", `${e.clientX}px`);
        root.style.setProperty("--my", `${e.clientY}px`);
        root.style.setProperty(
          "--px",
          `${(e.clientX / window.innerWidth - 0.5) * 30}px`
        );
        root.style.setProperty(
          "--py",
          `${(e.clientY / window.innerHeight - 0.5) * 30}px`
        );
      });
    }
    window.addEventListener("mousemove", onMove);
    return () => {
      window.removeEventListener("mousemove", onMove);
      cancelAnimationFrame(frame);
    };
  }, []);

  async function loadHistory() {
    try {
      const r = await fetch(`${API}/scans`);
      if (r.ok) setHistory(await r.json());
    } catch {
      setError("Cannot reach the backend. Is it running on port 8000?");
    }
  }

  useEffect(() => {
    loadHistory();
  }, []);

  async function runScan() {
    setError("");
    setLoading(true);
    try {
      const r = await fetch(`${API}/scans`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ repo_url: url }),
      });
      const body = await r.json();
      if (!r.ok) throw new Error(body.detail || "Scan failed.");
      setScan(body);
      setFilter(null);
      setSelected(null);
      loadHistory();
    } catch (e) {
      setError(e instanceof Error ? e.message : "Scan failed.");
    } finally {
      setLoading(false);
    }
  }

  async function openScan(id: number) {
    setError("");
    try {
      const r = await fetch(`${API}/scans/${id}`);
      if (!r.ok) throw new Error("Could not load that scan.");
      setScan(await r.json());
      setFilter(null);
      setSelected(null);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Could not load that scan.");
    }
  }

  const counts = SEVERITIES.map((s) => ({
    severity: s,
    count: scan ? scan.findings.filter((f) => f.severity === s).length : 0,
  }));

  const visible = scan
    ? scan.findings.filter((f) => !filter || f.severity === filter)
    : [];

  return (
    <div className="page">
      <h1>SentinelAI</h1>
      <p className="subtitle">Scan a GitHub repository for security problems.</p>

      <div className="scan-form">
        <input
          value={url}
          onChange={(e) => setUrl(e.target.value)}
          placeholder="https://github.com/owner/repo"
          disabled={loading}
        />
        <button onClick={runScan} disabled={loading || !url.trim()}>
          {loading ? "Scanning..." : "Scan"}
        </button>
      </div>

      {loading && <p className="note">Scanning can take a minute. Please wait.</p>}
      {error && <p className="error">{error}</p>}

      {scan && (
        <section>
          <h2>Results for {scan.repo_url}</h2>
          <p className={`risk ${scan.risk_label.toLowerCase()}`}>
            Risk: {scan.risk_score}/100 ({scan.risk_label})
          </p>
          <div className="summary">
            {counts.map((c) => (
              <button
                key={c.severity}
                className={`badge ${c.severity} ${filter === c.severity ? "active" : ""}`}
                onClick={() => {
                  setFilter(filter === c.severity ? null : c.severity);
                  setSelected(null);
                }}
              >
                <strong>{c.count}</strong> {c.severity}
              </button>
            ))}
          </div>

          {Object.entries(scan.errors).map(([tool, msg]) => (
            <p key={tool} className="error">
              {tool} could not run: {msg}
            </p>
          ))}

          {scan.findings.length === 0 ? (
            <p className="note">No findings.</p>
          ) : (
            <>
              <table>
                <thead>
                  <tr>
                    <th>Severity</th>
                    <th>Type</th>
                    <th>Title</th>
                    <th>Location</th>
                    <th>Tool</th>
                  </tr>
                </thead>
                <tbody>
                  {visible.map((f) => (
                    <tr
                      key={f.id}
                      className={selected?.id === f.id ? "selected" : ""}
                      onClick={() => setSelected(f)}
                    >
                      <td>
                        <span className={`pill ${f.severity}`}>{f.severity}</span>
                      </td>
                      <td>{f.type}</td>
                      <td>{f.title}</td>
                      <td>
                        {f.file_path}
                        {f.line_number ? `:${f.line_number}` : ""}
                      </td>
                      <td>{f.tool}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
              {visible.length === 0 && (
                <p className="note">No findings with this severity.</p>
              )}
              {selected && (
                <div className="detail">
                  <h3>{selected.title}</h3>
                  <p>{selected.description}</p>
                  <p>
                    <strong>Location:</strong> {selected.file_path}
                    {selected.line_number ? `:${selected.line_number}` : ""}
                  </p>
                  <p>
                    <strong>Tool:</strong> {selected.tool} &nbsp;
                    <strong>Rule:</strong> {selected.rule_id ?? "n/a"}
                  </p>
                  {selected.guidance && (
                    <>
                      <p>
                        <strong>What it means:</strong> {selected.guidance.meaning}
                      </p>
                      <p>
                        <strong>How an attacker could abuse it:</strong>{" "}
                        {selected.guidance.attack}
                      </p>
                      <p>
                        <strong>How to fix it:</strong> {selected.guidance.fix}
                      </p>
                    </>
                  )}
                </div>
              )}
            </>
          )}
        </section>
      )}

      <section>
        <h2>Scan history</h2>
        {history.length === 0 ? (
          <p className="note">No scans yet.</p>
        ) : (
          <ul className="history">
            {history.map((h) => (
              <li key={h.id}>
                <button className="link" onClick={() => openScan(h.id)}>
                  #{h.id} {h.repo_url}
                </button>
                <span>
                  {" "}
                  — {h.finding_count} findings, risk {h.risk_score} ({h.risk_label})
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}

export default App;