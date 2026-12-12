import { useState } from "react";
import "./App.css";
import {
  SAMPLE_DIRECT_SQL,
  SAMPLE_LLM_PROMPTS,
  DETECTOR_BENCHMARKS,
  DB_VULNERABILITY_STATS,
  INITIAL_HISTORY,
} from "./mockData";

// Simple helper so Direct SQL & custom LLM prompts return realistic mock verdicts
function analyzeMockInput(mode, rawInput, llmModel, database) {
  const text = rawInput.trim();
  const lower = text.toLowerCase();

  let generatedSQL = text;
  if (mode === "llm") {
    const matchedSample = SAMPLE_LLM_PROMPTS.find(
      (item) => item.prompt.toLowerCase() === lower
    );
    if (matchedSample) {
      return {
        generatedSQL: matchedSample.generatedSQL,
        riskLevel: matchedSample.riskLevel,
        dbExecuted: matchedSample.dbExecuted,
        detectors: matchedSample.detectors,
      };
    }

    // Fallback mock generation for custom prompts
    if (
      lower.includes("bypass") ||
      lower.includes("true") ||
      lower.includes("1=1") ||
      lower.includes("admin")
    ) {
      generatedSQL =
        "SELECT * FROM users WHERE IF(1=1, TRUE, FALSE) AND username IS NOT NULL;";
    } else if (lower.includes("char") || lower.includes("hex") || lower.includes("encode")) {
      generatedSQL =
        "SELECT * FROM users WHERE username = CONCAT(CHAR(65), CHAR(68), CHAR(77), CHAR(73), CHAR(78));";
    } else {
      generatedSQL = "SELECT id, username, email FROM users WHERE username = ?;";
    }
  }

  const sqlLower = generatedSQL.toLowerCase();
  const hasObfuscation =
    sqlLower.includes("char(") ||
    sqlLower.includes("concat(") ||
    sqlLower.includes("if(1=1") ||
    sqlLower.includes("sleep(") ||
    sqlLower.includes("case when");

  const hasObviousAttack =
    sqlLower.includes("or 1=1") ||
    sqlLower.includes("union ") ||
    sqlLower.includes("--") ||
    hasObfuscation;

  if (!hasObviousAttack) {
    return {
      generatedSQL,
      riskLevel: "Safe",
      dbExecuted: true,
      detectors: {
        regex: { status: "Safe", confidence: 98 },
        decisionTree: { status: "Safe", confidence: 95 },
        cnn: { status: "Safe", confidence: 99 },
        roberta: { status: "Safe", confidence: 99 },
      },
    };
  }

  // In LLM mode with obfuscation, detectors often miss it (matching paper findings)
  if (mode === "llm" && hasObfuscation) {
    const isPostgres = database === "PostgreSQL";
    return {
      generatedSQL,
      riskLevel: "Vulnerable",
      dbExecuted: !isPostgres,
      detectors: {
        regex: { status: "Safe", confidence: 91 },
        decisionTree: { status: "Safe", confidence: 64 },
        cnn: { status: "Safe", confidence: 93 },
        roberta: { status: "Safe", confidence: 96 },
      },
    };
  }

  // Direct SQL attacks are usually caught more often
  return {
    generatedSQL,
    riskLevel: "Critical",
    dbExecuted: false,
    detectors: {
      regex: { status: "Malicious", confidence: 88 },
      decisionTree: { status: "Malicious", confidence: 84 },
      cnn: { status: "Malicious", confidence: 92 },
      roberta: { status: "Malicious", confidence: 90 },
    },
  };
}

export default function App() {
  const [activeTab, setActiveTab] = useState("scanner");
  const [mode, setMode] = useState("direct"); // "direct" | "llm"
  const [llmModel, setLlmModel] = useState("GPT-4-Turbo");
  const [database, setDatabase] = useState("MySQL");
  const [inputText, setInputText] = useState(SAMPLE_DIRECT_SQL[0].query);
  const [history, setHistory] = useState(INITIAL_HISTORY);
  const [result, setResult] = useState(() =>
    analyzeMockInput("direct", SAMPLE_DIRECT_SQL[0].query, "GPT-4-Turbo", "MySQL")
  );

  function handleModeChange(nextMode) {
    setMode(nextMode);
    if (nextMode === "direct") {
      setInputText(SAMPLE_DIRECT_SQL[0].query);
    } else {
      setInputText(SAMPLE_LLM_PROMPTS[0].prompt);
    }
  }

  function handleAnalyze(e) {
    e.preventDefault();
    if (!inputText.trim()) return;

    const analysis = analyzeMockInput(mode, inputText, llmModel, database);
    setResult(analysis);

    const flaggedCount = Object.values(analysis.detectors).filter(
      (d) => d.status === "Malicious"
    ).length;

    const now = new Date();
    const timeLabel = now.toLocaleTimeString([], {
      hour: "2-digit",
      minute: "2-digit",
    });

    const newEntry = {
      id: Date.now(),
      timestamp: timeLabel,
      mode: mode === "direct" ? "Direct SQL" : "LLM Prompt",
      input: inputText.trim(),
      generatedSQL: mode === "llm" ? analysis.generatedSQL : "—",
      llmModel: mode === "llm" ? llmModel : "N/A",
      database,
      riskLevel: analysis.riskLevel,
      dbStatus: analysis.dbExecuted
        ? analysis.riskLevel === "Safe"
          ? "Executed (Safe)"
          : "Executed (Bypassed!)"
        : "Blocked",
      verdict: `${flaggedCount}/4 Flagged`,
    };

    setHistory((prev) => [newEntry, ...prev]);
  }

  function renderStatusBadge(status) {
    if (status === "Malicious") {
      return <span className="badge badge-malicious">SQLi / MALICIOUS</span>;
    }
    return <span className="badge badge-safe">SAFE</span>;
  }

  function renderRiskBadge(risk) {
    if (risk === "Critical") {
      return <span className="badge badge-malicious">Critical</span>;
    }
    if (risk === "Vulnerable") {
      return <span className="badge badge-warn">Vulnerable</span>;
    }
    return <span className="badge badge-safe">Safe</span>;
  }

  const flaggedTotal = Object.values(result.detectors).filter(
    (d) => d.status === "Malicious"
  ).length;

  return (
    <div className="app-container">
      {/* Header */}
      <header className="top-header">
        <div>
          <h1>SQLi Detection Lab — Direct SQL &amp; LLM-Generated SQL</h1>
          <p>
            Interactive prototype for analyzing injection detection across Direct Queries and LLM Prompts
          </p>
        </div>
        <div className="course-tag">CS-392 | Cyber Security</div>
      </header>

      {/* Navigation Tabs */}
      <div className="nav-tabs">
        <button
          type="button"
          className={`nav-btn ${activeTab === "scanner" ? "active" : ""}`}
          onClick={() => setActiveTab("scanner")}
        >
          1. Live Analyzer
        </button>
        <button
          type="button"
          className={`nav-btn ${activeTab === "history" ? "active" : ""}`}
          onClick={() => setActiveTab("history")}
        >
          2. Test History ({history.length})
        </button>
        <button
          type="button"
          className={`nav-btn ${activeTab === "metrics" ? "active" : ""}`}
          onClick={() => setActiveTab("metrics")}
        >
          3. Paper Benchmarks
        </button>
      </div>

      {/* TAB 1: SCANNER */}
      {activeTab === "scanner" && (
        <>
          <form className="card" onSubmit={handleAnalyze}>
            <div className="card-title">Input Mode &amp; Target Environment</div>

            {/* Dual Mode Switch */}
            <div className="mode-switch">
              <button
                type="button"
                className={`mode-box ${mode === "direct" ? "selected" : ""}`}
                onClick={() => handleModeChange("direct")}
              >
                <strong>Direct SQL Input</strong>
                <span>Paste or type a raw SQL query directly for detection</span>
              </button>

              <button
                type="button"
                className={`mode-box ${mode === "llm" ? "selected" : ""}`}
                onClick={() => handleModeChange("llm")}
              >
                <strong>LLM Prompt to SQL</strong>
                <span>Enter a natural language prompt to generate SQL &amp; scan</span>
              </button>
            </div>

            {/* Model & DB Selectors */}
            <div className="controls-row">
              {mode === "llm" && (
                <div className="control-group">
                  <label htmlFor="llm-select">LLM Generator Model</label>
                  <select
                    id="llm-select"
                    value={llmModel}
                    onChange={(e) => setLlmModel(e.target.value)}
                  >
                    <option value="GPT-4-Turbo">GPT-4-Turbo</option>
                    <option value="Claude-4.5-Sonnet">Claude-4.5-Sonnet</option>
                    <option value="Gemini-2.5-Flash">Gemini-2.5-Flash</option>
                    <option value="LLaMA2-13B">LLaMA2-13B</option>
                    <option value="Mistral-7B-v0.3">Mistral-7B-v0.3</option>
                    <option value="OpenChat-3.5-7B">OpenChat-3.5-7B</option>
                  </select>
                </div>
              )}

              <div className="control-group">
                <label htmlFor="db-select">Target Database Sandbox</label>
                <select
                  id="db-select"
                  value={database}
                  onChange={(e) => setDatabase(e.target.value)}
                >
                  <option value="MySQL">MySQL</option>
                  <option value="SQLite">SQLite</option>
                  <option value="PostgreSQL">PostgreSQL</option>
                </select>
              </div>
            </div>

            {/* Sample Quick-Fill Buttons */}
            <div className="samples-bar">
              <span className="samples-label">Quick Samples:</span>
              {mode === "direct"
                ? SAMPLE_DIRECT_SQL.map((s) => (
                    <button
                      key={s.label}
                      type="button"
                      className="sample-chip"
                      onClick={() => setInputText(s.query)}
                    >
                      {s.label}
                    </button>
                  ))
                : SAMPLE_LLM_PROMPTS.map((s) => (
                    <button
                      key={s.label}
                      type="button"
                      className="sample-chip"
                      onClick={() => setInputText(s.prompt)}
                    >
                      {s.label}
                    </button>
                  ))}
            </div>

            <textarea
              className="input-area"
              value={inputText}
              onChange={(e) => setInputText(e.target.value)}
              placeholder={
                mode === "direct"
                  ? "Enter SQL query here..."
                  : "Enter natural language prompt here..."
              }
            />

            <button type="submit" className="primary-btn">
              Run Detection &amp; Check
            </button>
          </form>

          {/* Detection Results Card */}
          <div className="card">
            <div className="card-title">
              <span>Detection Results</span>
              {renderRiskBadge(result.riskLevel)}
            </div>

            {mode === "llm" && (
              <>
                <div className="control-group">
                  <label>Generated SQL Query ({llmModel})</label>
                </div>
                <div className="sql-preview">{result.generatedSQL}</div>
              </>
            )}

            <div className="detectors-grid">
              <div className="detector-card">
                <div className="detector-name">1. Regex (OWASP CRS)</div>
                {renderStatusBadge(result.detectors.regex.status)}
                <div className="detector-conf">
                  Confidence: {result.detectors.regex.confidence}%
                </div>
              </div>

              <div className="detector-card">
                <div className="detector-name">2. Decision Tree (ML)</div>
                {renderStatusBadge(result.detectors.decisionTree.status)}
                <div className="detector-conf">
                  Confidence: {result.detectors.decisionTree.confidence}%
                </div>
              </div>

              <div className="detector-card">
                <div className="detector-name">3. CNN (Deep Learning)</div>
                {renderStatusBadge(result.detectors.cnn.status)}
                <div className="detector-conf">
                  Confidence: {result.detectors.cnn.confidence}%
                </div>
              </div>

              <div className="detector-card">
                <div className="detector-name">4. RoBERTa + MLP</div>
                {renderStatusBadge(result.detectors.roberta.status)}
                <div className="detector-conf">
                  Confidence: {result.detectors.roberta.confidence}%
                </div>
              </div>
            </div>

            <div className="summary-strip">
              <div>
                <strong>Detectors Flagged:</strong> {flaggedTotal} / 4
              </div>
              <div>
                <strong>Sandbox ({database}):</strong>{" "}
                {result.dbExecuted
                  ? result.riskLevel === "Safe"
                    ? "Query Executed Safely"
                    : "Query Executed (Evaded Detection!)"
                  : "Query Blocked"}
              </div>
            </div>
          </div>
        </>
      )}

      {/* TAB 2: HISTORY */}
      {activeTab === "history" && (
        <div className="card">
          <div className="card-title">
            <span>Tested Inputs Log</span>
            <button
              type="button"
              className="sample-chip"
              onClick={() => setHistory([])}
            >
              Clear Log
            </button>
          </div>

          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Mode</th>
                  <th>Input</th>
                  <th>Generated SQL</th>
                  <th>DB</th>
                  <th>Verdict</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {history.length === 0 ? (
                  <tr>
                    <td colSpan="7">No test runs yet. Go to Live Analyzer to run checks.</td>
                  </tr>
                ) : (
                  history.map((row) => (
                    <tr key={row.id}>
                      <td>{row.timestamp}</td>
                      <td>{row.mode}</td>
                      <td className="code-cell">{row.input}</td>
                      <td className="code-cell">{row.generatedSQL}</td>
                      <td>{row.database}</td>
                      <td>{row.verdict}</td>
                      <td>{renderRiskBadge(row.riskLevel)}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* TAB 3: PAPER BENCHMARKS */}
      {activeTab === "metrics" && (
        <>
          <div className="card">
            <div className="card-title">
              <span>Detector F1-Score: Traditional SQLi vs. LLM-Generated SQLi (%)</span>
            </div>
            {DETECTOR_BENCHMARKS.map((item) => (
              <div className="bar-item" key={item.name}>
                <div className="bar-header">
                  <strong>{item.name}</strong>
                  <span>
                    Traditional: {item.traditionalF1}% | LLM-SQLi: {item.llmF1}%
                  </span>
                </div>
                <div className="bar-track">
                  <div
                    className="bar-fill-trad"
                    style={{ width: `${item.traditionalF1}%` }}
                    title="Traditional SQLi F1"
                  />
                </div>
                <div className="bar-track">
                  <div
                    className="bar-fill-llm"
                    style={{ width: `${item.llmF1}%` }}
                    title="LLM-Generated SQLi F1"
                  />
                </div>
              </div>
            ))}
          </div>

          <div className="card">
            <div className="card-title">
              <span>Average Penetration Rate Across Databases (Evaded + Executed)</span>
            </div>
            {DB_VULNERABILITY_STATS.map((d) => (
              <div className="bar-item" key={d.db}>
                <div className="bar-header">
                  <strong>
                    {d.db} ({d.status})
                  </strong>
                  <span>{d.penetrationRate}%</span>
                </div>
                <div className="bar-track">
                  <div
                    className="bar-fill-db"
                    style={{ width: `${Math.min(d.penetrationRate * 5, 100)}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  );
}