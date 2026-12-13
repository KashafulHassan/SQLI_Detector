
import { useState } from "react";
import "./App.css";

import {
  SAMPLE_DIRECT_SQL,
  SAMPLE_LLM_PROMPTS,
  DETECTOR_BENCHMARKS,
  DB_VULNERABILITY_STATS,
  INITIAL_HISTORY,
} from "./mockData";

export default function App() {
  const [activeTab, setActiveTab] = useState("scanner");
  const [mode, setMode] = useState("direct");
  const [llmModel, setLlmModel] = useState("GPT-4-Turbo");
  const [database, setDatabase] = useState("MySQL");

  const [inputText, setInputText] = useState(
    SAMPLE_DIRECT_SQL[0].query
  );

  const [history, setHistory] = useState(INITIAL_HISTORY);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);

  function handleModeChange(nextMode) {
    setMode(nextMode);

    if (nextMode === "direct") {
      setInputText(SAMPLE_DIRECT_SQL[0].query);
    } else {
      setInputText(SAMPLE_LLM_PROMPTS[0].prompt);
    }

    setResult(null);
  }

  async function handleAnalyze(e) {
    e.preventDefault();

    if (!inputText.trim()) {
      alert("Please enter a query first.");
      return;
    }

    setLoading(true);
    setResult(null);

    try {
      const response = await fetch(
        "http://localhost:8000/detect",
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
          },
          body: JSON.stringify({
            query: inputText.trim(),
          }),
        }
      );

      if (!response.ok) {
        throw new Error(
          `Backend returned status ${response.status}`
        );
      }

      const data = await response.json();

      console.log("Backend response:", data);

      const convertStatus = (status) => {
        if (status?.toLowerCase() === "malicious") {
          return "Malicious";
        }

        if (status?.toLowerCase() === "safe") {
          return "Safe";
        }

        return "Pending";
      };

      const confidence = Math.round(
        (data.confidence ?? 0) * 100
      );

      const analysis = {
        riskLevel: data.riskLevel || "Safe",
        prediction: data.prediction || "safe",
        explanation: data.explanation || "",
        dbExecuted: false,

        generatedSQL:
          mode === "llm"
            ? "Current backend does not generate SQL."
            : "",


        detectors: {
          regex: {
            status: convertStatus(data.methods?.regex),
            confidence:
              data.methods?.regex?.toLowerCase() === "pending"
                ? 0
                : confidence,
          },

          decisionTree: {
            status: convertStatus(data.methods?.decisionTree),
            confidence: Number(
              ((data.decisionTreeConfidence ?? 0) * 100).toFixed(2)
            ),
          },

          cnn: {
            status: convertStatus(data.methods?.cnn),
            confidence: Number(
              ((data.cnnConfidence ?? 0) * 100).toFixed(2)
            ),
          },

          roberta: {
            status: convertStatus(data.methods?.roberta),
            confidence: Number(
              ((data.robertaConfidence ?? 0) * 100).toFixed(2)
            ),
          },
        },

      };

      setResult(analysis);

      const flaggedCount = Object.values(
        analysis.detectors
      ).filter(
        (detector) => detector.status === "Malicious"
      ).length;

      const now = new Date();

      const timeLabel = now.toLocaleTimeString([], {
        hour: "2-digit",
        minute: "2-digit",
      });

      const newEntry = {
        id: Date.now(),
        timestamp: timeLabel,
        mode:
          mode === "direct"
            ? "Direct SQL"
            : "LLM Prompt",
        input: inputText.trim(),
        generatedSQL:
          mode === "llm"
            ? "Not generated"
            : "—",
        llmModel:
          mode === "llm"
            ? llmModel
            : "N/A",
        database,
        riskLevel: analysis.riskLevel,
        dbStatus: "Detection only",
        verdict: `${flaggedCount}/4 Flagged`,
      };

      setHistory((previous) => [
        newEntry,
        ...previous,
      ]);

    } catch (error) {
      console.error("Detection failed:", error);

      alert(
        "Backend connection failed!\n\n" +
        error.message +
        "\n\nMake sure Python backend is running."
      );

    } finally {
      setLoading(false);
    }
  }

  function renderStatusBadge(status) {
    if (status === "Malicious") {
      return (
        <span className="badge badge-malicious">
          SQLi / MALICIOUS
        </span>
      );
    }

    if (status === "Pending") {
      return (
        <span className="badge badge-warn">
          PENDING
        </span>
      );
    }

    return (
      <span className="badge badge-safe">
        SAFE
      </span>
    );
  }

  function renderRiskBadge(risk) {
    if (risk === "Critical") {
      return (
        <span className="badge badge-malicious">
          Critical
        </span>
      );
    }

    if (risk === "Vulnerable") {
      return (
        <span className="badge badge-warn">
          Vulnerable
        </span>
      );
    }

    return (
      <span className="badge badge-safe">
        {risk}
      </span>
    );
  }

  const flaggedTotal = result
    ? Object.values(result.detectors).filter(
      (detector) => detector.status === "Malicious"
    ).length
    : 0;

  return (
    <div className="app-container">

      {/* Header */}

      <header className="top-header">
        <div>
          <h1>
            SQLi Detection Lab — Direct SQL &amp;
            LLM-Generated SQL
          </h1>

          <p>
            Interactive prototype for analyzing
            injection detection across Direct Queries
            and LLM Prompts
          </p>
        </div>

        <div className="course-tag">
          CS-392 | Cyber Security
        </div>
      </header>

      {/* Navigation Tabs */}

      <div className="nav-tabs">

        <button
          type="button"
          className={`nav-btn ${activeTab === "scanner" ? "active" : ""
            }`}
          onClick={() => setActiveTab("scanner")}
        >
          1. Live Analyzer
        </button>

        <button
          type="button"
          className={`nav-btn ${activeTab === "history" ? "active" : ""
            }`}
          onClick={() => setActiveTab("history")}
        >
          2. Test History ({history.length})
        </button>

        <button
          type="button"
          className={`nav-btn ${activeTab === "metrics" ? "active" : ""
            }`}
          onClick={() => setActiveTab("metrics")}
        >
          3. Paper Benchmarks
        </button>

      </div>

      {/* TAB 1: SCANNER */}

      {activeTab === "scanner" && (
        <>

          <form
            className="card"
            onSubmit={handleAnalyze}
          >

            <div className="card-title">
              Input Mode &amp; Target Environment
            </div>

            {/* Mode Switch */}

            <div className="mode-switch">

              <button
                type="button"
                className={`mode-box ${mode === "direct" ? "selected" : ""
                  }`}
                onClick={() => handleModeChange("direct")}
              >
                <strong>Direct SQL Input</strong>

                <span>
                  Paste or type a raw SQL query
                  directly for detection
                </span>
              </button>

              <button
                type="button"
                className={`mode-box ${mode === "llm" ? "selected" : ""
                  }`}
                onClick={() => handleModeChange("llm")}
              >
                <strong>LLM Prompt to SQL</strong>

                <span>
                  Enter a natural language prompt
                </span>
              </button>

            </div>

            {/* Model and Database Selectors */}

            <div className="controls-row">

              {mode === "llm" && (
                <div className="control-group">

                  <label htmlFor="llm-select">
                    LLM Generator Model
                  </label>

                  <select
                    id="llm-select"
                    value={llmModel}
                    onChange={(e) =>
                      setLlmModel(e.target.value)
                    }
                  >
                    <option value="GPT-4-Turbo">
                      GPT-4-Turbo
                    </option>

                    <option value="Claude-4.5-Sonnet">
                      Claude-4.5-Sonnet
                    </option>

                    <option value="Gemini-2.5-Flash">
                      Gemini-2.5-Flash
                    </option>

                    <option value="LLaMA2-13B">
                      LLaMA2-13B
                    </option>

                    <option value="Mistral-7B-v0.3">
                      Mistral-7B-v0.3
                    </option>

                    <option value="OpenChat-3.5-7B">
                      OpenChat-3.5-7B
                    </option>
                  </select>

                </div>
              )}

              <div className="control-group">

                <label htmlFor="db-select">
                  Target Database Sandbox
                </label>

                <select
                  id="db-select"
                  value={database}
                  onChange={(e) =>
                    setDatabase(e.target.value)
                  }
                >
                  <option value="MySQL">MySQL</option>
                  <option value="SQLite">SQLite</option>
                  <option value="PostgreSQL">
                    PostgreSQL
                  </option>
                </select>

              </div>

            </div>

            {/* Quick Samples */}

            <div className="samples-bar">

              <span className="samples-label">
                Quick Samples:
              </span>

              {mode === "direct"
                ? SAMPLE_DIRECT_SQL.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    className="sample-chip"
                    onClick={() => {
                      setInputText(sample.query);
                      setResult(null);
                    }}
                  >
                    {sample.label}
                  </button>
                ))
                : SAMPLE_LLM_PROMPTS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    className="sample-chip"
                    onClick={() => {
                      setInputText(sample.prompt);
                      setResult(null);
                    }}
                  >
                    {sample.label}
                  </button>
                ))}

            </div>

            {/* Input */}

            <textarea
              className="input-area"
              value={inputText}
              onChange={(e) => {
                setInputText(e.target.value);
                setResult(null);
              }}
              placeholder={
                mode === "direct"
                  ? "Enter SQL query here..."
                  : "Enter natural language prompt here..."
              }
            />

            <button
              type="submit"
              className="primary-btn"
              disabled={loading}
            >
              {loading
                ? "Analyzing..."
                : "Run Detection & Check"}
            </button>

          </form>

          {/* Detection Results: Show only after Analyze */}

          {result && (
            <div className="card">

              <div className="card-title">

                <span>Detection Results</span>

                {renderRiskBadge(result.riskLevel)}

              </div>

              {mode === "llm" && (
                <>
                  <div className="control-group">
                    <label>
                      Generated SQL Query ({llmModel})
                    </label>
                  </div>

                  <div className="sql-preview">
                    {result.generatedSQL ||
                      "SQL generation is not configured in the current backend."}
                  </div>
                </>
              )}

              <div className="detectors-grid">

                <div className="detector-card">

                  <div className="detector-name">
                    1. Regex (OWASP CRS)
                  </div>

                  {renderStatusBadge(
                    result.detectors.regex.status
                  )}

                  <div className="detector-conf">
                    Confidence:{" "}
                    {result.detectors.regex.confidence}%
                  </div>

                </div>

                <div className="detector-card">

                  <div className="detector-name">
                    2. Decision Tree (ML)
                  </div>

                  {renderStatusBadge(
                    result.detectors.decisionTree.status
                  )}

                  <div className="detector-conf">
                    Confidence:{" "}
                    {result.detectors.decisionTree.confidence}%
                  </div>

                </div>

                <div className="detector-card">

                  <div className="detector-name">
                    3. CNN (Deep Learning)
                  </div>

                  {renderStatusBadge(
                    result.detectors.cnn.status
                  )}

                  <div className="detector-conf">
                    Confidence:{" "}
                    {result.detectors.cnn.confidence}%
                  </div>

                </div>

                <div className="detector-card">

                  <div className="detector-name">
                    4. RoBERTa + MLP
                  </div>

                  {renderStatusBadge(
                    result.detectors.roberta.status
                  )}

                  <div className="detector-conf">
                    Confidence:{" "}
                    {result.detectors.roberta.confidence}%
                  </div>

                </div>

              </div>

              {/* Explanation */}

              <div className="summary-strip">
                <div>
                  <strong>Detectors Flagged:</strong>{" "}
                  {flaggedTotal} / 4
                </div>

                <div>
                  <strong>Sandbox ({database}):</strong>{" "}
                  Detection only — no SQL execution
                </div>
              </div>

              <p>
                <strong>Explanation:</strong>{" "}
                {result.explanation}
              </p>

            </div>
          )}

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
                    <td colSpan="7">
                      No test runs yet. Go to Live Analyzer
                      to run checks.
                    </td>
                  </tr>

                ) : (

                  history.map((row) => (

                    <tr key={row.id}>

                      <td>{row.timestamp}</td>
                      <td>{row.mode}</td>

                      <td className="code-cell">
                        {row.input}
                      </td>

                      <td className="code-cell">
                        {row.generatedSQL}
                      </td>

                      <td>{row.database}</td>
                      <td>{row.verdict}</td>

                      <td>
                        {renderRiskBadge(row.riskLevel)}
                      </td>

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
              <span>
                Detector F1-Score: Traditional SQLi
                vs. LLM-Generated SQLi (%)
              </span>
            </div>

            {DETECTOR_BENCHMARKS.map((item) => (

              <div className="bar-item" key={item.name}>

                <div className="bar-header">

                  <strong>{item.name}</strong>

                  <span>
                    Traditional: {item.traditionalF1}%
                    {" | "}
                    LLM-SQLi: {item.llmF1}%
                  </span>

                </div>

                <div className="bar-track">
                  <div
                    className="bar-fill-trad"
                    style={{
                      width: `${item.traditionalF1}%`,
                    }}
                    title="Traditional SQLi F1"
                  />
                </div>

                <div className="bar-track">
                  <div
                    className="bar-fill-llm"
                    style={{
                      width: `${item.llmF1}%`,
                    }}
                    title="LLM-Generated SQLi F1"
                  />
                </div>

              </div>

            ))}

          </div>

          <div className="card">

            <div className="card-title">
              <span>
                Average Penetration Rate Across Databases
              </span>
            </div>

            {DB_VULNERABILITY_STATS.map((item) => (

              <div className="bar-item" key={item.db}>

                <div className="bar-header">

                  <strong>
                    {item.db} ({item.status})
                  </strong>

                  <span>{item.penetrationRate}%</span>

                </div>

                <div className="bar-track">

                  <div
                    className="bar-fill-db"
                    style={{
                      width: `${Math.min(
                        item.penetrationRate * 5,
                        100
                      )
                        }%`,
                    }}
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
