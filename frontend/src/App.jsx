import { useState } from "react"

const API_URL = import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"

function App() {
  const [code, setCode] = useState("")
  const [result, setResult] = useState(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState("")

  const analyzeCode = async () => {
    if (!code.trim()) {
      setError("Please enter some Python code first.")
      return
    }

    setLoading(true)
    setError("")
    setResult(null)

    try {
      const response = await fetch(`${API_URL}/analyze`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ code }),
      })

      if (!response.ok) {
        throw new Error(`Server returned ${response.status}`)
      }

      const data = await response.json()

if (!data.success) {
  setError(
    `${data.error}${data.line ? ` (Line ${data.line})` : ""}${
      data.details ? `: ${data.details}` : ""
    }`
  )
  setResult(null)
  return
}

setResult(data)
    } catch (err) {
      setError(
        "Unable to connect to the backend. Make sure FastAPI is running on port 8000."
      )
    } finally {
      setLoading(false)
    }
  }

  const getSeverityClass = (severity) => {
    if (severity === "HIGH") return "severity-high"
    if (severity === "MEDIUM") return "severity-medium"
    return "severity-low"
  }

  return (
    <div className="app">
      <header className="header">
        <div>
          <div className="logo">
            <span className="logo-icon">⚡</span>
            AI Code Reviewer
          </div>
          <p className="subtitle">
            Security-focused static analysis for Python code
          </p>
        </div>

        <div className="status">
          <span className="status-dot"></span>
          Analyzer Online
        </div>
      </header>

      <main className="container">
        <section className="hero">
          <h1>Find security vulnerabilities before they become problems.</h1>
          <p>
            Paste your Python code below and analyze it using automated
            security rules and static analysis.
          </p>
        </section>

        <section className="editor-card">
          <div className="card-header">
            <div>
              <h2>Code Analysis</h2>
              <span>Python</span>
            </div>

            <button
              className="analyze-button"
              onClick={analyzeCode}
              disabled={loading}
            >
              {loading ? "Analyzing..." : "Analyze Code"}
            </button>
          </div>

          <textarea
            className="code-editor"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            placeholder={`# Paste your Python code here...

password = "admin123"

eval(user_input)

query = "SELECT * FROM users WHERE id = " + user_id`}
            spellCheck="false"
          />
        </section>

        {error && (
          <div className="error-box">
            <strong>Analysis Error</strong>
            <p>{error}</p>
          </div>
        )}

        {result && (
          <section className="results">
            <div className="results-header">
  <div>
    <h2>Security Analysis</h2>
    <p>
      Automated analysis completed successfully.
    </p>
  </div>

  <div className="results-actions">
    <div className="risk-level">
      <span>Risk Level</span>
      <strong>{result.risk_level ?? "UNKNOWN"}</strong>
    </div>

    <div className="scan-status">
      ✓ Scan Complete
    </div>
  </div>
</div>
<div className={`risk-banner ${result.risk_level?.toLowerCase().replace(" ", "-")}`}>
  <div>
    <span>Overall Security Risk</span>
    <strong>{result.risk_level || "UNKNOWN"}</strong>
  </div>
  <div className="risk-banner-icon">
    {result.risk_level === "HIGH RISK" ? "⚠" : "✓"}
  </div>
</div>
<div className="security-score">
  <div className="score-header">
    <span>Security Score</span>
    <strong>{result.security_score ?? 0}/100</strong>
  </div>

  <div className="score-bar">
    <div
      className="score-fill"
      style={{
        width: `${result.security_score ?? 0}%`,
      }}
    ></div>
  </div>

  <p>
    Higher scores indicate fewer detected security risks.
  </p>
</div>
            
            <div className="summary-grid">
              <div className="summary-card total">
                <span>Total Issues</span>
                <strong>{result.summary?.total ?? 0}</strong>
              </div>

              <div className="summary-card high">
                <span>High Severity</span>
                <strong>{result.summary?.high ?? 0}</strong>
              </div>

              <div className="summary-card medium">
                <span>Medium Severity</span>
                <strong>{result.summary?.medium ?? 0}</strong>
              </div>

              <div className="summary-card low">
                <span>Low Severity</span>
                <strong>{result.summary?.low ?? 0}</strong>
              </div>
            </div>
            <div className="code-stats">
  <div className="stat-item">
    <span>Functions</span>
    <strong>{result.functions ?? 0}</strong>
  </div>

  <div className="stat-item">
    <span>Classes</span>
    <strong>{result.classes ?? 0}</strong>
  </div>
  <div className="stat-item">
  <span>Imports</span>
  <strong>{result.imports ?? 0}</strong>
</div>

  

  <div className="stat-item">
  <span>Security Rules</span>
  <strong>{result.security_rules ?? 0}</strong>
</div>
</div>


            <div className="issues-section">
              <h2>Detected Vulnerabilities</h2>

              {result.issues?.length === 0 ? (
                <div className="no-issues">
                  <div className="success-icon">✓</div>
                  <h3>No security issues detected</h3>
                  <p>
                    The analyzer did not find any known security
                    patterns in this code.
                  </p>
                </div>
              ) : (
                result.issues?.map((issue, index) => (
                  <div className="issue-card" key={index}>
                    <div className="issue-top">
                      <div>
                        <h3>{issue.type}</h3>
                        <span className="line-number">
                          Line {issue.line}
                        </span>
                      </div>

                      <span
                        className={`severity ${getSeverityClass(
                          issue.severity
                        )}`}
                      >
                        {issue.severity}
                      </span>
                    </div>

                    <div className="issue-content">
                      <p>
                        <strong>What was detected</strong>
                      </p>
                      <p>{issue.message}</p>

                      {issue.recommendation && (
                        <>
                          <p className="recommendation-title">
                            Recommended Fix
                          </p>
                          <p className="recommendation">
                            {issue.recommendation}
                          </p>
                        </>
                      )}

                    {issue.ai_explanation && (
  <>
    <p className="recommendation-title">
      AI Explanation
    </p>
    <p>{issue.ai_explanation}</p>
  </>
)}

{issue.ai_status === "unavailable" && (
  <>
    <p className="recommendation-title">
      AI Explanation
    </p>
    <p>
      AI explanation is currently unavailable. The security
      finding was detected successfully using static analysis.
    </p>
  </>
)} 
                    </div>
                  </div>
                ))
              )}
            </div>
          </section>
        )}
      </main>

      <footer>
        <p>AI Code Reviewer • Security Analysis Platform</p>
      </footer>
    </div>
  )
}

export default App


