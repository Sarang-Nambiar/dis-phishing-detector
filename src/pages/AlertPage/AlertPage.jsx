import ReactMarkdown from 'react-markdown'
import './AlertPage.css'

export default function AlertPage({ result, onBack }) {
  const { url, verdict, confidence, reasoning, url_report, content_report } = result
  const phishing = verdict === 'likely_phishing'
  const pct = Math.round(confidence * 100)

  return (
    <div className={`alert ${phishing ? 'alert-danger' : 'alert-safe'}`}>
      <div className="verdict-banner">
        <span className="verdict-icon">{phishing ? '⚠️' : '✅'}</span>
        <h1>{phishing ? 'Likely phishing' : 'Likely safe'}</h1>
        <p className="verdict-url" title={url}>
          {url}
        </p>
      </div>

      <div className="confidence">
        <div className="confidence-label">
          <span>Confidence</span>
          <span>{pct}%</span>
        </div>
        <div className="confidence-track">
          <div className="confidence-fill" style={{ width: `${pct}%` }} />
        </div>
      </div>

      <section className="reasoning">
        <h2>Why</h2>
        <div className="markdown">
          <ReactMarkdown>{reasoning}</ReactMarkdown>
        </div>
      </section>

      <details className="report">
        <summary>URL analysis report</summary>
        <div className="markdown">
          <ReactMarkdown>{url_report}</ReactMarkdown>
        </div>
      </details>
      <details className="report">
        <summary>Page content report</summary>
        <div className="markdown">
          <ReactMarkdown>{content_report}</ReactMarkdown>
        </div>
      </details>

      <button className="back-button" onClick={onBack}>
        Scan another URL
      </button>
    </div>
  )
}
