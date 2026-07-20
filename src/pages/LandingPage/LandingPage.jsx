import './LandingPage.css'

export default function LandingPage({ url, onUrlChange, analyzing, error, onAnalyze }) {
  function handleSubmit(event) {
    event.preventDefault()
    if (url.trim()) onAnalyze()
  }

  return (
    <div className="landing">
      <header className="landing-header">
        <img src="/phishing-icon.png" alt="" className="landing-logo" />
        <div>
          <h1>Phishing Detector</h1>
          <p>Check if the page you're on is trying to steal your data</p>
        </div>
      </header>

      <form onSubmit={handleSubmit} className="landing-form">
        <label htmlFor="url-input">URL to analyze</label>
        <input
          id="url-input"
          type="text"
          value={url}
          placeholder="https://example.com/login"
          onChange={(event) => onUrlChange(event.target.value)}
          disabled={analyzing}
        />
        <button type="submit" className="scan-button" disabled={analyzing || !url.trim()}>
          {analyzing ? (
            <>
              <span className="spinner" />
              Analyzing…
            </>
          ) : (
            'Scan this page'
          )}
        </button>
      </form>

      {analyzing && (
        <p className="landing-hint">
          Running URL and page-content analysis — this can take up to a minute.
        </p>
      )}
      {error && <p className="landing-error">{error}</p>}
    </div>
  )
}
