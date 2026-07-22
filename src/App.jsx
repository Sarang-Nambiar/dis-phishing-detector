import { useEffect, useState } from 'react'
import './App.css'
import LandingPage from './pages/LandingPage/LandingPage'
import AlertPage from './pages/AlertPage/AlertPage'
import { analyzeUrl } from './api'

async function getActiveTabUrl() {
  // chrome.tabs is absent when running as a plain web page (npm run dev)
  if (typeof chrome === 'undefined' || !chrome.tabs?.query) return ''
  const [tab] = await chrome.tabs.query({ active: true, currentWindow: true })
  const url = tab?.url ?? ''
  return url.startsWith('http') ? url : ''
}

function App() {
  const [url, setUrl] = useState('')
  const [status, setStatus] = useState('idle') // idle | analyzing | error | done
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')

  useEffect(() => {
    getActiveTabUrl().then((tabUrl) => {
      if (tabUrl) setUrl(tabUrl)
    })
  }, [])

  async function handleAnalyze() {
    setStatus('analyzing')
    setError('')
    try {
      setResult(await analyzeUrl(url.trim()))
      setStatus('done')
    } catch (err) {
      setError(err.message)
      setStatus('error')
    }
  }

  function handleReset() {
    setStatus('idle')
    setResult(null)
    setError('')
  }

  if (status === 'done') {
    return <AlertPage result={result} onBack={handleReset} />
  }
  return (
    <LandingPage
      url={url}
      onUrlChange={setUrl}
      analyzing={status === 'analyzing'}
      error={status === 'error' ? error : ''}
      onAnalyze={handleAnalyze}
    />
  )
}

export default App
