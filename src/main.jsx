import React from 'react'
import ReactDOM from 'react-dom/client'
import EthSecurityToolkit from './App.jsx'

const style = document.createElement('style')
style.textContent = `
  * { margin: 0; padding: 0; box-sizing: border-box; }
  body { background: #07080c; }
`
document.head.appendChild(style)

ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <EthSecurityToolkit />
  </React.StrictMode>
)
