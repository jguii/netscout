import { useEffect, useState } from 'react';
import { checkHealth } from './api.js';
import Hub from './components/Hub.jsx';
import SubnetTool from './components/SubnetTool.jsx';
import CompareTool from './components/CompareTool.jsx';
import ScannerTool from './components/ScannerTool.jsx';

const NAV_ITEMS = [
  { id: 'subnet', label: '01 Subnet' },
  { id: 'scanner', label: '02 Scanner' },
  { id: 'compare', label: '03 Compare' },
];

export default function App() {
  const [activeView, setActiveView] = useState('hub');
  const [apiStatus, setApiStatus] = useState('checking');

  async function verifyAPI() {
    try {
      await checkHealth();
      setApiStatus('online');
    } catch {
      setApiStatus('offline');
    }
  }

  useEffect(() => {
    verifyAPI();
    const timer = setInterval(verifyAPI, 12000);
    return () => clearInterval(timer);
  }, []);

  function openView(nextView) {
    setActiveView(nextView);
    window.scrollTo({ top: 0, behavior: 'instant' });
  }

  return (
    <div className="frame">
      {activeView !== 'hub' && (
        <header className="tool-bar">
          <div className="tool-bar-left">
            <button
              type="button"
              className="circle-btn"
              onClick={() => openView('hub')}
              aria-label="Voltar ao início"
              title="Voltar ao início"
            >
              ←
            </button>
            <button
              type="button"
              className="brand-wordmark"
              onClick={() => openView('hub')}
            >
              NetScout
            </button>
          </div>

          <nav className="minimal-nav mono" aria-label="Trocar ferramenta">
            {NAV_ITEMS.map((item) => (
              <button
                key={item.id}
                type="button"
                className={activeView === item.id ? 'active' : ''}
                onClick={() => openView(item.id)}
              >
                {item.label}
              </button>
            ))}
          </nav>

          <div className="api-footnote serif">
            {apiStatus === 'offline' && 'Serviço desconectado'}
          </div>
        </header>
      )}

      <main className="canvas">
        {activeView === 'hub' && <Hub onSelect={openView} apiStatus={apiStatus} />}
        {activeView === 'subnet' && <SubnetTool />}
        {activeView === 'compare' && <CompareTool />}
        {activeView === 'scanner' && <ScannerTool />}
      </main>
    </div>
  );
}
