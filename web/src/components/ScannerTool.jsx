import { useEffect, useRef, useState } from 'react';
import { getClientInfo, runPortScan } from '../api.js';
import HandshakeDiagram from './HandshakeDiagram.jsx';

export default function ScannerTool() {
  const [clientInfo, setClientInfo] = useState({
    ip: '',
    isPublicIp: false,
    policy: 'local',
    maxPorts: 2048,
    maxWorkers: 200,
  });

  const [host, setHost] = useState('127.0.0.1');
  const [protocol, setProtocol] = useState('tcp');
  const [ports, setPorts] = useState('22,80,135,443,445,5173,8080');
  const [timeoutMs, setTimeoutMs] = useState('800');
  const [workers, setWorkers] = useState('20');
  const [grabBanners, setGrabBanners] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);

  const [report, setReport] = useState(null);
  const [selectedPort, setSelectedPort] = useState(null);
  const [stateFilter, setStateFilter] = useState('all');
  const [error, setError] = useState('');
  const [rateLimitWarning, setRateLimitWarning] = useState('');
  const [loading, setLoading] = useState(false);

  const abortRef = useRef(null);

  useEffect(() => {
    let active = true;
    getClientInfo()
      .then((info) => {
        if (!active) return;
        setClientInfo(info);
        if (info.policy !== 'local') {
          setHost(info.isPublicIp ? info.ip : 'scanme.nmap.org');
          setPorts('22,80,443,8080');
          setWorkers(String(Math.min(20, info.maxWorkers || 20)));
        }
      })
      .catch(() => {});

    return () => {
      active = false;
      if (abortRef.current) {
        abortRef.current.abort();
      }
    };
  }, []);

  const presets = [
    ...(clientInfo.policy === 'local'
      ? [
          {
            label: 'Localhost TCP',
            host: '127.0.0.1',
            protocol: 'tcp',
            ports: '22,80,135,443,445,5173,8080',
            timeoutMs: 700,
          },
        ]
      : []),
    ...(clientInfo.isPublicIp
      ? [
          {
            label: `Meu IP (${clientInfo.ip})`,
            host: clientInfo.ip,
            protocol: 'tcp',
            ports: '22,80,443,8080',
            timeoutMs: 1200,
          },
        ]
      : []),
    {
      label: 'Nmap Lab (TCP)',
      host: 'scanme.nmap.org',
      protocol: 'tcp',
      ports: '22,80,443,9929',
      timeoutMs: 1500,
    },
    {
      label: 'Google DNS (53/UDP)',
      host: '8.8.8.8',
      protocol: 'udp',
      ports: '53',
      timeoutMs: 1500,
    },
    {
      label: 'NTP Brasil (123/UDP)',
      host: 'a.st1.ntp.br',
      protocol: 'udp',
      ports: '123',
      timeoutMs: 1500,
    },
  ];

  async function handleScan(e) {
    if (e) e.preventDefault();
    if (abortRef.current) {
      abortRef.current.abort();
    }
    const controller = new AbortController();
    abortRef.current = controller;

    setError('');
    setRateLimitWarning('');
    setLoading(true);
    try {
      const data = await runPortScan(
        {
          host,
          protocol,
          ports,
          timeoutMs: Number(timeoutMs),
          workers: Number(workers),
          grabBanners,
        },
        controller.signal
      );
      setReport(data);
      setStateFilter('all');
      const firstOpen = data.results.find((r) => r.state === 'open') || data.results[0] || null;
      setSelectedPort(firstOpen);
    } catch (err) {
      if (err.name === 'AbortError') return;
      if (err.status === 429 || err.status === 503) {
        setRateLimitWarning(err.message);
      } else {
        setError(err.message);
      }
    } finally {
      if (abortRef.current === controller) {
        setLoading(false);
      }
    }
  }

  function applyPreset(p) {
    setHost(p.host);
    setProtocol(p.protocol);
    setPorts(p.ports);
    setTimeoutMs(String(p.timeoutMs));
  }

  const filteredResults = report
    ? report.results.filter((r) => (stateFilter === 'all' ? true : r.state === stateFilter))
    : [];

  return (
    <div className="workspace-grid">
      <section className="workspace-intro cell">
        <div className="intro-header-row">
          <div>
            <span className="mono tool-index">02 / SCANNER</span>
            <h1 className="display page-title">PORT SCANNER</h1>
            <p className="serif page-lead">
              Teste portas TCP ou UDP em um endereço para descobrir serviços abertos, ler banners
              de identificação e acompanhar cada etapa da conexão.
            </p>
          </div>

          <div className="proto-toggle mono" role="group" aria-label="Protocolo">
            <button
              type="button"
              className={protocol === 'tcp' ? 'active' : ''}
              onClick={() => setProtocol('tcp')}
            >
              TCP
            </button>
            <button
              type="button"
              className={protocol === 'udp' ? 'active' : ''}
              onClick={() => setProtocol('udp')}
            >
              UDP
            </button>
          </div>
        </div>

        <form className="minimal-form" onSubmit={handleScan}>
          <div className="scanner-primary-row">
            <div className="input-group">
              <label htmlFor="scan-host" className="field-label mono">
                Host ou IP
              </label>
              <input
                id="scan-host"
                type="text"
                className="editorial-input mono"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="scanme.nmap.org"
                autoFocus
              />
            </div>

            <div className="input-group">
              <label htmlFor="scan-ports" className="field-label mono">
                Portas (máx. {clientInfo.maxPorts} por varredura)
              </label>
              <input
                id="scan-ports"
                type="text"
                className="editorial-input mono"
                value={ports}
                onChange={(e) => setPorts(e.target.value)}
                placeholder="22,80,443 ou 8000-8010"
              />
            </div>

            <button type="submit" className="action-btn display" disabled={loading}>
              {loading ? 'ESCANEANDO...' : `ESCANEAR ${protocol.toUpperCase()} →`}
            </button>
          </div>

          <div className="form-footer-row">
            <div className="inline-presets serif">
              <span className="muted">Presets:</span>
              {presets.map((p) => (
                <button
                  key={p.label}
                  type="button"
                  className="text-link"
                  onClick={() => applyPreset(p)}
                >
                  {p.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              className="text-link mono"
              onClick={() => setShowAdvanced((v) => !v)}
            >
              {showAdvanced ? 'Ocultar opções avançadas ↑' : 'Opções avançadas ↓'}
            </button>
          </div>

          {showAdvanced && (
            <div className="advanced-drawer">
              <div className="input-group">
                <label htmlFor="scan-timeout" className="field-label mono">
                  Timeout por porta (ms)
                </label>
                <input
                  id="scan-timeout"
                  type="number"
                  min="100"
                  max="5000"
                  className="editorial-input mono"
                  value={timeoutMs}
                  onChange={(e) => setTimeoutMs(e.target.value)}
                />
                <span className="field-hint serif">
                  Quanto tempo esperar por resposta antes de marcar como filtrada. Valores baixos
                  deixam o scan mais rápido; valores maiores evitam falhas em redes lentas.
                </span>
              </div>

              <div className="input-group">
                <label htmlFor="scan-workers" className="field-label mono">
                  Conexões simultâneas (máx. {clientInfo.maxWorkers})
                </label>
                <input
                  id="scan-workers"
                  type="number"
                  min="1"
                  max={clientInfo.maxWorkers}
                  className="editorial-input mono"
                  value={workers}
                  onChange={(e) => setWorkers(e.target.value)}
                />
                <span className="field-hint serif">
                  Quantas portas são testadas ao mesmo tempo em paralelo. Aumentar acelera faixas
                  grandes, mas usa mais conexões simultâneas da rede.
                </span>
              </div>

              {protocol === 'tcp' && (
                <div className="input-group">
                  <span className="field-label mono">Identificação de serviço</span>
                  <label className="editorial-check serif">
                    <input
                      type="checkbox"
                      checked={grabBanners}
                      onChange={(e) => setGrabBanners(e.target.checked)}
                    />
                    Capturar banners (SSH, FTP, HTTP)
                  </label>
                  <span className="field-hint serif">
                    Lê a mensagem inicial enviada por serviços abertos para identificar qual
                    aplicação está respondendo naquela porta.
                  </span>
                </div>
              )}
            </div>
          )}
        </form>

        {rateLimitWarning && <div className="notice notice-warn">{rateLimitWarning}</div>}
        {error && <div className="notice notice-error">{error}</div>}
      </section>

      {report && (
        <section className="scan-output-section">
          <div className="scan-meta-bar cell">
            <div className="mono meta-summary">
              <strong>{report.host}</strong>
              <span className="muted">({report.resolvedIp})</span>
              <span className="muted">·</span>
              <span>{report.protocol.toUpperCase()}</span>
              <span className="muted">·</span>
              <span className="muted">{report.durationMs}ms</span>
            </div>

            <div className="filter-bar mono">
              <button
                type="button"
                className={stateFilter === 'all' ? 'active' : ''}
                onClick={() => setStateFilter('all')}
              >
                Todas ({report.totalScanned})
              </button>
              <button
                type="button"
                className={stateFilter === 'open' ? 'active' : ''}
                onClick={() => setStateFilter('open')}
              >
                Open ({report.openCount})
              </button>
              <button
                type="button"
                className={stateFilter === 'closed' ? 'active' : ''}
                onClick={() => setStateFilter('closed')}
              >
                Closed ({report.closedCount})
              </button>
              {report.protocol === 'tcp' ? (
                <button
                  type="button"
                  className={stateFilter === 'filtered' ? 'active' : ''}
                  onClick={() => setStateFilter('filtered')}
                >
                  Filtered ({report.filteredCount})
                </button>
              ) : (
                <button
                  type="button"
                  className={stateFilter === 'open|filtered' ? 'active' : ''}
                  onClick={() => setStateFilter('open|filtered')}
                >
                  Open|Filtered ({report.openFilteredCount})
                </button>
              )}
            </div>
          </div>

          <div className="scan-split">
            <div className="cell table-cell">
              <table className="editorial-table">
                <thead>
                  <tr className="mono">
                    <th>Porta</th>
                    <th>Serviço</th>
                    <th>Estado</th>
                    <th>Tempo</th>
                    <th>Banner</th>
                  </tr>
                </thead>
                <tbody>
                  {filteredResults.length === 0 ? (
                    <tr>
                      <td colSpan="5" className="serif muted center-cell">
                        Nenhuma porta neste filtro.
                      </td>
                    </tr>
                  ) : (
                    filteredResults.map((item) => {
                      const isSelected = selectedPort && selectedPort.port === item.port;
                      return (
                        <tr
                          key={item.port}
                          className={isSelected ? 'selected' : ''}
                          onClick={() => setSelectedPort(item)}
                        >
                          <td className="mono">
                            <strong>{item.port}</strong>
                            <span className="muted">/{item.protocol}</span>
                          </td>
                          <td className="serif">{item.service}</td>
                          <td>
                            <span className={`state-tag mono state-${item.state.replace('|', '-')}`}>
                              {item.state}
                            </span>
                          </td>
                          <td className="mono muted">{item.latencyMs}ms</td>
                          <td className="mono banner-col">{item.banner || '—'}</td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            <div className="cell trace-cell">
              <HandshakeDiagram portResult={selectedPort} host={report.resolvedIp} />
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
