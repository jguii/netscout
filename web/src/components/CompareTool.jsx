import { useState } from 'react';
import { compareSubnets } from '../api.js';

export default function CompareTool() {
  const [ipA, setIpA] = useState('192.168.10.75');
  const [ipB, setIpB] = useState('192.168.10.120');
  const [cidr, setCidr] = useState('26');
  const [result, setResult] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleCompare(e) {
    e.preventDefault();
    setError('');
    const trimmedCidr = String(cidr).trim();
    if (trimmedCidr === '' || !/^\d+$/.test(trimmedCidr)) {
      setError('Informe um prefixo CIDR válido entre 0 e 32.');
      setResult(null);
      return;
    }
    const parsedCidr = Number(trimmedCidr);
    if (parsedCidr < 0 || parsedCidr > 32) {
      setError('O prefixo CIDR deve estar entre 0 e 32.');
      setResult(null);
      return;
    }

    setLoading(true);
    try {
      const data = await compareSubnets(ipA, ipB, parsedCidr);
      setResult(data);
    } catch (err) {
      setError(err.message);
      setResult(null);
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="workspace-grid">
      <section className="workspace-intro cell">
        <div className="intro-left">
          <span className="mono tool-index">03 / COMPARE</span>
          <h1 className="display page-title">SAME SUBNET CHECK</h1>
          <p className="serif page-lead">
            Informe dois endereços IPv4 e o prefixo CIDR da rede para verificar se os dispositivos
            se comunicam diretamente na rede local ou se precisam passar por um roteador.
          </p>
        </div>

        <form className="minimal-form" onSubmit={handleCompare}>
          <div className="compare-inputs">
            <div className="input-group">
              <label htmlFor="ip-a" className="field-label mono">
                Endereço IP A
              </label>
              <input
                id="ip-a"
                type="text"
                className="editorial-input mono"
                value={ipA}
                onChange={(e) => setIpA(e.target.value)}
                autoFocus
              />
            </div>

            <div className="input-group">
              <label htmlFor="ip-b" className="field-label mono">
                Endereço IP B
              </label>
              <input
                id="ip-b"
                type="text"
                className="editorial-input mono"
                value={ipB}
                onChange={(e) => setIpB(e.target.value)}
              />
            </div>

            <div className="input-group cidr-narrow">
              <label htmlFor="cmp-cidr" className="field-label mono">
                CIDR (/)
              </label>
              <input
                id="cmp-cidr"
                type="number"
                min="0"
                max="32"
                className="editorial-input mono"
                value={cidr}
                onChange={(e) => setCidr(e.target.value)}
              />
            </div>
          </div>

          <div className="form-footer-row">
            <div className="inline-presets serif">
              <span className="muted">Testar:</span>
              <button
                type="button"
                className="text-link"
                onClick={() => {
                  setIpA('192.168.10.75');
                  setIpB('192.168.10.120');
                  setCidr('26');
                }}
              >
                Mesma sub-rede (/26)
              </button>
              <button
                type="button"
                className="text-link"
                onClick={() => {
                  setIpA('192.168.10.75');
                  setIpB('192.168.10.130');
                  setCidr('26');
                }}
              >
                Sub-redes diferentes (/26)
              </button>
            </div>
            <button type="submit" className="action-btn display" disabled={loading}>
              {loading ? 'VERIFICANDO...' : 'COMPARAR →'}
            </button>
          </div>
        </form>

        {error && <div className="notice notice-error">{error}</div>}
      </section>

      {result && (
        <section className="compare-verdict-grid">
          <div className="cell verdict-main">
            <span className="field-label mono">
              Resultado (Máscara /{result.cidr} · {result.mask})
            </span>
            <h2
              className={`display verdict-headline ${
                result.sameSubnet ? 'accent-lime' : 'accent-warm'
              }`}
            >
              {result.sameSubnet ? 'MESMA SUB-REDE' : 'SUB-REDES DIFERENTES'}
            </h2>
            <p className="serif page-lead">
              {result.sameSubnet
                ? 'Os dois dispositivos pertencem à mesma rede e podem trocar dados diretamente na rede local, sem passar pelo roteador.'
                : 'Cada endereço pertence a uma sub-rede diferente. Para se comunicarem, o tráfego precisa ser encaminhado por um roteador ou gateway.'}
            </p>
          </div>

          <div className="cell verdict-breakdown">
            <div className="breakdown-item">
              <span className="field-label mono">Sub-rede do IP A ({result.ipA})</span>
              <strong className="mono metric-val">{result.networkA}</strong>
            </div>
            <div className="breakdown-item">
              <span className="field-label mono">Sub-rede do IP B ({result.ipB})</span>
              <strong className="mono metric-val">{result.networkB}</strong>
            </div>
          </div>
        </section>
      )}
    </div>
  );
}
