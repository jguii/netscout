import { useState } from 'react';
import { calculateSubnet } from '../api.js';

const PRESETS = ['192.168.10.75/26', '192.168.1.50/24', '10.20.30.40/16', '172.16.5.20/31'];

function BinaryRow({ label, value, binary, cidr }) {
  let bitIndex = 0;

  return (
    <div className="binary-row">
      <div className="binary-meta">
        <span className="binary-name">{label}</span>
        <span className="mono muted">{value}</span>
      </div>
      <div className="binary-bits mono">
        {binary.split('').map((ch, idx) => {
          if (ch === '.') {
            return (
              <span key={idx} className="bit-dot">
                .
              </span>
            );
          }
          const isNet = bitIndex < cidr;
          bitIndex += 1;
          return (
            <span
              key={idx}
              className={isNet ? 'bit bit-net' : 'bit bit-host'}
              title={isNet ? `Bit ${bitIndex} (Rede)` : `Bit ${bitIndex} (Host)`}
            >
              {ch}
            </span>
          );
        })}
      </div>
    </div>
  );
}

export default function SubnetTool() {
  const [cidrInput, setCidrInput] = useState('192.168.10.75/26');
  const [result, setResult] = useState(null);
  const [showBinary, setShowBinary] = useState(false);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function handleCalculate(e, overrideValue) {
    if (e) e.preventDefault();
    const target = overrideValue ?? cidrInput;
    setError('');
    setLoading(true);
    try {
      const data = await calculateSubnet(target);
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
          <span className="mono tool-index">01 / SUBNET</span>
          <h1 className="display page-title">SUBNET CALCULATOR</h1>
          <p className="serif page-lead">
            Informe um endereço IPv4 com prefixo CIDR para descobrir o endereço de rede, o
            broadcast, a máscara de sub-rede e a faixa de hosts utilizáveis.
          </p>
        </div>

        <form className="minimal-form" onSubmit={handleCalculate}>
          <div className="input-group">
            <label htmlFor="cidr-input" className="field-label mono">
              IP / Prefixo CIDR
            </label>
            <div className="input-action-row">
              <input
                id="cidr-input"
                type="text"
                className="editorial-input mono"
                value={cidrInput}
                onChange={(e) => setCidrInput(e.target.value)}
                placeholder="192.168.10.75/26"
                autoFocus
              />
              <button type="submit" className="action-btn display" disabled={loading}>
                {loading ? 'CALCULANDO...' : 'CALCULAR →'}
              </button>
            </div>
          </div>

          <div className="inline-presets serif">
            <span className="muted">Exemplos:</span>
            {PRESETS.map((p) => (
              <button
                key={p}
                type="button"
                className="text-link mono"
                onClick={() => {
                  setCidrInput(p);
                  handleCalculate(null, p);
                }}
              >
                {p}
              </button>
            ))}
          </div>
        </form>

        {error && <div className="notice notice-error">{error}</div>}
      </section>

      {result && (
        <>
          <section className="metrics-matrix">
            <div className="metric-cell cell">
              <span className="field-label mono">Endereço de Rede</span>
              <strong className="mono metric-val accent-lime">
                {result.network}/{result.cidr}
              </strong>
              <span className="serif muted-sm">Identificador inicial da sub-rede</span>
            </div>
            <div className="metric-cell cell">
              <span className="field-label mono">Broadcast</span>
              <strong className="mono metric-val accent-warm">{result.broadcast}</strong>
              <span className="serif muted-sm">Endereço de envio para todos os hosts</span>
            </div>
            <div className="metric-cell cell">
              <span className="field-label mono">Máscara de Sub-rede</span>
              <strong className="mono metric-val">{result.mask}</strong>
              <span className="mono muted-sm">Wildcard Mask: {result.wildcard}</span>
            </div>
            <div className="metric-cell cell">
              <span className="field-label mono">Faixa de Hosts</span>
              <strong className="mono metric-val">
                {result.firstHost} — {result.lastHost}
              </strong>
              <span className="serif muted-sm">
                {result.usableHosts.toLocaleString('pt-BR')} utilizáveis de{' '}
                {result.totalAddresses.toLocaleString('pt-BR')} endereços
              </span>
            </div>
          </section>

          <section className="cell disclosure-cell">
            <button
              type="button"
              className="disclosure-toggle"
              onClick={() => setShowBinary((v) => !v)}
            >
              <div>
                <span className="display disclosure-title">REPRESENTAÇÃO BINÁRIA (32 BITS)</span>
                <span className="serif muted-sm">
                  {showBinary
                    ? 'Ocultar visualização em binário'
                    : `Ver a separação entre os ${result.cidr} bits de rede e ${32 - result.cidr} bits de host`}
                </span>
              </div>
              <span className="circle-btn" aria-hidden="true">
                {showBinary ? '↑' : '↓'}
              </span>
            </button>

            {showBinary && (
              <div className="binary-drawer">
                <div className="binary-legend mono">
                  <span>
                    <i className="legend-mark mark-net" /> Parte de Rede ({result.cidr} bits)
                  </span>
                  <span>
                    <i className="legend-mark mark-host" /> Parte de Host ({32 - result.cidr} bits)
                  </span>
                </div>
                <BinaryRow
                  label="IP Informado"
                  value={result.ip}
                  binary={result.ipBinary}
                  cidr={result.cidr}
                />
                <BinaryRow
                  label={`Máscara de Sub-rede (/${result.cidr})`}
                  value={result.mask}
                  binary={result.maskBinary}
                  cidr={result.cidr}
                />
                <BinaryRow
                  label="Endereço de Rede"
                  value={result.network}
                  binary={result.networkBinary}
                  cidr={result.cidr}
                />
                <BinaryRow
                  label="Broadcast"
                  value={result.broadcast}
                  binary={result.broadcastBinary}
                  cidr={result.cidr}
                />
              </div>
            )}
          </section>
        </>
      )}
    </div>
  );
}
