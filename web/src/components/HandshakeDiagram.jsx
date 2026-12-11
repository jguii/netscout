export default function HandshakeDiagram({ portResult, host }) {
  if (!portResult) {
    return (
      <div className="trace-empty serif">
        Selecione uma porta na tabela ao lado para inspecionar o fluxo passo a passo.
      </div>
    );
  }

  const isUDP = portResult.protocol === 'udp';

  return (
    <div className="trace-view">
      <div className="trace-top">
        <div>
          <span className="field-label mono">
            {isUDP ? 'FLUXO UDP · SEM HANDSHAKE' : 'TCP 3-WAY HANDSHAKE'}
          </span>
          <h3 className="display trace-heading">
            PORTA {portResult.port} · {portResult.service.toUpperCase()}
          </h3>
        </div>
        <span className={`state-tag mono state-${portResult.state.replace('|', '-')}`}>
          {portResult.state}
        </span>
      </div>

      <div className="actors-strip mono">
        <span>NETSCOUT (CLIENTE)</span>
        <span>
          {host}:{portResult.port}
        </span>
      </div>

      <ol className="trace-list">
        {(portResult.trace || []).map((step) => {
          const isC2S = step.direction === 'client -> server';
          const isS2C = step.direction === 'server -> client';
          const tone =
            step.packet === 'RST' || step.packet === 'ICMP PORT UNREACHABLE'
              ? 'tone-red'
              : step.packet === 'TIMEOUT' || step.packet === 'NO RESPONSE (TIMEOUT)'
                ? 'tone-warm'
                : step.packet === 'SYN-ACK' ||
                    step.packet === 'ACK' ||
                    step.packet === 'UDP RESPONSE' ||
                    step.packet === 'BANNER'
                  ? 'tone-lime'
                  : 'tone-neutral';

          return (
            <li key={step.step} className="trace-item">
              <div className="trace-arrow-row">
                <span className="trace-step-idx mono">0{step.step}</span>
                {isC2S && (
                  <div className="wire wire-right">
                    <span className={`pkt-label mono ${tone}`}>{step.packet}</span>
                    <span className="wire-line" />
                    <span className="wire-tip">→</span>
                  </div>
                )}
                {isS2C && (
                  <div className="wire wire-left">
                    <span className="wire-tip">←</span>
                    <span className="wire-line" />
                    <span className={`pkt-label mono ${tone}`}>{step.packet}</span>
                  </div>
                )}
                {!isC2S && !isS2C && (
                  <div className="wire wire-info">
                    <span className={`pkt-label mono ${tone}`}>{step.packet}</span>
                  </div>
                )}
              </div>
              <p className="trace-caption serif">{step.detail}</p>
            </li>
          );
        })}
      </ol>

      {portResult.banner && (
        <div className="banner-readout">
          <span className="field-label mono">Banner / Resposta</span>
          <code className="mono">{portResult.banner}</code>
        </div>
      )}
    </div>
  );
}
