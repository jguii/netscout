const MODULES = [
  {
    id: 'subnet',
    index: '01',
    title: 'SUBNET CALCULATOR',
    description:
      'Calcule endereço de rede, broadcast, máscara, wildcard e a faixa completa de hosts utilizáveis.',
  },
  {
    id: 'scanner',
    index: '02',
    title: 'PORT SCANNER',
    description:
      'Descubra portas TCP e UDP abertas, identifique serviços ativos e acompanhe as etapas da conexão.',
  },
  {
    id: 'compare',
    index: '03',
    title: 'SAME SUBNET CHECK',
    description:
      'Verifique se dois endereços IP pertencem à mesma rede local ou se precisam passar por um roteador.',
  },
];

export default function Hub({ onSelect, apiStatus }) {
  return (
    <div className="hub-split">
      <section className="hero-left cell">
        <div className="hero-lockup">
          <span className="script-mark">NetScout</span>
          <h1 className="hero-headline display">
            NETWORK
            <br />
            LOGIC &amp;
            <br />
            SOCKETS
            <br />
            LAB
          </h1>
        </div>

        {apiStatus === 'offline' && (
          <p className="hero-status serif">
            Serviço desconectado — inicie com <span className="inline-mono">.\netscout.exe serve</span>
          </p>
        )}
      </section>

      <nav className="modules-stack" aria-label="Módulos do NetScout">
        {MODULES.map((mod) => (
          <button
            key={mod.id}
            type="button"
            className="module-block cell"
            onClick={() => onSelect(mod.id)}
          >
            <div className="module-top">
              <div>
                <span className="tool-index mono">{mod.index}</span>
                <h2 className="display module-title">{mod.title}</h2>
              </div>
              <span className="circle-btn" aria-hidden="true">
                →
              </span>
            </div>
            <p className="serif module-desc">{mod.description}</p>
          </button>
        ))}
      </nav>
    </div>
  );
}
