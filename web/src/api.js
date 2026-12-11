const API_BASE =
  import.meta.env.VITE_API_URL ?? (import.meta.env.PROD ? '' : 'http://127.0.0.1:8080');

async function requestJSON(path, options = {}) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      headers: {
        'Content-Type': 'application/json',
        ...(options.headers || {}),
      },
      ...options,
    });
  } catch (err) {
    if (err.name === 'AbortError') {
      throw err;
    }
    throw new Error('Não foi possível conectar ao servidor NetScout. Verifique se o serviço está ativo.');
  }

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    const retryAfter = response.headers.get('Retry-After');
    const err = new Error(data.error || `Erro HTTP ${response.status}`);
    err.status = response.status;
    err.retryAfter = retryAfter ? Number(retryAfter) : null;
    throw err;
  }

  return data;
}

export function checkHealth() {
  return requestJSON('/api/health', { method: 'GET' });
}

export function getClientInfo() {
  return requestJSON('/api/client-ip', { method: 'GET' });
}

export function calculateSubnet(cidr) {
  return requestJSON('/api/subnet/calculate', {
    method: 'POST',
    body: JSON.stringify({ cidr }),
  });
}

export function compareSubnets(ipA, ipB, cidr) {
  return requestJSON('/api/subnet/compare', {
    method: 'POST',
    body: JSON.stringify({ ipA, ipB, cidr: Number(cidr) }),
  });
}

export function runPortScan(payload, signal) {
  return requestJSON('/api/scan', {
    method: 'POST',
    body: JSON.stringify(payload),
    signal,
  });
}

export { API_BASE };
