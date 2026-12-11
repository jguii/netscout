# NetScout — Network Logic & Sockets Lab

Projeto didático em **Go** + **React/Vite** focado em fundamentos de redes e sockets básicos (sem raw sockets ou drivers):

- **Subnet Calculator (Bit a Bit):** manipulação direta de `uint32` com `<<`, `>>`, `&`, `^` e `|`, sem usar `net.ParseCIDR`, com visualização binária de 32 bits.
- **Same Subnet Check:** valida se dois IPs compartilham a mesma sub-rede de Camada 2.
- **Port Scanner TCP & UDP Concorrente:** TCP Connect Scan com Worker Pool (goroutines + channels), detecção de `open` / `closed` (RST) / `filtered` (timeout), Banner Grabbing (SSH/FTP/HTTP), modo UDP com sondas reais (DNS porta 53 / NTP porta 123) e diagrama passo a passo do 3-way handshake.
- **API HTTP Blindada (`net/http`):** CORS restrito, Rate Limit Token Bucket por IP (`TRUST_PROXY`), Anti-SSRF pós-DNS, semáforo global de concorrência, timeouts de servidor e suporte a servir o front-end buildado no mesmo binário.

---

## Como executar localmente

### 1. Testes unitários e validação (Go)
```powershell
go vet ./...
go test -v -cover ./...
```

### 2. CLI no terminal
```powershell
go build -o netscout.exe ./cmd/netscout

.\netscout.exe subnet -cidr 192.168.10.75/26 -check 192.168.10.120
.\netscout.exe scan -host 127.0.0.1 -ports 80,135,445,8080 -trace
.\netscout.exe scan -host 8.8.8.8 -proto udp -ports 53 -trace
```

### 3. Interface Web em desenvolvimento
**Terminal 1 (API Go):**
```powershell
.\netscout.exe serve
```
**Terminal 2 (React/Vite):**
```powershell
cd web
npm run dev
```
Acesse `http://localhost:5173`.

---

## Como subir na Internet (Docker — Render ou Fly.io)

O `Dockerfile` empacota **Go + React (`web/dist`)** em uma única imagem Linux de ~20 MB servindo tudo no mesmo domínio (sem precisar configurar CORS separado).

### Opção 1: Render (mais simples, direto do GitHub)
1. Suba a pasta do projeto para um repositório no **GitHub**.
2. Acesse [render.com](https://render.com) → **New + → Web Service** → conecte o repositório.
3. Em **Language / Runtime**, escolha **Docker** (o Render detecta o `Dockerfile` automaticamente).
4. Clique em **Deploy Web Service** — o HTTPS já vem pronto automaticamente.

### Opção 2: Fly.io (via CLI)
```powershell
fly launch
fly deploy
```

### Variáveis de Ambiente de Produção

| Variável | Padrão no Docker | Descrição |
| :--- | :--- | :--- |
| `PORT` | `8080` | Porta HTTP (injetada automaticamente por Render/Fly/Railway) |
| `NETSCOUT_SCAN_POLICY` | `public_limited` | `public_limited` (qualquer IP público + Anti-SSRF + máx. 20 portas), `self_and_lab` (só próprio IP + lab) ou `local` (sem restrições) |
| `TRUST_PROXY` | `true` | Lê o IP real do visitante via `X-Forwarded-For`/`CF-Connecting-IP` atrás de proxy reverso |
| `NETSCOUT_STATIC_DIR` | `/app/web/dist` | Pasta do front-end buildado servido pelo Go |
| `CORS_ALLOWED_ORIGINS` | `localhost:5173` | Necessário apenas se hospedar o front-end em um domínio separado |
