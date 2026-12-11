package scanner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ErrForbiddenTarget indica que o host/IP alvo foi bloqueado por política de segurança (ex.: Anti-SSRF).
var ErrForbiddenTarget = errors.New("alvo bloqueado pela política de segurança")

// Protocol define o protocolo de transporte usado na varredura.
type Protocol string

const (
	ProtocolTCP Protocol = "tcp"
	ProtocolUDP Protocol = "udp"
)

// PortState representa o estado de uma porta após o teste de conexão/sonda.
type PortState string

const (
	StateOpen         PortState = "open"          // TCP: 3-way handshake completou | UDP: serviço respondeu
	StateClosed       PortState = "closed"        // TCP: RST recebido | UDP: ICMP Port Unreachable
	StateFiltered     PortState = "filtered"      // TCP: timeout sem resposta (firewall)
	StateOpenFiltered PortState = "open|filtered" // UDP: sem resposta (ambíguo sem handshake)
	StateError        PortState = "error"         // Outro erro de rede (ex.: DNS inválido, sem rota)
)

// TraceStep representa uma fase da comunicação de rede (3-way handshake TCP ou datagrama UDP).
type TraceStep struct {
	Step      int    `json:"step"`
	Direction string `json:"direction"` // "client -> server", "server -> client" ou "info"
	Packet    string `json:"packet"`    // Ex.: "SYN", "SYN-ACK", "ACK", "RST", "UDP DATAGRAM"
	Detail    string `json:"detail"`
}

// Config define os parâmetros de execução do Port Scanner.
type Config struct {
	Host            string        // IP ou hostname alvo (ex.: "127.0.0.1")
	Protocol        Protocol      // "tcp" (padrão) ou "udp"
	Ports           []int         // Lista de portas a testar
	Timeout         time.Duration // Tempo máximo de espera por porta
	Workers         int           // Número máximo de goroutines simultâneas (Worker Pool)
	GrabBanners     bool          // Se true, tenta capturar o banner das portas TCP abertas
	BlockPrivateIPs bool          // Anti-SSRF: bloqueia loopback, redes privadas, link-local e CGNAT após DNS
	AllowedHosts    []string      // Se preenchido, restringe o scan apenas a estes hostnames/IPs (ou AllowedIPs)
	AllowedIPs      []string      // IPs exatos adicionais permitidos quando AllowedHosts estiver ativo
}

// PortResult guarda o resultado do teste de uma única porta + o trace das fases.
type PortResult struct {
	Port      int         `json:"port"`
	Protocol  Protocol    `json:"protocol"`
	Service   string      `json:"service"`
	State     PortState   `json:"state"`
	Banner    string      `json:"banner,omitempty"`
	LatencyMs int64       `json:"latencyMs"`
	Trace     []TraceStep `json:"trace"`
	Error     string      `json:"error,omitempty"`
}

// Report consolida o resultado completo de uma varredura.
type Report struct {
	Host              string       `json:"host"`
	ResolvedIP        string       `json:"resolvedIp"`
	Protocol          Protocol     `json:"protocol"`
	TotalScanned      int          `json:"totalScanned"`
	OpenCount         int          `json:"openCount"`
	ClosedCount       int          `json:"closedCount"`
	FilteredCount     int          `json:"filteredCount"`
	OpenFilteredCount int          `json:"openFilteredCount"`
	DurationMs        int64        `json:"durationMs"`
	Results           []PortResult `json:"results"`
}

// wellKnownTCPServices mapeia portas TCP clássicas para o nome provável do serviço.
var wellKnownTCPServices = map[int]string{
	21:    "FTP",
	22:    "SSH",
	23:    "Telnet",
	25:    "SMTP",
	53:    "DNS",
	80:    "HTTP",
	110:   "POP3",
	143:   "IMAP",
	443:   "HTTPS",
	445:   "SMB",
	587:   "SMTP-Sub",
	1433:  "MSSQL",
	3000:  "Dev-HTTP",
	3306:  "MySQL",
	3389:  "RDP",
	5173:  "Vite",
	5432:  "PostgreSQL",
	6379:  "Redis",
	8000:  "HTTP-Alt",
	8080:  "HTTP-Alt",
	8443:  "HTTPS-Alt",
	27017: "MongoDB",
}

// wellKnownUDPServices mapeia portas UDP clássicas.
var wellKnownUDPServices = map[int]string{
	53:    "DNS",
	67:    "DHCP-Server",
	68:    "DHCP-Client",
	69:    "TFTP",
	123:   "NTP",
	137:   "NetBIOS-NS",
	161:   "SNMP",
	500:   "IKE/IPsec",
	514:   "Syslog",
	1194:  "OpenVPN",
	1900:  "SSDP",
	5353:  "mDNS",
	51820: "WireGuard",
}

// httpLikelyPorts são portas onde o serviço costuma esperar o cliente enviar
// uma requisição HTTP antes de responder.
var httpLikelyPorts = map[int]bool{
	80: true, 3000: true, 5000: true, 5173: true,
	8000: true, 8080: true, 8081: true, 8888: true,
}

// DefaultTopPorts retorna um conjunto comum de portas para testes rápidos.
func DefaultTopPorts(proto Protocol) []int {
	if proto == ProtocolUDP {
		return []int{53, 67, 69, 123, 137, 161, 500, 514, 1900, 5353}
	}
	return []int{21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 6379, 8080, 8443}
}

// ParsePorts converte uma especificação como "22,80,8000-8010" em uma lista
// ordenada e sem duplicatas de portas válidas (1 a 65535).
func ParsePorts(spec string) ([]int, error) {
	return ParsePortsWithLimit(spec, 65535)
}

// ParsePortsWithLimit faz o parse de portas interrompendo imediatamente se o total
// ultrapassar maxPorts (evita CPU DoS com intervalos gigantes repetidos).
func ParsePortsWithLimit(spec string, maxPorts int) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("informe ao menos uma porta (ex.: 22,80,443 ou 1-1024)")
	}
	if maxPorts <= 0 || maxPorts > 65535 {
		maxPorts = 65535
	}

	seen := make(map[int]bool)
	var ports []int

	tokens := strings.Split(spec, ",")
	if len(tokens) > maxPorts*2+16 {
		return nil, fmt.Errorf("muitos itens na lista de portas (limite: %d portas)", maxPorts)
	}

	for _, token := range tokens {
		token = strings.TrimSpace(token)
		if token == "" {
			continue
		}

		if strings.Contains(token, "-") {
			bounds := strings.Split(token, "-")
			if len(bounds) != 2 {
				return nil, fmt.Errorf("intervalo de portas inválido: %q", token)
			}
			start, err := strconv.Atoi(strings.TrimSpace(bounds[0]))
			if err != nil || start < 1 || start > 65535 {
				return nil, fmt.Errorf("porta inicial inválida em %q", token)
			}
			end, err := strconv.Atoi(strings.TrimSpace(bounds[1]))
			if err != nil || end < 1 || end > 65535 {
				return nil, fmt.Errorf("porta final inválida em %q", token)
			}
			if start > end {
				return nil, fmt.Errorf("intervalo invertido em %q: início (%d) > fim (%d)", token, start, end)
			}
			if end-start+1 > maxPorts {
				return nil, fmt.Errorf("limite excedido: máximo de %d portas por varredura (intervalo %q contém %d)", maxPorts, token, end-start+1)
			}
			for p := start; p <= end; p++ {
				if !seen[p] {
					if len(ports) >= maxPorts {
						return nil, fmt.Errorf("limite excedido: máximo de %d portas por varredura", maxPorts)
					}
					seen[p] = true
					ports = append(ports, p)
				}
			}
		} else {
			p, err := strconv.Atoi(token)
			if err != nil || p < 1 || p > 65535 {
				return nil, fmt.Errorf("porta inválida %q: deve estar entre 1 e 65535", token)
			}
			if !seen[p] {
				if len(ports) >= maxPorts {
					return nil, fmt.Errorf("limite excedido: máximo de %d portas por varredura", maxPorts)
				}
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}

	if len(ports) == 0 {
		return nil, errors.New("nenhuma porta válida informada")
	}

	sort.Ints(ports)
	return ports, nil
}

// Scan executa a varredura concorrente (TCP Connect Scan ou UDP Probe Scan)
// usando um Worker Pool de goroutines.
func Scan(ctx context.Context, cfg Config) (Report, error) {
	host := strings.TrimSpace(cfg.Host)
	if err := validateHost(host); err != nil {
		return Report{}, err
	}
	if len(cfg.Ports) == 0 {
		return Report{}, errors.New("nenhuma porta informada para varredura")
	}

	proto := Protocol(strings.ToLower(strings.TrimSpace(string(cfg.Protocol))))
	if proto == "" {
		proto = ProtocolTCP
	}
	if proto != ProtocolTCP && proto != ProtocolUDP {
		return Report{}, fmt.Errorf("protocolo inválido %q: use \"tcp\" ou \"udp\"", cfg.Protocol)
	}

	if cfg.Timeout <= 0 {
		cfg.Timeout = 1 * time.Second
	}
	if cfg.Workers <= 0 {
		cfg.Workers = 50
	}
	if cfg.Workers > len(cfg.Ports) {
		cfg.Workers = len(cfg.Ports)
	}

	// Resolve o hostname para IP antes de disparar os workers (evita centenas de lookups DNS iguais).
	resolvedIP, err := resolveHost(ctx, host)
	if err != nil {
		return Report{}, fmt.Errorf("não foi possível resolver o host %q: %w", host, err)
	}

	// Valida políticas de segurança (Anti-SSRF e Allowlist) sobre o IP já resolvido (evita DNS rebinding).
	if err := enforceTargetPolicy(host, resolvedIP, cfg); err != nil {
		return Report{}, err
	}

	startTime := time.Now()

	// Canais (channels) coordenam o fluxo de trabalho entre goroutines sem precisar de locks manuais.
	jobs := make(chan int, len(cfg.Ports))
	results := make(chan PortResult, len(cfg.Ports))

	var wg sync.WaitGroup

	// Sobe exatamente cfg.Workers goroutines ("trabalhadores").
	for w := 0; w < cfg.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if ctx.Err() != nil {
					return
				}
				if proto == ProtocolUDP {
					results <- scanUDPPort(ctx, resolvedIP, port, cfg.Timeout)
				} else {
					results <- scanTCPPort(ctx, resolvedIP, host, port, cfg.Timeout, cfg.GrabBanners)
				}
			}
		}()
	}

	// Enfileira todas as portas no canal de tarefas e fecha o canal para avisar que acabou.
	for _, port := range cfg.Ports {
		jobs <- port
	}
	close(jobs)

	// Aguarda todas as goroutines finalizarem e fecha o canal de resultados.
	wg.Wait()
	close(results)

	report := Report{
		Host:         host,
		ResolvedIP:   resolvedIP,
		Protocol:     proto,
		TotalScanned: len(cfg.Ports),
		Results:      make([]PortResult, 0, len(cfg.Ports)),
	}

	for res := range results {
		switch res.State {
		case StateOpen:
			report.OpenCount++
		case StateClosed:
			report.ClosedCount++
		case StateFiltered:
			report.FilteredCount++
		case StateOpenFiltered:
			report.OpenFilteredCount++
		}
		report.Results = append(report.Results, res)
	}

	// Como goroutines terminam fora de ordem, ordenamos por número da porta no final.
	sort.Slice(report.Results, func(i, j int) bool {
		return report.Results[i].Port < report.Results[j].Port
	})

	report.TotalScanned = len(report.Results)
	report.DurationMs = time.Since(startTime).Milliseconds()
	return report, nil
}

// validateHost rejeita entradas vazias, caracteres de controle (CRLF) ou espaços.
func validateHost(host string) error {
	if host == "" {
		return errors.New("host alvo não pode ser vazio")
	}
	if len(host) > 253 {
		return errors.New("host alvo muito longo")
	}
	for _, r := range host {
		if r <= 32 || r >= 127 || r == '/' || r == '\\' || r == '@' {
			return fmt.Errorf("host inválido %q: contém caracteres não permitidos", host)
		}
	}
	return nil
}

var cgnatPrefix = netip.MustParsePrefix("100.64.0.0/10")

// IsRestrictedIP retorna true para IPs internos, loopback, link-local (metadados cloud),
// CGNAT, multicast ou não-roteáveis — proteção Anti-SSRF.
func IsRestrictedIP(ipStr string) bool {
	addr, err := netip.ParseAddr(ipStr)
	if err != nil {
		return true
	}
	// Desembrulha IPv4-mapped IPv6 (ex.: ::ffff:127.0.0.1) para aplicar todas as checagens IPv4.
	addr = addr.Unmap()

	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() ||
		addr.IsInterfaceLocalMulticast() {
		return true
	}
	if cgnatPrefix.Contains(addr) {
		return true
	}
	if addr.Is4() {
		b := addr.As4()
		// 0.0.0.0/8 ("esta rede") e 240.0.0.0/4 (reservado/broadcast)
		if b[0] == 0 || b[0] >= 240 {
			return true
		}
	}
	return false
}

func enforceTargetPolicy(origHost, resolvedIP string, cfg Config) error {
	if cfg.BlockPrivateIPs && IsRestrictedIP(resolvedIP) {
		return fmt.Errorf("%w: endereços locais ou privados (%s) não são permitidos em modo público", ErrForbiddenTarget, resolvedIP)
	}

	if len(cfg.AllowedHosts) > 0 || len(cfg.AllowedIPs) > 0 {
		hostLower := strings.ToLower(origHost)
		for _, allowed := range cfg.AllowedHosts {
			if strings.ToLower(strings.TrimSpace(allowed)) == hostLower {
				return nil
			}
		}
		for _, allowedIP := range cfg.AllowedIPs {
			if strings.TrimSpace(allowedIP) == resolvedIP {
				return nil
			}
		}
		return fmt.Errorf("%w: host %q (%s) não está na lista de alvos permitidos", ErrForbiddenTarget, origHost, resolvedIP)
	}
	return nil
}

// resolveHost converte um domínio (ex.: "localhost") para um endereço IP.
// Se o usuário já passou um IP válido, devolve diretamente.
func resolveHost(ctx context.Context, host string) (string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip.String(), nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(addrs) == 0 {
		return "", err
	}
	// Prefere IPv4 quando disponível para consistência com o Nível 1.
	for _, addr := range addrs {
		if v4 := addr.IP.To4(); v4 != nil {
			return v4.String(), nil
		}
	}
	return addrs[0].IP.String(), nil
}

// scanTCPPort executa o TCP Connect Scan em uma única porta e registra as fases do 3-way handshake.
func scanTCPPort(ctx context.Context, ip, origHost string, port int, timeout time.Duration, grabBanners bool) PortResult {
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}

	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", address)
	latency := time.Since(start).Milliseconds()

	service := wellKnownTCPServices[port]
	if service == "" {
		service = "unknown"
	}

	trace := []TraceStep{
		{
			Step:      1,
			Direction: "client -> server",
			Packet:    "SYN",
			Detail:    fmt.Sprintf("Cliente envia pedido de sincronização TCP para %s:%d", ip, port),
		},
	}

	if err != nil {
		state := classifyTCPDialError(err)
		switch state {
		case StateClosed:
			trace = append(trace, TraceStep{
				Step:      2,
				Direction: "server -> client",
				Packet:    "RST",
				Detail:    "Alvo recusou ativamente a conexão (nenhum serviço escutando nesta porta)",
			})
		case StateFiltered:
			trace = append(trace, TraceStep{
				Step:      2,
				Direction: "info",
				Packet:    "TIMEOUT",
				Detail:    fmt.Sprintf("Nenhuma resposta em %dms — provável firewall descartando o pacote SYN", timeout.Milliseconds()),
			})
		default:
			trace = append(trace, TraceStep{
				Step:      2,
				Direction: "info",
				Packet:    "ERROR",
				Detail:    err.Error(),
			})
		}

		res := PortResult{
			Port:      port,
			Protocol:  ProtocolTCP,
			Service:   service,
			State:     state,
			LatencyMs: latency,
			Trace:     trace,
		}
		if state == StateError {
			res.Error = err.Error()
		}
		return res
	}
	// defer garante que o socket será fechado assim que scanTCPPort terminar (evita vazamento de sockets).
	defer conn.Close()
	// Se o contexto for cancelado (ex.: usuário fechou a aba ou timeout global), destrava leituras na hora.
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	// Handshake de 3 vias concluído!
	trace = append(trace,
		TraceStep{
			Step:      2,
			Direction: "server -> client",
			Packet:    "SYN-ACK",
			Detail:    fmt.Sprintf("Servidor confirmou a porta aberta e aceitou a conexão (%dms)", latency),
		},
		TraceStep{
			Step:      3,
			Direction: "client -> server",
			Packet:    "ACK",
			Detail:    "Cliente confirmou o recebimento — 3-way handshake concluído (conexão estabelecida)",
		},
	)

	banner := ""
	sentHTTPProbe := false
	if grabBanners {
		banner, sentHTTPProbe = grabBanner(conn, origHost, port, timeout)
		if sentHTTPProbe {
			trace = append(trace, TraceStep{
				Step:      len(trace) + 1,
				Direction: "client -> server",
				Packet:    "HTTP HEAD",
				Detail:    "Enviada sonda leve HEAD / HTTP/1.0 para provocar identificação do serviço",
			})
		}
		if banner != "" {
			trace = append(trace, TraceStep{
				Step:      len(trace) + 1,
				Direction: "server -> client",
				Packet:    "BANNER",
				Detail:    fmt.Sprintf("Serviço se identificou: %s", banner),
			})
		}
	}

	trace = append(trace, TraceStep{
		Step:      len(trace) + 1,
		Direction: "client -> server",
		Packet:    "FIN",
		Detail:    "NetScout encerrou a conexão TCP educadamente (conn.Close)",
	})

	return PortResult{
		Port:      port,
		Protocol:  ProtocolTCP,
		Service:   service,
		State:     StateOpen,
		Banner:    banner,
		LatencyMs: latency,
		Trace:     trace,
	}
}

// scanUDPPort envia um datagrama UDP (sem handshake!) e analisa resposta, ICMP Port Unreachable ou silêncio.
func scanUDPPort(ctx context.Context, ip string, port int, timeout time.Duration) PortResult {
	address := net.JoinHostPort(ip, strconv.Itoa(port))
	dialer := net.Dialer{Timeout: timeout}

	service := wellKnownUDPServices[port]
	if service == "" {
		service = "unknown"
	}

	payload, probeDesc := udpProbePayload(port)

	start := time.Now()
	// No UDP, Dial não envia pacote na rede (não existe handshake!); apenas associa o destino ao socket.
	conn, err := dialer.DialContext(ctx, "udp", address)
	if err != nil {
		return PortResult{
			Port:      port,
			Protocol:  ProtocolUDP,
			Service:   service,
			State:     StateError,
			LatencyMs: time.Since(start).Milliseconds(),
			Trace: []TraceStep{
				{Step: 1, Direction: "info", Packet: "ERROR", Detail: err.Error()},
			},
			Error: err.Error(),
		}
	}
	defer conn.Close()
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	_ = conn.SetDeadline(time.Now().Add(timeout))

	trace := []TraceStep{
		{
			Step:      1,
			Direction: "client -> server",
			Packet:    "UDP DATAGRAM",
			Detail:    fmt.Sprintf("Enviado datagrama UDP sem handshake prévio (%s — %d bytes)", probeDesc, len(payload)),
		},
	}

	if _, err := conn.Write(payload); err != nil {
		return PortResult{
			Port:      port,
			Protocol:  ProtocolUDP,
			Service:   service,
			State:     StateError,
			LatencyMs: time.Since(start).Milliseconds(),
			Trace:     append(trace, TraceStep{Step: 2, Direction: "info", Packet: "ERROR", Detail: err.Error()}),
			Error:     err.Error(),
		}
	}

	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	latency := time.Since(start).Milliseconds()

	if err == nil && n > 0 {
		banner := describeUDPResponse(port, buf[:n])
		trace = append(trace, TraceStep{
			Step:      2,
			Direction: "server -> client",
			Packet:    "UDP RESPONSE",
			Detail:    fmt.Sprintf("Serviço respondeu com %d bytes (%dms) — porta confirmadamente ABERTA", n, latency),
		})
		return PortResult{
			Port:      port,
			Protocol:  ProtocolUDP,
			Service:   service,
			State:     StateOpen,
			Banner:    banner,
			LatencyMs: latency,
			Trace:     trace,
		}
	}

	state := classifyUDPError(err)
	switch state {
	case StateClosed:
		trace = append(trace, TraceStep{
			Step:      2,
			Direction: "server -> client",
			Packet:    "ICMP PORT UNREACHABLE",
			Detail:    "Alvo devolveu ICMP Type 3 Code 3 (traduzido pelo SO como conexão recusada/resetada) — porta FECHADA",
		})
	case StateOpenFiltered:
		trace = append(trace, TraceStep{
			Step:      2,
			Direction: "info",
			Packet:    "NO RESPONSE (TIMEOUT)",
			Detail:    "Sem resposta: como o UDP não tem handshake, a porta pode estar aberta (silenciosa) ou filtrada por firewall",
		})
	default:
		trace = append(trace, TraceStep{
			Step:      2,
			Direction: "info",
			Packet:    "ERROR",
			Detail:    err.Error(),
		})
	}

	res := PortResult{
		Port:      port,
		Protocol:  ProtocolUDP,
		Service:   service,
		State:     state,
		LatencyMs: latency,
		Trace:     trace,
	}
	if state == StateError {
		res.Error = err.Error()
	}
	return res
}

// udpProbePayload retorna uma sonda protocol-aware para portas UDP conhecidas (DNS/NTP)
// ou um datagrama simples para as demais portas.
func udpProbePayload(port int) ([]byte, string) {
	switch port {
	case 53:
		// Consulta DNS padrão (Transaction ID 0x1337, RD=1, QNAME="example.com", Type A, Class IN).
		dnsQuery := []byte{
			0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
			0x07, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
			0x03, 'c', 'o', 'm', 0x00,
			0x00, 0x01, 0x00, 0x01,
		}
		return dnsQuery, "sonda DNS (query A example.com)"
	case 123:
		// Pacote cliente NTPv3 válido (48 bytes: LI=0, VN=3, Mode=3 -> 0x1B).
		ntpPacket := make([]byte, 48)
		ntpPacket[0] = 0x1B
		return ntpPacket, "sonda NTPv3 (48 bytes)"
	default:
		return []byte("\r\n"), "datagrama genérico"
	}
}

// describeUDPResponse interpreta de forma amigável respostas DNS, NTP ou texto.
func describeUDPResponse(port int, data []byte) string {
	switch port {
	case 53:
		if len(data) >= 12 {
			rcode := data[3] & 0x0F
			answers := int(data[6])<<8 | int(data[7])
			return fmt.Sprintf("DNS response (%d bytes, answers=%d, rcode=%d)", len(data), answers, rcode)
		}
	case 123:
		if len(data) >= 48 {
			stratum := data[1]
			version := (data[0] >> 3) & 0x07
			return fmt.Sprintf("NTPv%d response (stratum=%d, %d bytes)", version, stratum, len(data))
		}
	}

	text := sanitizeBanner(string(data))
	if text != "" {
		return text
	}
	return fmt.Sprintf("UDP binary response (%d bytes)", len(data))
}

// classifyTCPDialError diferencia timeout (porta filtrada) de RST (porta fechada).
func classifyTCPDialError(err error) PortState {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StateFiltered
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return StateFiltered
	}

	// Linux/macOS: ECONNREFUSED | Windows: WSAECONNREFUSED (10061)
	if errors.Is(err, syscall.ECONNREFUSED) {
		return StateClosed
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && errno == syscall.Errno(10061) {
		return StateClosed
	}

	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "refused") || strings.Contains(msg, "recusou") {
		return StateClosed
	}

	return StateError
}

// classifyUDPError interpreta o resultado de Read() em um socket UDP conectado.
func classifyUDPError(err error) PortState {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return StateOpenFiltered
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return StateOpenFiltered
	}

	// ICMP Port Unreachable em socket UDP conectado:
	// - Linux/macOS: ECONNREFUSED
	// - Windows: WSAECONNRESET (10054) ou WSAECONNREFUSED (10061)
	if errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET) {
		return StateClosed
	}
	var errno syscall.Errno
	if errors.As(err, &errno) && (errno == syscall.Errno(10054) || errno == syscall.Errno(10061)) {
		return StateClosed
	}

	msg := strings.ToLower(err.Error())
	if strings.Contains(msg, "refused") || strings.Contains(msg, "recusou") ||
		strings.Contains(msg, "forcibly closed") || strings.Contains(msg, "forçado") {
		return StateClosed
	}

	return StateError
}

// grabBanner tenta ler a identificação do serviço rodando na porta TCP aberta.
// Retorna (banner, usouSondaHTTP).
func grabBanner(conn net.Conn, host string, port int, timeout time.Duration) (string, bool) {
	readTimeout := timeout
	if readTimeout > 1500*time.Millisecond {
		readTimeout = 1500 * time.Millisecond
	}

	if httpLikelyPorts[port] {
		return probeHTTP(conn, host, readTimeout), true
	}

	// Primeiro tenta leitura passiva (para SSH, FTP, SMTP, POP3, etc.).
	_ = conn.SetReadDeadline(time.Now().Add(readTimeout))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if n > 0 {
		return sanitizeBanner(string(buf[:n])), false
	}

	// Se deu timeout esperando o servidor falar primeiro, tenta uma sonda HTTP como fallback.
	var netErr net.Error
	if err != nil && errors.As(err, &netErr) && netErr.Timeout() {
		return probeHTTP(conn, host, readTimeout), true
	}

	return "", false
}

// probeHTTP envia um HEAD minimalista e extrai a linha de status e o cabeçalho Server.
func probeHTTP(conn net.Conn, host string, timeout time.Duration) string {
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := fmt.Sprintf("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: NetScout/0.1\r\n\r\n", host)
	if _, err := conn.Write([]byte(req)); err != nil {
		return ""
	}

	// Limita a leitura a 4 KB para evitar OOM caso um servidor malicioso envie fluxo infinito sem '\n'.
	reader := bufio.NewReader(io.LimitReader(conn, 4096))
	statusLine, err := reader.ReadString('\n')
	if err != nil && statusLine == "" {
		return ""
	}
	statusLine = sanitizeBanner(statusLine)

	serverHeader := ""
	for i := 0; i < 15; i++ {
		line, err := reader.ReadString('\n')
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			break
		}
		if strings.HasPrefix(strings.ToLower(trimmed), "server:") {
			serverHeader = sanitizeBanner(trimmed)
			break
		}
		if err != nil {
			break
		}
	}

	if serverHeader != "" {
		return statusLine + " | " + serverHeader
	}
	return statusLine
}

// sanitizeBanner remove quebras de linha extras e caracteres não imprimíveis.
func sanitizeBanner(raw string) string {
	var b strings.Builder
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' {
			b.WriteByte(' ')
		} else if r >= 32 && r <= 126 {
			b.WriteRune(r)
		}
	}
	clean := strings.Join(strings.Fields(b.String()), " ")
	if len(clean) > 140 {
		return clean[:140] + "..."
	}
	return clean
}
