package scanner

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestParsePorts(t *testing.T) {
	ports, err := ParsePorts("80, 22, 8000-8002, 22")
	if err != nil {
		t.Fatalf("erro inesperado: %v", err)
	}

	expected := []int{22, 80, 8000, 8001, 8002}
	if len(ports) != len(expected) {
		t.Fatalf("recebi %v; esperado %v", ports, expected)
	}
	for i := range expected {
		if ports[i] != expected[i] {
			t.Errorf("índice %d: recebi %d; esperado %d", i, ports[i], expected[i])
		}
	}

	if _, err := ParsePorts("99999"); err == nil {
		t.Error("esperava erro para porta fora do intervalo 1-65535")
	}
	if _, err := ParsePorts("100-50"); err == nil {
		t.Error("esperava erro para intervalo invertido")
	}
}

func TestScanTCP_HandshakeTraceAndBanners(t *testing.T) {
	// 1. Servidor TCP fake que envia um banner SSH imediatamente ao conectar.
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("falha ao abrir listener SSH fake: %v", err)
	}
	defer sshLn.Close()
	sshPort := sshLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := sshLn.Accept()
			if err != nil {
				return
			}
			_, _ = conn.Write([]byte("SSH-2.0-NetScoutMock_1.0\r\n"))
			_ = conn.Close()
		}
	}()

	// 2. Servidor TCP fake que espera requisição HTTP e responde com cabeçalho Server.
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("falha ao abrir listener HTTP fake: %v", err)
	}
	defer httpLn.Close()
	httpPort := httpLn.Addr().(*net.TCPAddr).Port

	go func() {
		for {
			conn, err := httpLn.Accept()
			if err != nil {
				return
			}
			reader := bufio.NewReader(conn)
			_, _ = reader.ReadString('\n')
			_, _ = fmt.Fprint(conn, "HTTP/1.0 200 OK\r\nServer: NetScout-HTTP/0.1\r\n\r\n")
			_ = conn.Close()
		}
	}()

	// 3. Porta fechada (TCP RST).
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("falha ao reservar porta fechada: %v", err)
	}
	closedPort := closedLn.Addr().(*net.TCPAddr).Port
	_ = closedLn.Close()

	report, err := Scan(context.Background(), Config{
		Host:        "127.0.0.1",
		Protocol:    ProtocolTCP,
		Ports:       []int{sshPort, httpPort, closedPort},
		Timeout:     800 * time.Millisecond,
		Workers:     3,
		GrabBanners: true,
	})
	if err != nil {
		t.Fatalf("erro no Scan TCP: %v", err)
	}

	if report.OpenCount != 2 || report.ClosedCount != 1 {
		t.Errorf("contagem inesperada: open=%d closed=%d", report.OpenCount, report.ClosedCount)
	}

	byPort := make(map[int]PortResult)
	for _, r := range report.Results {
		byPort[r.Port] = r
	}

	// Verifica banner e fases do 3-way handshake (SYN -> SYN-ACK -> ACK -> BANNER -> FIN).
	sshRes := byPort[sshPort]
	if sshRes.State != StateOpen || !strings.Contains(sshRes.Banner, "SSH-2.0-NetScoutMock_1.0") {
		t.Errorf("porta SSH fake inesperada: %+v", sshRes)
	}
	if len(sshRes.Trace) < 4 || sshRes.Trace[0].Packet != "SYN" || sshRes.Trace[1].Packet != "SYN-ACK" || sshRes.Trace[2].Packet != "ACK" {
		t.Errorf("trace do 3-way handshake inesperado em SSH: %+v", sshRes.Trace)
	}

	httpRes := byPort[httpPort]
	if httpRes.State != StateOpen || !strings.Contains(httpRes.Banner, "NetScout-HTTP/0.1") {
		t.Errorf("porta HTTP fake inesperada: %+v", httpRes)
	}

	closedRes := byPort[closedPort]
	if closedRes.State != StateClosed {
		t.Errorf("porta fechada deveria ser %q, mas veio: %+v", StateClosed, closedRes)
	}
	if len(closedRes.Trace) != 2 || closedRes.Trace[1].Packet != "RST" {
		t.Errorf("trace esperado [SYN, RST] para porta fechada, veio: %+v", closedRes.Trace)
	}
}

func TestScanUDP_OpenOpenFilteredAndClosed(t *testing.T) {
	// 1. Servidor UDP fake que responde ao datagrama -> StateOpen.
	openPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("falha ao abrir listener UDP ativo: %v", err)
	}
	defer openPC.Close()
	openPort := openPC.LocalAddr().(*net.UDPAddr).Port

	go func() {
		buf := make([]byte, 256)
		for {
			_, addr, err := openPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = openPC.WriteTo([]byte("NetScout-UDP-Pong"), addr)
		}
	}()

	// 2. Servidor UDP fake silencioso (recebe mas não responde) -> StateOpenFiltered.
	silentPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("falha ao abrir listener UDP silencioso: %v", err)
	}
	defer silentPC.Close()
	silentPort := silentPC.LocalAddr().(*net.UDPAddr).Port

	// 3. Porta UDP fechada (SO responde ICMP Port Unreachable) -> StateClosed.
	closedPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("falha ao reservar porta UDP fechada: %v", err)
	}
	closedPort := closedPC.LocalAddr().(*net.UDPAddr).Port
	_ = closedPC.Close()

	report, err := Scan(context.Background(), Config{
		Host:     "127.0.0.1",
		Protocol: ProtocolUDP,
		Ports:    []int{openPort, silentPort, closedPort},
		Timeout:  500 * time.Millisecond,
		Workers:  3,
	})
	if err != nil {
		t.Fatalf("erro no Scan UDP: %v", err)
	}

	byPort := make(map[int]PortResult)
	for _, r := range report.Results {
		byPort[r.Port] = r
	}

	if r := byPort[openPort]; r.State != StateOpen || !strings.Contains(r.Banner, "NetScout-UDP-Pong") {
		t.Errorf("UDP aberta inesperada: %+v", r)
	}
	if r := byPort[silentPort]; r.State != StateOpenFiltered {
		t.Errorf("UDP silenciosa deveria ser %q, mas veio: %+v", StateOpenFiltered, r)
	}
	// Em Linux/macOS, loopback normalmente devolve ICMP Port Unreachable -> StateClosed.
	// No Windows, o runtime Go/Firewall pode silenciar ICMP em UDP, resultando em StateOpenFiltered —
	// exatamente a ambiguidade real de scans UDP!
	if r := byPort[closedPort]; r.State != StateClosed && r.State != StateOpenFiltered {
		t.Errorf("UDP fechada deveria ser %q ou %q, mas veio: %+v", StateClosed, StateOpenFiltered, r)
	}
}

func TestClassifyUDPError(t *testing.T) {
	if got := classifyUDPError(syscall.Errno(10054)); got != StateClosed {
		t.Errorf("WSAECONNRESET (10054) deveria classificar como %q, veio %q", StateClosed, got)
	}
	if got := classifyUDPError(syscall.ECONNREFUSED); got != StateClosed {
		t.Errorf("ECONNREFUSED deveria classificar como %q, veio %q", StateClosed, got)
	}
	if got := classifyUDPError(context.DeadlineExceeded); got != StateOpenFiltered {
		t.Errorf("DeadlineExceeded deveria classificar como %q, veio %q", StateOpenFiltered, got)
	}
}

func TestSecurity_AntiSSRFAndHostValidation(t *testing.T) {
	blockedIPs := []string{
		"127.0.0.1",
		"::1",
		"::ffff:127.0.0.1",
		"169.254.169.254", // cloud metadata
		"10.0.0.1",
		"172.16.0.5",
		"192.168.1.1",
		"100.64.0.1", // CGNAT
		"0.0.0.0",
	}
	for _, ip := range blockedIPs {
		if !IsRestrictedIP(ip) {
			t.Errorf("IP restrito %q deveria ser bloqueado pelo Anti-SSRF", ip)
		}
	}
	if IsRestrictedIP("8.8.8.8") || IsRestrictedIP("1.1.1.1") {
		t.Error("IPs públicos válidos não deveriam ser marcados como restritos")
	}

	// Garante que Scan com BlockPrivateIPs retorna ErrForbiddenTarget para 127.0.0.1
	_, err := Scan(context.Background(), Config{
		Host:            "127.0.0.1",
		Ports:           []int{80},
		BlockPrivateIPs: true,
	})
	if !errors.Is(err, ErrForbiddenTarget) {
		t.Errorf("esperava ErrForbiddenTarget para 127.0.0.1 com BlockPrivateIPs, veio: %v", err)
	}

	// Rejeita CRLF injection no host
	_, err = Scan(context.Background(), Config{
		Host:  "example.com\r\nX-Injected: yes",
		Ports: []int{80},
	})
	if err == nil {
		t.Error("esperava erro para host contendo CRLF")
	}
}

func TestParsePortsWithLimit(t *testing.T) {
	if _, err := ParsePortsWithLimit("1-65535", 20); err == nil {
		t.Error("esperava erro imediato ao exceder limite de 20 portas")
	}
	ports, err := ParsePortsWithLimit("22,80,443", 20)
	if err != nil || len(ports) != 3 {
		t.Errorf("esperava 3 portas válidas, veio %v (err=%v)", ports, err)
	}
}
