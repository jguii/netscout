package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"netscout/internal/scanner"
	"netscout/internal/subnet"
)

func TestCORS_AllowedVsBlockedOrigin(t *testing.T) {
	h := NewHandler(DefaultConfig())

	reqOK := httptest.NewRequest(http.MethodOptions, "/api/scan", nil)
	reqOK.Header.Set("Origin", "http://localhost:5173")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)

	if recOK.Code != http.StatusNoContent {
		t.Fatalf("preflight deveria retornar 204, veio %d", recOK.Code)
	}
	if got := recOK.Header().Get("Access-Control-Allow-Origin"); got != "http://localhost:5173" {
		t.Errorf("Access-Control-Allow-Origin = %q; esperado http://localhost:5173", got)
	}
	if got := recOK.Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Errorf("esperava X-Content-Type-Options: nosniff, veio %q", got)
	}

	reqBad := httptest.NewRequest(http.MethodOptions, "/api/scan", nil)
	reqBad.Header.Set("Origin", "https://malicioso.example")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)

	if got := recBad.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Errorf("origem não autorizada não deveria receber ACAO, mas veio %q", got)
	}
}

func TestRateLimit_Returns429AndTrustProxy(t *testing.T) {
	cfg := DefaultConfig()
	cfg.GeneralReqPerMin = 60
	cfg.GeneralBurst = 2
	cfg.TrustProxy = true
	h := NewHandler(cfg)

	for i := 1; i <= 3; i++ {
		body := bytes.NewBufferString(`{"cidr":"192.168.10.75/26"}`)
		req := httptest.NewRequest(http.MethodPost, "/api/subnet/calculate", body)
		req.RemoteAddr = "10.0.0.1:50000" // IP do load balancer
		req.Header.Set("X-Forwarded-For", "203.0.113.10")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)

		if i <= 2 && rec.Code != http.StatusOK {
			t.Fatalf("requisição %d deveria retornar 200, veio %d", i, rec.Code)
		}
		if i == 3 {
			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("requisição 3 deveria retornar 429, veio %d", rec.Code)
			}
			if rec.Header().Get("Retry-After") == "" {
				t.Error("resposta 429 deveria incluir Retry-After")
			}
		}
	}

	// Outro visitante atrás do mesmo proxy deve ter seu próprio balde!
	body := bytes.NewBufferString(`{"cidr":"192.168.10.75/26"}`)
	reqOther := httptest.NewRequest(http.MethodPost, "/api/subnet/calculate", body)
	reqOther.RemoteAddr = "10.0.0.1:50001"
	reqOther.Header.Set("X-Forwarded-For", "198.51.100.77")
	recOther := httptest.NewRecorder()
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusOK {
		t.Fatalf("outro IP via proxy deveria passar (200), veio %d", recOther.Code)
	}
}

func TestCompare_MissingCIDRReturns400(t *testing.T) {
	h := NewHandler(DefaultConfig())

	req := httptest.NewRequest(http.MethodPost, "/api/subnet/compare",
		bytes.NewBufferString(`{"ipA":"192.168.1.1","ipB":"10.0.0.1"}`))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("CIDR omitido deveria retornar 400 Bad Request, veio %d: %s", rec.Code, rec.Body.String())
	}
}

func TestPublicLimitedPolicy_BlocksSSRFAndCapsPorts(t *testing.T) {
	cfg := DefaultConfig()
	cfg.ScanPolicy = PolicyPublicLimited
	h := NewHandler(cfg)

	// 1. Tenta escanear 127.0.0.1 -> deve retornar 403 Forbidden (Anti-SSRF)
	reqSSRF := httptest.NewRequest(http.MethodPost, "/api/scan",
		bytes.NewBufferString(`{"host":"127.0.0.1","protocol":"tcp","ports":"80"}`))
	recSSRF := httptest.NewRecorder()
	h.ServeHTTP(recSSRF, reqSSRF)
	if recSSRF.Code != http.StatusForbidden {
		t.Fatalf("127.0.0.1 em public_limited deveria retornar 403, veio %d: %s", recSSRF.Code, recSSRF.Body.String())
	}

	// 2. Tenta escanear 25 portas (> teto de 20) -> deve retornar 400 Bad Request
	reqTooMany := httptest.NewRequest(http.MethodPost, "/api/scan",
		bytes.NewBufferString(`{"host":"8.8.8.8","protocol":"tcp","ports":"1-25"}`))
	recTooMany := httptest.NewRecorder()
	h.ServeHTTP(recTooMany, reqTooMany)
	if recTooMany.Code != http.StatusBadRequest {
		t.Fatalf("mais de 20 portas em public_limited deveria retornar 400, veio %d: %s", recTooMany.Code, recTooMany.Body.String())
	}

	// 3. GET /api/client-ip reporta política e teto corretos
	reqIP := httptest.NewRequest(http.MethodGet, "/api/client-ip", nil)
	recIP := httptest.NewRecorder()
	h.ServeHTTP(recIP, reqIP)
	if recIP.Code != http.StatusOK {
		t.Fatalf("/api/client-ip retornou %d", recIP.Code)
	}
	var info map[string]any
	_ = json.Unmarshal(recIP.Body.Bytes(), &info)
	if info["policy"] != string(PolicyPublicLimited) || info["maxPorts"].(float64) != 20 {
		t.Errorf("/api/client-ip inesperado: %+v", info)
	}
}

func TestAPI_SubnetAndScanEndpoints(t *testing.T) {
	h := NewHandler(DefaultConfig())

	// 1. Testa POST /api/subnet/calculate
	calcReq := httptest.NewRequest(http.MethodPost, "/api/subnet/calculate",
		bytes.NewBufferString(`{"cidr":"192.168.10.75/26"}`))
	calcRec := httptest.NewRecorder()
	h.ServeHTTP(calcRec, calcReq)

	if calcRec.Code != http.StatusOK {
		t.Fatalf("/api/subnet/calculate retornou %d: %s", calcRec.Code, calcRec.Body.String())
	}
	var calcRes subnet.Result
	if err := json.Unmarshal(calcRec.Body.Bytes(), &calcRes); err != nil {
		t.Fatalf("falha ao decodificar JSON de subnet: %v", err)
	}
	if calcRes.Network != "192.168.10.64" || calcRes.UsableHosts != 62 {
		t.Errorf("resultado inesperado: %+v", calcRes)
	}

	// 2. Sobe servidor TCP fake local e testa POST /api/scan
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("erro ao abrir listener local: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		_, _ = conn.Write([]byte("SSH-2.0-NetScoutAPI\r\n"))
		_ = conn.Close()
	}()

	payload := `{"host":"127.0.0.1","protocol":"tcp","ports":"` + strconv.Itoa(port) + `","timeoutMs":800,"workers":2}`
	scanReq := httptest.NewRequest(http.MethodPost, "/api/scan", bytes.NewBufferString(payload))
	scanRec := httptest.NewRecorder()
	h.ServeHTTP(scanRec, scanReq)

	if scanRec.Code != http.StatusOK {
		t.Fatalf("/api/scan retornou %d: %s", scanRec.Code, scanRec.Body.String())
	}
	var rep scanner.Report
	if err := json.Unmarshal(scanRec.Body.Bytes(), &rep); err != nil {
		t.Fatalf("falha ao decodificar JSON de scan: %v", err)
	}
	if rep.OpenCount != 1 || len(rep.Results) != 1 || len(rep.Results[0].Trace) < 4 {
		t.Errorf("relatório de scan inesperado: %+v", rep)
	}
}
