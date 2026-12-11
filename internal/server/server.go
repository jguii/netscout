package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"netscout/internal/scanner"
	"netscout/internal/subnet"
)

// ScanPolicy controla quem e quantas portas podem ser escaneadas via API HTTP.
type ScanPolicy string

const (
	PolicyLocal         ScanPolicy = "local"          // Uso local: qualquer host (inclui 127.0.0.1 e LAN), até 2048 portas
	PolicyPublicLimited ScanPolicy = "public_limited" // Internet aberta: qualquer IP/domínio público, Anti-SSRF ativo, até 20 portas
	PolicySelfAndLab    ScanPolicy = "self_and_lab"   // Internet restrita: próprio IP público do visitante + alvos de lab, até 50 portas
)

const (
	minTimeoutMs        = 100
	maxTimeoutMs        = 5000
	maxWorkersLocal     = 200
	maxWorkersPublic    = 20
	scanGlobalTimeout   = 25 * time.Second
	maxConcurrentScans  = 3
)

var defaultLabHosts = []string{
	"scanme.nmap.org",
	"8.8.8.8",
	"1.1.1.1",
	"a.st1.ntp.br",
}

// Config permite customizar origens CORS, política do scanner, proxy e arquivos estáticos.
type Config struct {
	AllowedOrigins   []string
	GeneralReqPerMin float64
	GeneralBurst     int
	ScanReqPerMin    float64
	ScanBurst        int
	ScanPolicy       ScanPolicy
	TrustProxy       bool
	StaticDir        string
}

// DefaultConfig retorna a configuração padrão para desenvolvimento local.
func DefaultConfig() Config {
	return Config{
		AllowedOrigins: []string{
			"http://localhost:5173",
			"http://127.0.0.1:5173",
			"http://localhost:4173",
			"http://127.0.0.1:4173",
		},
		GeneralReqPerMin: 60,
		GeneralBurst:     30,
		ScanReqPerMin:    10,
		ScanBurst:        5,
		ScanPolicy:       PolicyLocal,
		TrustProxy:       false,
		StaticDir:        "",
	}
}

// ConfigFromEnv monta a configuração a partir de variáveis de ambiente para deploy na nuvem.
func ConfigFromEnv() Config {
	cfg := DefaultConfig()

	if origins := strings.TrimSpace(os.Getenv("CORS_ALLOWED_ORIGINS")); origins != "" {
		var list []string
		for _, item := range strings.Split(origins, ",") {
			if trimmed := strings.TrimSpace(item); trimmed != "" {
				list = append(list, trimmed)
			}
		}
		if len(list) > 0 {
			cfg.AllowedOrigins = list
		}
	}

	if policyEnv := strings.ToLower(strings.TrimSpace(os.Getenv("NETSCOUT_SCAN_POLICY"))); policyEnv != "" {
		switch ScanPolicy(policyEnv) {
		case PolicyLocal, PolicyPublicLimited, PolicySelfAndLab:
			cfg.ScanPolicy = ScanPolicy(policyEnv)
		}
	}

	if cfg.ScanPolicy != PolicyLocal {
		// Em modo público, aperta o rate limit de scans por padrão.
		cfg.ScanReqPerMin = 6
		cfg.ScanBurst = 3
	}

	if tp := strings.ToLower(strings.TrimSpace(os.Getenv("TRUST_PROXY"))); tp == "true" || tp == "1" {
		cfg.TrustProxy = true
	}

	if staticDir := strings.TrimSpace(os.Getenv("NETSCOUT_STATIC_DIR")); staticDir != "" {
		cfg.StaticDir = staticDir
	}

	return cfg
}

func (c Config) maxPortsForPolicy() int {
	switch c.ScanPolicy {
	case PolicyPublicLimited:
		return 20
	case PolicySelfAndLab:
		return 50
	default:
		return 2048
	}
}

func (c Config) maxWorkersForPolicy() int {
	if c.ScanPolicy == PolicyLocal {
		return maxWorkersLocal
	}
	return maxWorkersPublic
}

// NewHandler monta todas as rotas da API HTTP do NetScout com CORS, Rate Limit,
// semáforo global de scans, headers de segurança e suporte opcional ao front-end estático.
func NewHandler(cfg Config) http.Handler {
	if len(cfg.AllowedOrigins) == 0 {
		cfg.AllowedOrigins = DefaultConfig().AllowedOrigins
	}
	if cfg.ScanPolicy == "" {
		cfg.ScanPolicy = PolicyLocal
	}
	if cfg.GeneralReqPerMin <= 0 {
		cfg.GeneralReqPerMin = 60
	}
	if cfg.GeneralBurst <= 0 {
		cfg.GeneralBurst = 30
	}
	if cfg.ScanReqPerMin <= 0 {
		cfg.ScanReqPerMin = 10
	}
	if cfg.ScanBurst <= 0 {
		cfg.ScanBurst = 5
	}

	generalLimiter := NewRateLimiter(cfg.GeneralReqPerMin, cfg.GeneralBurst, cfg.TrustProxy)
	scanLimiter := NewRateLimiter(cfg.ScanReqPerMin, cfg.ScanBurst, cfg.TrustProxy)
	scanSem := make(chan struct{}, maxConcurrentScans)

	mux := http.NewServeMux()

	mux.HandleFunc("GET /api/health", handleHealth)
	mux.Handle("GET /api/client-ip", generalLimiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleClientIP(w, r, cfg)
	})))
	mux.Handle("POST /api/subnet/calculate", generalLimiter.Middleware(http.HandlerFunc(handleSubnetCalculate)))
	mux.Handle("POST /api/subnet/compare", generalLimiter.Middleware(http.HandlerFunc(handleSubnetCompare)))
	mux.Handle("POST /api/scan", scanLimiter.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handleScan(w, r, cfg, scanSem)
	})))

	// Em produção (Docker), serve o front-end React buildado (web/dist) na mesma origem.
	if cfg.StaticDir != "" {
		if info, err := os.Stat(cfg.StaticDir); err == nil && info.IsDir() {
			mux.Handle("/", spaFileServer(cfg.StaticDir))
		}
	}

	return securityHeadersMiddleware(corsMiddleware(cfg.AllowedOrigins, mux))
}

func securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		next.ServeHTTP(w, r)
	})
}

func corsMiddleware(allowedOrigins []string, next http.Handler) http.Handler {
	allowed := make(map[string]bool, len(allowedOrigins))
	for _, o := range allowedOrigins {
		allowed[o] = true
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" && allowed[origin] {
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
			w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
			w.Header().Set("Access-Control-Expose-Headers", "Retry-After")
		}

		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		next.ServeHTTP(w, r)
	})
}

func spaFileServer(staticDir string) http.Handler {
	absRoot, _ := filepath.Abs(staticDir)
	fs := http.FileServer(http.Dir(absRoot))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeJSONError(w, http.StatusNotFound, "endpoint não encontrado")
			return
		}

		cleanPath := filepath.Clean(strings.TrimPrefix(r.URL.Path, "/"))
		candidate := filepath.Join(absRoot, cleanPath)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			fs.ServeHTTP(w, r)
			return
		}

		// Fallback SPA: entrega index.html para rotas do front-end.
		http.ServeFile(w, r, filepath.Join(absRoot, "index.html"))
	})
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "netscout-api",
		"time":    time.Now().UTC().Format(time.RFC3339),
	})
}

func handleClientIP(w http.ResponseWriter, r *http.Request, cfg Config) {
	ip := extractClientIP(r, cfg.TrustProxy)
	writeJSON(w, http.StatusOK, map[string]any{
		"ip":         ip,
		"isPublicIp": !scanner.IsRestrictedIP(ip),
		"policy":     cfg.ScanPolicy,
		"maxPorts":   cfg.maxPortsForPolicy(),
		"maxWorkers": cfg.maxWorkersForPolicy(),
	})
}

type subnetCalcRequest struct {
	CIDR string `json:"cidr"`
}

func handleSubnetCalculate(w http.ResponseWriter, r *http.Request) {
	var req subnetCalcRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	res, err := subnet.Calculate(req.CIDR)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, res)
}

type subnetCompareRequest struct {
	IPA  string `json:"ipA"`
	IPB  string `json:"ipB"`
	CIDR *int   `json:"cidr"`
}

func handleSubnetCompare(w http.ResponseWriter, r *http.Request) {
	var req subnetCompareRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if req.CIDR == nil {
		writeJSONError(w, http.StatusBadRequest, "o campo cidr é obrigatório (0 a 32)")
		return
	}

	res, err := subnet.CheckSameSubnet(req.IPA, req.IPB, *req.CIDR)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, res)
}

type scanRequest struct {
	Host        string `json:"host"`
	Protocol    string `json:"protocol"`
	Ports       string `json:"ports"`
	TimeoutMs   int    `json:"timeoutMs"`
	Workers     int    `json:"workers"`
	GrabBanners *bool  `json:"grabBanners"`
}

func handleScan(w http.ResponseWriter, r *http.Request, cfg Config, scanSem chan struct{}) {
	var req scanRequest
	if err := decodeJSONBody(w, r, &req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	proto := scanner.Protocol(strings.ToLower(strings.TrimSpace(req.Protocol)))
	if proto == "" {
		proto = scanner.ProtocolTCP
	}
	if proto != scanner.ProtocolTCP && proto != scanner.ProtocolUDP {
		writeJSONError(w, http.StatusBadRequest, "protocolo inválido: use \"tcp\" ou \"udp\"")
		return
	}

	maxPorts := cfg.maxPortsForPolicy()
	var ports []int
	var err error
	if strings.TrimSpace(req.Ports) == "" {
		ports = scanner.DefaultTopPorts(proto)
		if len(ports) > maxPorts {
			ports = ports[:maxPorts]
		}
	} else {
		ports, err = scanner.ParsePortsWithLimit(req.Ports, maxPorts)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	timeoutMs := req.TimeoutMs
	if timeoutMs <= 0 {
		timeoutMs = 1000
	}
	if timeoutMs < minTimeoutMs || timeoutMs > maxTimeoutMs {
		writeJSONError(w, http.StatusBadRequest,
			fmt.Sprintf("timeoutMs deve estar entre %d e %d ms", minTimeoutMs, maxTimeoutMs))
		return
	}

	maxWorkers := cfg.maxWorkersForPolicy()
	workers := req.Workers
	if workers <= 0 {
		workers = maxWorkers
		if workers > 50 {
			workers = 50
		}
	}
	if workers > maxWorkers {
		workers = maxWorkers
	}

	grabBanners := true
	if req.GrabBanners != nil {
		grabBanners = *req.GrabBanners
	}

	// Semáforo global: impede que múltiplos scans simultâneos sobrecarreguem o servidor.
	select {
	case scanSem <- struct{}{}:
		defer func() { <-scanSem }()
	default:
		w.Header().Set("Retry-After", "5")
		writeJSONError(w, http.StatusServiceUnavailable, "servidor ocupado com outras varreduras: aguarde alguns segundos e tente novamente")
		return
	}

	scanCfg := scanner.Config{
		Host:            req.Host,
		Protocol:        proto,
		Ports:           ports,
		Timeout:         time.Duration(timeoutMs) * time.Millisecond,
		Workers:         workers,
		GrabBanners:     grabBanners,
		BlockPrivateIPs: cfg.ScanPolicy != PolicyLocal,
	}

	if cfg.ScanPolicy == PolicySelfAndLab {
		scanCfg.AllowedHosts = defaultLabHosts
		clientIP := extractClientIP(r, cfg.TrustProxy)
		if !scanner.IsRestrictedIP(clientIP) {
			scanCfg.AllowedIPs = []string{clientIP}
		}
	}

	// Timeout global protege contra requisições de longa duração (ex.: workers=1 com muitas portas).
	scanCtx, cancel := context.WithTimeout(r.Context(), scanGlobalTimeout)
	defer cancel()

	report, err := scanner.Scan(scanCtx, scanCfg)
	if err != nil {
		if errors.Is(err, scanner.ErrForbiddenTarget) {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, report)
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return errors.New("JSON inválido no corpo da requisição: " + err.Error())
	}
	// Garante que não há dados extras após o primeiro objeto JSON.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errors.New("corpo da requisição deve conter apenas um objeto JSON")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{
		"error": message,
	})
}
