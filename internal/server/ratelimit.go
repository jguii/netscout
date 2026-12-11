package server

import (
	"math"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxTrackedIPs = 10000

// tokenBucket guarda o saldo de fichas de um IP cliente.
type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// RateLimiter implementa o algoritmo Token Bucket por IP usando sync.Mutex.
type RateLimiter struct {
	mu          sync.Mutex
	buckets     map[string]*tokenBucket
	ratePerSec  float64
	burst       float64
	trustProxy  bool
	lastCleanup time.Time
}

// NewRateLimiter cria um limitador com taxa (requisições/minuto), rajada (burst)
// e opção de confiar em cabeçalhos de proxy reverso (ex.: Render, Fly.io, Cloudflare).
func NewRateLimiter(reqPerMinute float64, burst int, trustProxy bool) *RateLimiter {
	return &RateLimiter{
		buckets:     make(map[string]*tokenBucket),
		ratePerSec:  reqPerMinute / 60.0,
		burst:       float64(burst),
		trustProxy:  trustProxy,
		lastCleanup: time.Now(),
	}
}

// Allow consome 1 ficha do IP informado. Se não houver ficha suficiente,
// retorna allowed=false e quanto tempo falta para liberar a próxima ficha.
func (rl *RateLimiter) Allow(ip string) (bool, time.Duration) {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()

	// Limpeza periódica ou de emergência se o mapa atingir o teto máximo (anti-OOM).
	if now.Sub(rl.lastCleanup) > 5*time.Minute || len(rl.buckets) >= maxTrackedIPs {
		for k, b := range rl.buckets {
			if now.Sub(b.lastSeen) > 10*time.Minute {
				delete(rl.buckets, k)
			}
		}
		// Se ainda estiver lotado sob ataque distribuído, remove entradas com mais de 1 min.
		if len(rl.buckets) >= maxTrackedIPs {
			for k, b := range rl.buckets {
				if now.Sub(b.lastSeen) > time.Minute {
					delete(rl.buckets, k)
				}
			}
		}
		// Último recurso: limpa metade do mapa para nunca estourar memória.
		if len(rl.buckets) >= maxTrackedIPs {
			removed := 0
			for k := range rl.buckets {
				delete(rl.buckets, k)
				removed++
				if removed >= maxTrackedIPs/2 {
					break
				}
			}
		}
		rl.lastCleanup = now
	}

	b, exists := rl.buckets[ip]
	if !exists {
		b = &tokenBucket{
			tokens:   rl.burst,
			lastSeen: now,
		}
		rl.buckets[ip] = b
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.tokens = math.Min(rl.burst, b.tokens+elapsed*rl.ratePerSec)
	b.lastSeen = now

	if b.tokens >= 1.0 {
		b.tokens -= 1.0
		return true, 0
	}

	missing := 1.0 - b.tokens
	waitSeconds := missing / rl.ratePerSec
	return false, time.Duration(math.Ceil(waitSeconds)) * time.Second
}

// Middleware envolve um http.Handler aplicando o Rate Limit por IP.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodOptions {
			next.ServeHTTP(w, r)
			return
		}

		ip := extractClientIP(r, rl.trustProxy)
		allowed, retryAfter := rl.Allow(ip)
		if !allowed {
			secs := int(retryAfter.Seconds())
			if secs < 1 {
				secs = 1
			}
			w.Header().Set("Retry-After", strconv.Itoa(secs))
			writeJSONError(w, http.StatusTooManyRequests,
				"limite de requisições excedido: aguarde "+strconv.Itoa(secs)+"s e tente novamente")
			return
		}

		next.ServeHTTP(w, r)
	})
}

// extractClientIP devolve o IP do cliente respeitando headers de proxy apenas quando trustProxy=true.
func extractClientIP(r *http.Request, trustProxy bool) string {
	if trustProxy {
		for _, header := range []string{"CF-Connecting-IP", "Fly-Client-IP", "X-Real-IP"} {
			if raw := strings.TrimSpace(r.Header.Get(header)); raw != "" {
				if ip := net.ParseIP(raw); ip != nil {
					return ip.String()
				}
			}
		}
		if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
			for _, part := range strings.Split(xff, ",") {
				candidate := strings.TrimSpace(part)
				if ip := net.ParseIP(candidate); ip != nil {
					return ip.String()
				}
			}
		}
	}

	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}
