package main

import (
	"bytes"
	"context"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"log"
	"math/rand"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cyberghost/mercadogo/internal/storeauth"
	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

type Product struct {
	ID       int     `json:"id"`
	Name     string  `json:"name"`
	Price    float64 `json:"price"`
	Category string  `json:"category"`
	Stock    int     `json:"stock"`
}

type CreateProductRequest struct {
	Name     string  `json:"name"`
	Price    float64 `json:"price"`
	Category string  `json:"category"`
	Stock    int     `json:"stock"`
}

type UpdateStockRequest struct {
	Stock *int `json:"stock"`
}

// maxStockUnits evita valores absurdos (ex.: 4611686018427387904) gravados como estoque.
const maxStockUnits = 1_000_000

type Coupon struct {
	ID            int     `json:"id"`
	Code          string  `json:"code"`
	DiscountType  string  `json:"discount_type"`
	DiscountValue float64 `json:"discount_value"`
	Active        bool    `json:"active"`
}

type CreateCouponRequest struct {
	Code          string  `json:"code"`
	DiscountType  string  `json:"discount_type"`
	DiscountValue float64 `json:"discount_value"`
}

type UserProfile struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	Phone         string `json:"phone"`
	Role          string `json:"role"`
	AddressStreet string `json:"address_street"`
	AddressNumber string `json:"address_number"`
	AddressCity   string `json:"address_city"`
	AddressZip    string `json:"address_zip"`
}

type LoginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

type RegisterRequest struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	Phone         string `json:"phone"`
	AddressStreet string `json:"address_street"`
	AddressNumber string `json:"address_number"`
	AddressCity   string `json:"address_city"`
	AddressZip    string `json:"address_zip"`
}

type AddToCartRequest struct {
	ProductID int `json:"product_id"`
}

type ApplyCouponRequest struct {
	Code string `json:"code"`
}

type CheckoutRequest struct {
	CouponCode string        `json:"coupon_code"`
	Payment    *PaymentInput `json:"payment,omitempty"`
}

type OrderItem struct {
	ID          int     `json:"id"`
	OrderID     int     `json:"order_id"`
	ProductID   int     `json:"product_id"`
	ProductName string  `json:"product_name"`
	UnitPrice   float64 `json:"unit_price"`
}

type Order struct {
	ID            int         `json:"id"`
	UserID        string      `json:"user_id"`
	Subtotal      float64     `json:"subtotal"`
	Discount      float64     `json:"discount"`
	Total         float64     `json:"total"`
	CouponApplied string      `json:"coupon_applied"`
	Status        string      `json:"status"`
	Source        string      `json:"source"`
	CreatedAt     time.Time   `json:"created_at"`
	Items         []OrderItem `json:"items,omitempty"`
}

type SecurityEvent struct {
	ID        int       `json:"id"`
	EventType string    `json:"event_type"`
	UserID    string    `json:"user_id"`
	IPAddress string    `json:"ip_address"`
	Details   string    `json:"details"`
	Severity  string    `json:"severity"`
	CreatedAt time.Time `json:"created_at"`
}

type CategorySales struct {
	Category string  `json:"category"`
	Total    float64 `json:"total"`
	Count    int     `json:"count"`
}

type ProductStat struct {
	ID       int     `json:"id"`
	Name     string  `json:"name"`
	Category string  `json:"category"`
	Stock    int     `json:"stock"`
	SoldQty  int     `json:"sold_qty"`
	Revenue  float64 `json:"revenue"`
}

type TimelinePoint struct {
	Date          string  `json:"date"`
	ApprovedTotal float64 `json:"approved_total"`
	ApprovedCount int     `json:"approved_count"`
	FailedCount   int     `json:"failed_count"`
}

type KPISummary struct {
	GMV             float64         `json:"gmv"`
	AverageOrder    *float64        `json:"average_order"` // real; null sem concluídos reais (nunca 0 de fallback)
	CompletedOrders int             `json:"completed_orders"`
	FailedOrders    int             `json:"failed_orders"`
	TotalOrders     int             `json:"total_orders"`
	ApprovalRate    *float64        `json:"order_approval_rate"` // real; null sem pedidos reais
	SimulatedOrders int             `json:"simulated_orders"`
	TotalDiscounts  float64         `json:"total_discounts"`
	ActiveCoupons   int             `json:"active_coupons"`
	RegisteredUsers int             `json:"registered_users"`
	TopCategories   []CategorySales `json:"top_categories"`
	TopProducts     []ProductStat   `json:"top_products"`
	Timeline        []TimelinePoint `json:"timeline"`
}

type ProductCoverageStat struct {
	ID           int      `json:"id"`
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	Stock        int      `json:"stock"`
	Sales7d      int      `json:"sales_7d"`
	CoverageDays *float64 `json:"coverage_days"`
}

type KRISummary struct {
	OverallRiskLevel      string  `json:"overall_risk_level"`
	OverallRiskScore      int     `json:"overall_risk_score"`
	PaymentFailureRate    float64 `json:"payment_failure_rate"` // recusas do emissor (PAY-01)
	PaymentFailedValue    float64 `json:"payment_failed_value"`
	FailedRecovered       int     `json:"failed_recovered"`
	FailedUnrecovered     int     `json:"failed_unrecovered"`
	RecoveryWindowMin     int     `json:"recovery_window_min"`
	PaymentFailureRateNet float64 `json:"payment_failure_rate_net"`
	// PAY-01 separa recusa, fraude e falha técnica: cada uma tem causa e dono diferentes.
	FraudBlockedCount    int     `json:"fraud_blocked_count"`
	FraudBlockedValue    float64 `json:"fraud_blocked_value"`
	FraudBlockRate       float64 `json:"fraud_block_rate"`
	PaymentErrorCount    int     `json:"payment_error_count"`
	PaymentErrorRate     float64 `json:"payment_error_rate"`
	BruteForceAttempts   int     `json:"brute_force_attempts"`
	UnauthorizedAttempts int     `json:"unauthorized_attempts"`
	CouponAbuseAttempts  int     `json:"coupon_abuse_attempts"`
	OutOfStockCount      int     `json:"out_of_stock_count"`
	LowStockCount        int     `json:"low_stock_count"`
	StockCoverageRatio   float64 `json:"stock_coverage_ratio"`
	StockConflicts       int64   `json:"stock_conflicts"`
	CartAbandonmentRate  float64 `json:"cart_abandonment_rate"`
	AbandonedCartsCount  int64   `json:"abandoned_carts_count"`
	// Carrinhos que já completaram a janela de 30 min; 0 = ainda sem leitura de abandono.
	CartAbandonmentEligible int64     `json:"cart_abandonment_eligible"`
	CriticalStockItems      []Product `json:"critical_stock_items"`
	// Falha injetada pelo cenário de lentidão; o painel avisa enquanto estiver ativa.
	FaultInjection  FaultStatus           `json:"fault_injection"`
	ProductCoverage []ProductCoverageStat `json:"product_coverage,omitempty"`
	AvgLatencyMs    float64               `json:"avg_latency_ms"`
	Error5xxRate    float64               `json:"error_5xx_rate"`
	RecentEvents    []SecurityEvent       `json:"recent_events"`
	EventsByType    map[string]int        `json:"events_by_type"`
}

type ExecutiveMetricsResponse struct {
	Period      string     `json:"period"`
	Status      string     `json:"status"`
	Source      string     `json:"source"`
	Nature      string     `json:"nature"`
	CollectedAt string     `json:"collected_at"`
	KPI         KPISummary `json:"kpi"`
	KRI         KRISummary `json:"kri"`
	// Fatia 3: indicadores de checkout com numerador/denominador/N e série diária BRT.
	Indicators map[string]MetricIndicator `json:"indicators"`
	Daily      []DailyPoint               `json:"daily"`
	// Pedidos do período cujo created_at não pôde ser lido: fora de daily/indicators, nunca em silêncio.
	OrdersUnreadableDate int `json:"orders_unreadable_date"`
	// Fatia 4: força bruta (10 min), cupom (1h) e acesso 401+403 (1h) por ator pseudonimizado.
	SecurityIndicators map[string]SecurityIndicator `json:"security_indicators"`
	// Scope = "risk" quando a leitura veio reduzida (só a rota interna pede); vazio = leitura completa.
	Scope string `json:"scope,omitempty"`
}

type RouteDefinition struct {
	Method           string           `json:"method"`
	Path             string           `json:"path"`
	Auth             string           `json:"auth"` // "public", "session", "admin", "internal_token"
	PublicByDecision bool             `json:"public_by_decision"`
	PublicReason     string           `json:"public_reason,omitempty"`
	RateLimited      bool             `json:"rate_limited"`
	RatePerMinute    int              `json:"rate_per_minute,omitempty"`
	BodyLimit        int64            `json:"body_limit"`
	Documented       bool             `json:"documented"`
	Handler          http.HandlerFunc `json:"-"`
}

type RoutesInventorySummary struct {
	TotalRoutes             int      `json:"total_routes"`
	AuthenticatedPct        float64  `json:"authenticated_pct"`
	AdminRoleCheckedPct     float64  `json:"admin_role_checked_pct"`
	SensitiveRateLimitedPct float64  `json:"sensitive_rate_limited_pct"`
	BodyLimitedPct          float64  `json:"body_limited_pct"`
	PublicByDecision        []string `json:"public_by_decision"`
}

type RoutesInventoryResponse struct {
	Routes  []RouteDefinition      `json:"routes"`
	Summary RoutesInventorySummary `json:"summary"`
}

type Server struct {
	db                  *sql.DB
	mu                  sync.RWMutex
	userCarts           map[string][]Product
	userCartStartedAt   map[string]time.Time
	totalCartsStarted   int64
	totalCartsConverted int64
	// youngConversions guarda o início dos carrinhos convertidos que ainda não completaram a janela.
	// Sem isso, carrinho convertido entraria no denominador na hora e o abandonado só depois de
	// 30 min, e a taxa sairia sempre subestimada (0% logo depois de um reinício).
	youngConversions   []time.Time
	telemetry          *appTelemetry
	keycloak           *KeycloakClient
	adminOAuthMu       sync.Mutex
	adminOAuthAttempts map[string]adminOAuthAttempt
}

type adminOAuthAttempt struct {
	Target       string
	CodeVerifier string
	Fingerprint  string
	ExpiresAt    time.Time
}

// cartAbandonmentWindow: carrinho iniciado (1º item) sem checkout aprovado após 30 min
// conta como abandonado (questionário da fundação, pergunta 2 — padrão do laboratório).
const cartAbandonmentWindow = 30 * time.Minute

func (s *Server) getCartAbandonmentStats() (ratio float64, abandoned int64) {
	ratio, abandoned, _ = s.cartAbandonmentStatsAt(time.Now().UTC())
	return ratio, abandoned
}

// Coorte: só entra na conta o carrinho iniciado há 30 min ou mais, convertido ou não.
// Carrinhos mais novos ficam fora do numerador e do denominador.
func (s *Server) cartAbandonmentStatsAt(now time.Time) (ratio float64, abandoned, eligible int64) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var youngOpen, youngConverted int64
	for _, started := range s.userCartStartedAt {
		if now.Sub(started) < cartAbandonmentWindow {
			youngOpen++
		}
	}
	for _, started := range s.youngConversions {
		if now.Sub(started) < cartAbandonmentWindow {
			youngConverted++
		}
	}
	eligible = s.totalCartsStarted - youngOpen - youngConverted
	if eligible < 0 {
		eligible = 0
	}
	if eligible > 0 {
		abandoned = eligible - (s.totalCartsConverted - youngConverted)
		if abandoned < 0 {
			abandoned = 0
		}
		ratio = (float64(abandoned) / float64(eligible)) * 100.0
	}
	return ratio, abandoned, eligible
}

// recordYoungConversionLocked guarda o início de um carrinho convertido ainda dentro da janela
// e descarta os que já a completaram, para a lista não crescer. Exige s.mu travado.
func (s *Server) recordYoungConversionLocked(started, now time.Time) {
	kept := s.youngConversions[:0]
	for _, t := range s.youngConversions {
		if now.Sub(t) < cartAbandonmentWindow {
			kept = append(kept, t)
		}
	}
	s.youngConversions = kept
	if now.Sub(started) < cartAbandonmentWindow {
		s.youngConversions = append(s.youngConversions, started)
	}
}

func NewServer(db *sql.DB) *Server {
	return &Server{
		db:                 db,
		userCarts:          make(map[string][]Product),
		userCartStartedAt:  make(map[string]time.Time),
		telemetry:          newAppTelemetry(),
		keycloak:           NewKeycloakClient(),
		adminOAuthAttempts: make(map[string]adminOAuthAttempt),
	}
}

func adminOAuthFingerprint(r *http.Request) string {
	sum := sha256.Sum256([]byte(getClientIP(r) + "\x00" + r.UserAgent()))
	return hex.EncodeToString(sum[:])
}

func (s *Server) saveAdminOAuthAttempt(state string, attempt adminOAuthAttempt) {
	s.adminOAuthMu.Lock()
	defer s.adminOAuthMu.Unlock()
	now := time.Now()
	for key, item := range s.adminOAuthAttempts {
		if !item.ExpiresAt.After(now) {
			delete(s.adminOAuthAttempts, key)
		}
	}
	s.adminOAuthAttempts[state] = attempt
}

func (s *Server) consumeAdminOAuthAttempt(state string, r *http.Request) (adminOAuthAttempt, bool) {
	s.adminOAuthMu.Lock()
	defer s.adminOAuthMu.Unlock()
	attempt, ok := s.adminOAuthAttempts[state]
	delete(s.adminOAuthAttempts, state)
	if !ok || !attempt.ExpiresAt.After(time.Now()) {
		return adminOAuthAttempt{}, false
	}
	if subtle.ConstantTimeCompare([]byte(attempt.Fingerprint), []byte(adminOAuthFingerprint(r))) != 1 {
		return adminOAuthAttempt{}, false
	}
	return attempt, true
}

func setupDatabase(db *sql.DB) error {
	schema := `
	CREATE TABLE IF NOT EXISTS products (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		name TEXT NOT NULL,
		price REAL NOT NULL,
		category TEXT NOT NULL,
		stock INTEGER NOT NULL DEFAULT 0
	);

	CREATE TABLE IF NOT EXISTS coupons (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		code TEXT NOT NULL UNIQUE,
		discount_type TEXT NOT NULL,
		discount_value REAL NOT NULL,
		active INTEGER NOT NULL DEFAULT 1
	);

	CREATE TABLE IF NOT EXISTS users (
		id TEXT PRIMARY KEY,
		password TEXT NOT NULL,
		name TEXT NOT NULL,
		email TEXT NOT NULL,
		phone TEXT DEFAULT '',
		role TEXT NOT NULL DEFAULT 'customer',
		address_street TEXT DEFAULT '',
		address_number TEXT DEFAULT '',
		address_city TEXT DEFAULT '',
		address_zip TEXT DEFAULT ''
	);

	CREATE TABLE IF NOT EXISTS orders (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		user_id TEXT NOT NULL,
		subtotal REAL NOT NULL,
		discount REAL NOT NULL DEFAULT 0,
		total REAL NOT NULL,
		coupon_applied TEXT DEFAULT '',
		status TEXT NOT NULL,
		source TEXT NOT NULL DEFAULT 'live',
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS order_items (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		order_id INTEGER NOT NULL,
		product_id INTEGER NOT NULL,
		product_name TEXT NOT NULL,
		unit_price REAL NOT NULL,
		FOREIGN KEY (order_id) REFERENCES orders(id)
	);

	CREATE TABLE IF NOT EXISTS security_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		event_type TEXT NOT NULL,
		user_id TEXT DEFAULT '',
		ip_address TEXT NOT NULL,
		details TEXT DEFAULT '',
		severity TEXT NOT NULL,
		created_at DATETIME NOT NULL
	);

	CREATE TABLE IF NOT EXISTS http_metrics (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		route TEXT NOT NULL,
		method TEXT NOT NULL,
		status_code INTEGER NOT NULL,
		duration_ms REAL NOT NULL,
		ip_address TEXT NOT NULL,
		created_at DATETIME NOT NULL
	);`

	if _, err := db.Exec(schema); err != nil {
		return err
	}

	// PERF-LOJA (24/11): índices das junções e filtros da leitura de métricas (pedidos x itens e
	// eventos por tipo). Medido num banco de teste com 20 mil pedidos e 60 mil eventos: 240 → 182 ms.
	if _, err := db.Exec(`
	CREATE INDEX IF NOT EXISTS order_items_order_idx ON order_items(order_id);
	CREATE INDEX IF NOT EXISTS security_events_type_idx ON security_events(event_type, created_at);
	CREATE INDEX IF NOT EXISTS http_metrics_created_idx ON http_metrics(created_at, status_code, duration_ms);`); err != nil {
		return err
	}
	if err := setupFraudChains(db); err != nil {
		return err
	}
	if err := setupHTTPMetricsTotals(db); err != nil {
		return err
	}
	if err := setupGovernance(db); err != nil {
		return err
	}
	// Existing local databases predate provenance tagging.
	var sourceColumnCount int
	if err := db.QueryRow("SELECT COUNT(*) FROM pragma_table_info('orders') WHERE name = 'source'").Scan(&sourceColumnCount); err != nil {
		return err
	}
	if sourceColumnCount == 0 {
		if _, err := db.Exec("ALTER TABLE orders ADD COLUMN source TEXT NOT NULL DEFAULT 'legacy'"); err != nil {
			return err
		}
	}
	if err := storeauth.EnsureSchema(db); err != nil {
		return err
	}
	if err := setupPayments(db); err != nil {
		return err
	}

	var productCount int
	_ = db.QueryRow("SELECT COUNT(*) FROM products").Scan(&productCount)

	if productCount == 0 {
		seedFile := os.Getenv("SEED_FILE")
		if seedFile == "" {
			seedFile = "seed.sql"
		}
		seedSQL, err := os.ReadFile(seedFile)
		if err != nil {
			log.Println("Aviso: seed.sql não encontrado.")
			return nil
		}
		if _, err := db.Exec(string(seedSQL)); err != nil {
			return err
		}
		log.Println("Banco populado via seed.sql.")
	}

	return nil
}

func getClientIP(r *http.Request) string {
	forwarded := r.Header.Get("X-Forwarded-For")
	if forwarded != "" {
		parts := strings.Split(forwarded, ",")
		return strings.TrimSpace(parts[0])
	}
	realIP := r.Header.Get("X-Real-IP")
	if realIP != "" {
		return strings.TrimSpace(realIP)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil {
		return host
	}
	return r.RemoteAddr
}

// storeSessions guarda sessões opacas no servidor: o cookie session_user carrega só um token
// aleatório, nunca o identificador do usuário (antes, forjar o cookie dava acesso à conta — F1-BUG-01).
var storeSessions = &sessionStore{byToken: map[string]sessionEntry{}}

type sessionEntry struct {
	user    string
	expires time.Time
}

type sessionStore struct {
	mu      sync.Mutex
	byToken map[string]sessionEntry
}

const sessionTTL = 7 * 24 * time.Hour

func (st *sessionStore) issue(user string) string {
	buf := make([]byte, 32)
	if _, err := cryptorand.Read(buf); err != nil {
		panic("crypto/rand indisponível: " + err.Error())
	}
	token := base64.RawURLEncoding.EncodeToString(buf)
	st.mu.Lock()
	st.byToken[token] = sessionEntry{user: strings.ToLower(strings.TrimSpace(user)), expires: time.Now().Add(sessionTTL)}
	st.mu.Unlock()
	return token
}

func (st *sessionStore) lookup(token string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	entry, ok := st.byToken[token]
	if !ok {
		return ""
	}
	if time.Now().After(entry.expires) {
		delete(st.byToken, token)
		return ""
	}
	return entry.user
}

func (st *sessionStore) revoke(token string) {
	st.mu.Lock()
	delete(st.byToken, token)
	st.mu.Unlock()
}

func isSecureRequest(r *http.Request) bool {
	if r == nil {
		return false
	}
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func sessionCookie(r *http.Request, token string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:     "session_user",
		Value:    token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
		MaxAge:   maxAge,
	}
}

func getUserID(r *http.Request) string {
	if cookie, err := r.Cookie("session_user"); err == nil && cookie.Value != "" {
		return storeSessions.lookup(cookie.Value)
	}
	// X-User-ID é restrito a ambiente de teste para compatibilidade com testes unitários,
	// nunca sendo aceito em runtime/produção.
	if flag.Lookup("test.v") != nil || os.Getenv("GO_ENV") == "test" {
		if headerUser := r.Header.Get("X-User-ID"); headerUser != "" {
			return strings.ToLower(strings.TrimSpace(headerUser))
		}
	}
	return ""
}

func (s *Server) logSecurityEvent(eventType, userID, ip, details, severity string) {
	go func() {
		_, err := s.db.Exec(
			"INSERT INTO security_events (event_type, user_id, ip_address, details, severity, created_at) VALUES (?, ?, ?, ?, ?, ?)",
			eventType, userID, ip, details, severity, time.Now(),
		)
		if err != nil {
			log.Printf("Aviso: Falha ao registrar evento de segurança: %v", err)
		}
	}()
}

const serviceUnavailableHTML = `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>503 - Serviço Temporariamente Indisponível</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
      background-color: #0f172a;
      color: #f8fafc;
      display: flex;
      align-items: center;
      justify-content: center;
      min-height: 100vh;
      margin: 0;
      padding: 1rem;
      box-sizing: border-box;
    }
    .card {
      background-color: #1e293b;
      padding: 2.5rem 2rem;
      border-radius: 0.75rem;
      max-width: 480px;
      width: 100%;
      text-align: center;
      box-shadow: 0 10px 25px -5px rgba(0, 0, 0, 0.3);
      border: 1px solid #334155;
    }
    .badge {
      display: inline-block;
      padding: 0.25rem 0.75rem;
      font-size: 0.75rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      border-radius: 9999px;
      background-color: rgba(239, 68, 68, 0.2);
      color: #f87171;
      margin-bottom: 1rem;
    }
    h1 {
      font-size: 1.5rem;
      margin: 0 0 0.75rem 0;
      color: #f1f5f9;
      font-weight: 600;
    }
    p {
      color: #94a3b8;
      font-size: 0.95rem;
      line-height: 1.6;
      margin: 0 0 1.75rem 0;
    }
    .btn {
      display: inline-block;
      background-color: #3b82f6;
      color: #ffffff;
      padding: 0.625rem 1.25rem;
      border-radius: 0.375rem;
      text-decoration: none;
      font-weight: 500;
      font-size: 0.875rem;
      cursor: pointer;
      border: none;
    }
    .btn:hover {
      background-color: #2563eb;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="badge">Indisponibilidade Temporária</div>
    <h1>Serviço Temporariamente Indisponível</h1>
    <p>Ocorreu uma falha temporária de comunicação com os serviços essenciais. Sua sessão foi preservada. Por favor, tente novamente em instantes.</p>
    <button onclick="window.location.reload()" class="btn">Tentar novamente</button>
  </div>
</body>
</html>`

func isAPIRequest(r *http.Request) bool {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		return true
	}
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		return true
	}
	if strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		return true
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return true
	}
	switch r.URL.Path {
	case "/products", "/cart", "/checkout", "/orders", "/profile", "/coupons", "/coupons/apply", "/auth/me":
		return true
	}
	return false
}

func (s *Server) respondServiceUnavailable(w http.ResponseWriter, r *http.Request, logMsg string, err error) {
	log.Printf("ERRO: %s: %v", logMsg, err)
	w.Header().Set("Retry-After", "5")
	if isAPIRequest(r) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "Service Unavailable (503)",
			"message": "Serviço temporariamente indisponível. Tente novamente em instantes.",
		})
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = w.Write([]byte(serviceUnavailableHTML))
}

func (s *Server) requireAuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		userID := getUserID(r)
		if userID == "" {
			http.Redirect(w, r, "/login.html", http.StatusSeeOther)
			return
		}

		var role string
		err := s.db.QueryRow("SELECT role FROM users WHERE id = ?", userID).Scan(&role)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
				http.Redirect(w, r, "/login.html", http.StatusSeeOther)
				return
			}
			s.respondServiceUnavailable(w, r, "falha de infraestrutura ao validar usuário da sessão (db)", err)
			return
		}

		// Se a conta for administrativa, exige validação de SSO com Keycloak
		if role == "admin" && !s.isInternalStaff(r) {
			http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
			http.Redirect(w, r, "/login.html", http.StatusSeeOther)
			return
		}

		next(w, r)
	}
}

func checkPassword(storedHash, plainPassword string) bool {
	if strings.HasPrefix(storedHash, "$2a$") || strings.HasPrefix(storedHash, "$2b$") || strings.HasPrefix(storedHash, "$2y$") {
		return bcrypt.CompareHashAndPassword([]byte(storedHash), []byte(plainPassword)) == nil
	}
	// Registro sem hash bcrypt (texto puro legado) nunca autentica; a recuperação é o reset administrativo.
	return false
}

func hashPassword(plain string) (string, error) {
	bytes, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	return string(bytes), err
}

func (s *Server) isInternalStaff(r *http.Request) bool {
	// 1. Validação obrigatória via Keycloak JWT (cookie admin_token ou Bearer header)
	tokenStr := ""
	if c, err := r.Cookie("admin_token"); err == nil && c.Value != "" {
		tokenStr = c.Value
	} else if authHeader := r.Header.Get("Authorization"); strings.HasPrefix(authHeader, "Bearer ") {
		tokenStr = strings.TrimPrefix(authHeader, "Bearer ")
	}

	if tokenStr != "" && s.keycloak != nil {
		claims, err := s.keycloak.ValidateToken(tokenStr)
		if err == nil && (claims.HasRole("admin") || claims.HasRole("auditor")) {
			return true
		}
	}

	// 2. Permite bypass unicamente durante testes e simulação com cabeçalho de laboratório explícito
	if (flag.Lookup("test.v") != nil || os.Getenv("GO_ENV") == "test") && r.Header.Get("X-Lab-Simulation") == "1" {
		userID := getUserID(r)
		if userID != "" {
			var role string
			if err := s.db.QueryRow("SELECT role FROM users WHERE id = ?", userID).Scan(&role); err == nil && role == "admin" {
				return true
			}
		}
	}

	return false
}

// handleInternalMetrics expõe métricas operacionais apenas para o serviço de dashboard interno,
// protegido por comparação em tempo constante de token de serviço (INTERNAL_API_KEY).
func (s *Server) handleInternalMetrics(w http.ResponseWriter, r *http.Request) {
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	providedKey := r.Header.Get("X-Internal-Token")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "Unauthorized",
			"message": "Token de serviço interno inválido ou não fornecido",
		})
		return
	}
	s.handleGetAdminMetrics(w, r.WithContext(context.WithValue(r.Context(), internalMetricsCtxKey{}, true)))
}

// internalMetricsCtxKey marca a chamada que chegou pela rota interna (token de serviço).
type internalMetricsCtxKey struct{}

func (s *Server) handleInternalRestock(w http.ResponseWriter, r *http.Request) {
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	providedKey := r.Header.Get("X-Internal-Token")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "Unauthorized",
			"message": "Token de serviço interno inválido ou não fornecido",
		})
		return
	}

	type lowStockProd struct {
		id    int
		name  string
		stock int
	}
	var toRestock []lowStockProd
	rows, err := s.db.Query("SELECT id, name, stock FROM products WHERE stock BETWEEN 0 AND 2")
	if err == nil {
		for rows.Next() {
			var p lowStockProd
			if err := rows.Scan(&p.id, &p.name, &p.stock); err == nil {
				toRestock = append(toRestock, p)
			}
		}
		rows.Close()
	}

	_, err = s.db.Exec("UPDATE products SET stock = 15 WHERE stock BETWEEN 0 AND 2")
	if err != nil {
		http.Error(w, "Erro ao repor estoque: "+err.Error(), http.StatusInternalServerError)
		return
	}

	var details []string
	for _, p := range toRestock {
		details = append(details, fmt.Sprintf("#%d (%s): %d→15", p.id, p.name, p.stock))
	}
	desc := fmt.Sprintf("Reabastecimento interno: %d produto(s) atualizado(s) para estoque 15 por token de serviço", len(toRestock))
	if len(details) > 0 {
		desc += fmt.Sprintf(" [%s]", strings.Join(details, ", "))
	}
	s.logSecurityEvent("stock_audit", "system:internal_api", getClientIP(r), desc, "INFO")

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"message": "Estoque reabastecido com sucesso",
	})
}

func (s *Server) handleGetInternalRoutes(w http.ResponseWriter, r *http.Request) {
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	providedKey := r.Header.Get("X-Internal-Token")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(providedKey), []byte(expectedKey)) != 1 {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error":   "Unauthorized",
			"message": "Token de serviço interno inválido ou não fornecido",
		})
		return
	}

	resp := s.GetRoutesInventory()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) adminOnlyMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.isInternalStaff(r) {
			userID := getUserID(r)
			clientIP := getClientIP(r)
			s.logSecurityEvent(
				"unauthorized_access",
				userID,
				clientIP,
				fmt.Sprintf("Tentativa de acesso não autorizado à rota restrita: %s", r.URL.Path),
				"CRITICAL",
			)
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":   "Acesso Negado (403)",
				"message": "Apenas contas administrativas ou autenticadas via SSO Corporativo podem acessar este recurso.",
			})
			return
		}
		next(w, r)
	}
}

// approvePayment é substituível em testes para tornar o resultado do pagamento determinístico.
var approvePayment = processFakePayment

func processFakePayment(total float64) bool {
	r := rand.New(rand.NewSource(time.Now().UnixNano()))
	return r.Float32() < 0.80
}

// POST /login (Valida username + password)
func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req LoginRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	username := strings.ToLower(strings.TrimSpace(req.Username))
	password := strings.TrimSpace(req.Password)

	if username == "" || password == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Usuário e senha são obrigatórios"})
		return
	}

	// Isca (v3): a conta plantada não existe; qualquer tentativa abre caso e recebe a mesma resposta de erro.
	if s.isHoneyAccount(username) {
		_ = checkPassword(dummyBcryptHash, password)
		s.honeytokenHit(iscaConta, r, "login")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Usuário ou senha incorretos."})
		return
	}

	var user UserProfile
	var dbPass, tempExpires string
	var mustChange int
	err := s.db.QueryRow("SELECT id, password, name, email, role, must_change_password, temp_password_expires_at FROM users WHERE id = ?", username).
		Scan(&user.ID, &dbPass, &user.Name, &user.Email, &user.Role, &mustChange, &tempExpires)

	if err == sql.ErrNoRows {
		_ = checkPassword(dummyBcryptHash, password) // custo parecido com o de conta existente
	}
	expiredTemp := err == nil && mustChange == 1 && storeauth.TempExpired(tempExpires, storeNow())
	if err == sql.ErrNoRows || (err == nil && (!checkPassword(dbPass, password) || expiredTemp)) {
		clientIP := getClientIP(r)
		var recentFails int
		_ = s.db.QueryRow("SELECT COUNT(*) FROM security_events WHERE event_type = 'login_failed' AND (user_id = ? OR ip_address = ?) AND created_at >= datetime('now', '-10 minutes')", username, clientIP).Scan(&recentFails)

		severity := "WARNING"
		details := fmt.Sprintf("Tentativa de login com credenciais inválidas para '%s'", username)
		if recentFails >= 2 {
			severity = "CRITICAL"
			details = fmt.Sprintf("Alerta de Força Bruta: %d falhas consecutivas para usuário '%s'", recentFails+1, username)
		}
		if r.Header.Get("X-Lab-Simulation") == "1" {
			details = "Simulação: " + details
		}
		s.logSecurityEvent("login_failed", username, clientIP, details, severity)

		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "Usuário ou senha incorretos.",
		})
		return
	} else if err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}

	// Bloqueio rigoroso: contas com privilégio administrativo NÃO podem criar sessão pelo formulário da loja.
	// Para mitigar enumeração de usuários (OWASP Information Disclosure / CWE-204), retornamos exatamente a mesma mensagem genérica 401.
	if user.Role == "admin" {
		clientIP := getClientIP(r)
		s.logSecurityEvent("unauthorized_admin_direct_login", username, clientIP, "Tentativa de login direto em conta administrativa pelo formulário comum", "WARNING")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"error": "Usuário ou senha incorretos.",
		})
		return
	}

	if mustChange == 1 {
		s.issuePasswordChangeChallenge(w, r, username, tempExpires)
		return
	}

	s.logSecurityEvent("login_success", username, getClientIP(r), "Autenticação bem-sucedida", "INFO")

	http.SetCookie(w, sessionCookie(r, storeSessions.issue(username), int(sessionTTL.Seconds())))

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Login realizado com sucesso",
		"user":    user,
	})
}

// POST /register
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req RegisterRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	req.Username = strings.ToLower(strings.TrimSpace(req.Username))
	req.Password = strings.TrimSpace(req.Password)

	if req.Username == "" || req.Password == "" || req.Name == "" || req.Email == "" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Usuário, senha, nome e e-mail são obrigatórios"})
		return
	}

	if req.Username == "admin" {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Nome de usuário reservado"})
		return
	}

	hashedPass, err := hashPassword(req.Password)
	if err != nil {
		http.Error(w, "Erro ao processar senha", http.StatusInternalServerError)
		return
	}

	_, err = s.db.Exec(`
		INSERT INTO users (id, password, name, email, phone, role, address_street, address_number, address_city, address_zip)
		VALUES (?, ?, ?, ?, ?, 'customer', ?, ?, ?, ?)`,
		req.Username, hashedPass, req.Name, req.Email, req.Phone,
		req.AddressStreet, req.AddressNumber, req.AddressCity, req.AddressZip,
	)

	if err != nil {
		w.WriteHeader(http.StatusConflict)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Identificador ou e-mail já cadastrado"})
		return
	}

	http.SetCookie(w, sessionCookie(r, storeSessions.issue(req.Username), int(sessionTTL.Seconds())))

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message": "Conta criada com sucesso",
		"user":    req,
	})
}

// POST /logout
func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("session_user"); err == nil {
		storeSessions.revoke(cookie.Value)
	}
	http.SetCookie(w, sessionCookie(r, "", -1))
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Sessão finalizada"})
}

// GET /auth/me
func (s *Server) handleGetMe(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	if userID == "" {
		http.Error(w, "Não autenticado", http.StatusUnauthorized)
		return
	}

	var u UserProfile
	err := s.db.QueryRow("SELECT id, name, email, phone, role, address_street, address_number, address_city, address_zip FROM users WHERE id = ?", userID).
		Scan(&u.ID, &u.Name, &u.Email, &u.Phone, &u.Role, &u.AddressStreet, &u.AddressNumber, &u.AddressCity, &u.AddressZip)

	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.Error(w, "Usuário não encontrado", http.StatusNotFound)
			return
		}
		s.respondServiceUnavailable(w, r, "falha de infraestrutura ao buscar perfil do usuário", err)
		return
	}

	if u.Role == "admin" && !s.isInternalStaff(r) {
		http.Error(w, "Acesso administrativo requer autenticação via SSO Corporativo (Keycloak)", http.StatusForbidden)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(u)
}

func (s *Server) handleServeIndexPage(w http.ResponseWriter, r *http.Request) {
	setPaymentPageHeaders(w)
	if isCheckoutWatcher(r) { // v3 feature 1: o vigia recebe a mesma página estática, sem sessão
		http.ServeFile(w, r, "./public/index.html")
		return
	}
	userID := getUserID(r)
	if userID == "" {
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}

	var exists int
	var role string
	err := s.db.QueryRow("SELECT 1, role FROM users WHERE id = ?", userID).Scan(&exists, &role)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
			http.Redirect(w, r, "/login.html", http.StatusSeeOther)
			return
		}
		s.respondServiceUnavailable(w, r, "falha de infraestrutura ao carregar index", err)
		return
	}
	if exists == 0 {
		http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}

	if role == "admin" && !s.isInternalStaff(r) {
		http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}

	http.ServeFile(w, r, "./public/index.html")
}

func (s *Server) handleServeProfilePage(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	if userID == "" {
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}

	var exists int
	var role string
	err := s.db.QueryRow("SELECT 1, role FROM users WHERE id = ?", userID).Scan(&exists, &role)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
			http.Redirect(w, r, "/login.html", http.StatusSeeOther)
			return
		}
		s.respondServiceUnavailable(w, r, "falha de infraestrutura ao carregar profile", err)
		return
	}
	if exists == 0 {
		http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}

	if role == "admin" && !s.isInternalStaff(r) {
		http.SetCookie(w, &http.Cookie{Name: "session_user", Value: "", Path: "/", MaxAge: -1})
		http.Redirect(w, r, "/login.html", http.StatusSeeOther)
		return
	}

	http.ServeFile(w, r, "./public/profile.html")
}

func getPublicDashboardURL() string {
	return strings.TrimRight(getEnvOrDefault("PUBLIC_DASHBOARD_URL", getEnvOrDefault("DASHBOARD_PUBLIC_URL", "http://127.0.0.1:8081")), "/")
}

func getPublicShopURL() string {
	return strings.TrimRight(getEnvOrDefault("PUBLIC_SHOP_URL", getEnvOrDefault("SHOP_PUBLIC_URL", "http://127.0.0.1:8080")), "/")
}

func getPublicGrafanaURL() string {
	return strings.TrimRight(getEnvOrDefault("PUBLIC_GRAFANA_URL", "http://127.0.0.1:3000"), "/")
}

func getPublicAuthURL() string {
	return strings.TrimRight(getEnvOrDefault("PUBLIC_AUTH_URL", getEnvOrDefault("KEYCLOAK_PUBLIC_URL", "http://127.0.0.1:8085")), "/")
}

func readPublicFile(relPath string) ([]byte, error) {
	candidates := []string{
		"./public/" + relPath,
		"../../public/" + relPath,
		"public/" + relPath,
	}
	for _, p := range candidates {
		if raw, err := os.ReadFile(p); err == nil {
			return raw, nil
		}
	}
	return nil, os.ErrNotExist
}

func (s *Server) handleServeAdminPage(w http.ResponseWriter, r *http.Request) {
	if !s.isInternalStaff(r) {
		http.Redirect(w, r, "/auth/admin/login?redirect_to=/admin.html", http.StatusSeeOther)
		return
	}
	raw, err := readPublicFile("admin.html")
	if err != nil {
		http.Error(w, "Página indisponível.", http.StatusInternalServerError)
		return
	}
	dashURL := getPublicDashboardURL()
	grafURL := getPublicGrafanaURL()
	raw = bytes.ReplaceAll(raw, []byte(`href="/dashboard.html"`), []byte(`href="`+dashURL+`/dashboard.html"`))
	raw = bytes.ReplaceAll(raw, []byte(`href="http://127.0.0.1:3000"`), []byte(`href="`+grafURL+`"`))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(raw)
}

func (s *Server) handleServeLoginPage(w http.ResponseWriter, r *http.Request) {
	raw, err := readPublicFile("login.html")
	if err != nil {
		http.Error(w, "Página indisponível.", http.StatusInternalServerError)
		return
	}
	dashURL := getPublicDashboardURL()
	raw = bytes.ReplaceAll(raw, []byte(`href="http://localhost:8081/dashboard.html"`), []byte(`href="`+dashURL+`/dashboard.html"`))
	raw = bytes.ReplaceAll(raw, []byte(`href="http://127.0.0.1:8081/dashboard.html"`), []byte(`href="`+dashURL+`/dashboard.html"`))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(raw)
}

func (s *Server) handleGetPublicConfig(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{
		"dashboard_url": getPublicDashboardURL(),
		"shop_url":      getPublicShopURL(),
		"grafana_url":   getPublicGrafanaURL(),
		"auth_url":      getPublicAuthURL(),
	})
}

// brandFile aceita só nomes de logos de fabricantes em PNG, sem barra nem "..".
var brandFile = regexp.MustCompile(`^[a-z0-9-]+\.png$`)

func brandPath(name string) string {
	candidates := []string{
		"./public/brands/" + name,
		"../../public/brands/" + name,
	}
	for _, p := range candidates {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p
		}
	}
	return "./public/brands/" + name
}

func (s *Server) handleBrand(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("file")
	if !brandFile.MatchString(name) {
		http.NotFound(w, r)
		return
	}
	path := brandPath(name)
	if info, err := os.Stat(path); err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=86400")
	http.ServeFile(w, r, path)
}

// GET /auth/admin/login
func (s *Server) handleAdminSSOLogin(w http.ResponseWriter, r *http.Request) {
	target := r.URL.Query().Get("redirect_to")
	if !isSafeRedirectURI(target) {
		target = "/admin.html"
	}

	stateBytes := make([]byte, 16)
	if _, err := cryptorand.Read(stateBytes); err != nil {
		http.Error(w, "Falha ao iniciar autenticação segura", http.StatusInternalServerError)
		return
	}
	state := hex.EncodeToString(stateBytes)
	verifierBytes := make([]byte, 32)
	if _, err := cryptorand.Read(verifierBytes); err != nil {
		http.Error(w, "Falha ao iniciar autenticação segura", http.StatusInternalServerError)
		return
	}
	codeVerifier := base64.RawURLEncoding.EncodeToString(verifierBytes)
	challengeBytes := sha256.Sum256([]byte(codeVerifier))
	codeChallenge := base64.RawURLEncoding.EncodeToString(challengeBytes[:])
	s.saveAdminOAuthAttempt(state, adminOAuthAttempt{
		Target:       target,
		CodeVerifier: codeVerifier,
		Fingerprint:  adminOAuthFingerprint(r),
		ExpiresAt:    time.Now().Add(5 * time.Minute),
	})

	authURL := s.keycloak.BuildAuthURLWithPKCE(state, codeChallenge)
	http.Redirect(w, r, authURL, http.StatusSeeOther)
}

// GET /auth/admin/callback
func (s *Server) handleAdminSSOCallback(w http.ResponseWriter, r *http.Request) {
	code := r.URL.Query().Get("code")
	state := r.URL.Query().Get("state")

	if code == "" || state == "" {
		http.Error(w, "Requisição de autenticação SSO inválida (code ou state ausente)", http.StatusBadRequest)
		return
	}

	attempt, ok := s.consumeAdminOAuthAttempt(state, r)
	if !ok {
		http.Error(w, "Estado de autenticação ausente ou expirado", http.StatusForbidden)
		return
	}
	target := attempt.Target
	if !isSafeRedirectURI(target) {
		target = "/admin.html"
	}

	tokResp, err := s.keycloak.ExchangeCodeWithPKCE(r.Context(), code, attempt.CodeVerifier)
	if err != nil {
		log.Printf("Erro na troca de código OIDC: %v", err)
		s.logSecurityEvent("sso_exchange_failed", "", getClientIP(r), fmt.Sprintf("Erro na troca de código Keycloak: %v", err), "WARNING")
		http.Error(w, "Falha ao autenticar com o Keycloak: "+err.Error(), http.StatusBadGateway)
		return
	}

	claims, err := s.keycloak.ValidateToken(tokResp.AccessToken)
	if err != nil {
		log.Printf("Erro na validação do token Keycloak: %v", err)
		http.Error(w, "Token retornado pelo Keycloak é inválido: "+err.Error(), http.StatusUnauthorized)
		return
	}

	if !claims.HasRole("admin") {
		// Se o usuário possui role de analista ou auditor, redireciona para o Dashboard independente onde possui permissão
		if claims.HasRole("analyst") || claims.HasRole("auditor") {
			dashboardURL := getPublicDashboardURL()
			http.Redirect(w, r, dashboardURL+"/dashboard.html", http.StatusSeeOther)
			return
		}

		s.logSecurityEvent(
			"unauthorized_sso_login",
			claims.PreferredUsername,
			getClientIP(r),
			"Tentativa de login via SSO com perfil sem permissões administrativas",
			"WARNING",
		)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		dashboardURL := getPublicDashboardURL()
		fmt.Fprintf(w, `<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <title>Acesso Negado — MercadoGO</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; }
    .card { background: #fff; border-radius: 8px; padding: 32px; max-width: 480px; box-shadow: 0 4px 6px -1px rgba(0,0,0,.1); text-align: center; }
    h2 { color: #dc2626; margin-top: 0; }
    p { color: #475569; font-size: 14px; line-height: 1.6; }
    .actions { margin-top: 24px; display: flex; flex-direction: column; gap: 10px; }
    .btn { display: inline-block; padding: 10px 16px; border-radius: 6px; font-size: 13px; font-weight: 600; text-decoration: none; text-align: center; }
    .btn-primary { background: #3483fa; color: #fff; }
    .btn-secondary { background: #0f172a; color: #fff; }
    .btn-outline { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }
  </style>
</head>
<body>
  <div class="card">
    <h2>Acesso Negado</h2>
    <p>O usuário <strong>%s</strong> está autenticado no Keycloak, mas não possui a role <code>admin</code> necessária para acessar o Backoffice da Loja.</p>
    <div class="actions">
      <a href="%s/dashboard.html" class="btn btn-secondary">Acessar o Dashboard Executivo</a>
      <a href="/auth/admin/logout" class="btn btn-primary">Trocar de Conta / Sair do Keycloak</a>
      <a href="/login.html" class="btn btn-outline">Voltar para a Loja</a>
    </div>
  </div>
</body>
</html>`, html.EscapeString(claims.PreferredUsername), html.EscapeString(dashboardURL))
		return
	}

	maxAge := tokResp.ExpiresIn
	if maxAge <= 0 {
		maxAge = 3600
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "admin_token",
		Value:    tokResp.AccessToken,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isSecureRequest(r),
		MaxAge:   maxAge,
	})
	http.SetCookie(w, sessionCookie(r, storeSessions.issue(claims.PreferredUsername), maxAge))

	_, _ = s.db.Exec(`
		INSERT INTO users (id, password, name, email, role)
		VALUES (?, 'sso-keycloak-managed', ?, ?, 'admin')
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, email=excluded.email, role=excluded.role`,
		claims.PreferredUsername, claims.Name, claims.Email,
	)

	s.logSecurityEvent("login_success_sso", claims.PreferredUsername, getClientIP(r), "Autenticação SSO corporativa via Keycloak bem-sucedida", "INFO")

	http.Redirect(w, r, target, http.StatusSeeOther)
}

// GET /auth/admin/logout
func (s *Server) handleAdminSSOLogout(w http.ResponseWriter, r *http.Request) {
	if cookie, err := r.Cookie("session_user"); err == nil {
		storeSessions.revoke(cookie.Value)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "admin_token",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   isSecureRequest(r),
	})
	http.SetCookie(w, &http.Cookie{
		Name:     "session_user",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		Secure:   isSecureRequest(r),
	})

	postLogout := os.Getenv("PUBLIC_SHOP_URL")
	if postLogout == "" {
		postLogout = os.Getenv("SHOP_PUBLIC_URL")
	}
	if postLogout == "" {
		proto := "http"
		if isSecureRequest(r) {
			proto = "https"
		}
		host := r.Host
		if fwdHost := r.Header.Get("X-Forwarded-Host"); fwdHost != "" {
			host = fwdHost
		}
		postLogout = fmt.Sprintf("%s://%s/login.html", proto, host)
	} else {
		postLogout = strings.TrimRight(postLogout, "/") + "/login.html"
	}

	logoutURL := s.keycloak.BuildLogoutURL(postLogout)
	http.Redirect(w, r, logoutURL, http.StatusSeeOther)
}

func (s *Server) handleGetProfile(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)

	var u UserProfile
	query := "SELECT id, name, email, phone, role, address_street, address_number, address_city, address_zip FROM users WHERE id = ?"
	err := s.db.QueryRow(query, userID).Scan(
		&u.ID, &u.Name, &u.Email, &u.Phone, &u.Role,
		&u.AddressStreet, &u.AddressNumber, &u.AddressCity, &u.AddressZip,
	)

	if err != nil {
		http.Error(w, "Perfil não encontrado", http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(u)
}

func (s *Server) handleUpdateProfile(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)

	var req UserProfile
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	// v3 feature 2: guarda quais dados de contato mudaram (só o nome do campo) para a cadeia de conta invadida.
	var old UserProfile
	_ = s.db.QueryRow("SELECT COALESCE(email,''), COALESCE(phone,''), COALESCE(address_street,''), COALESCE(address_number,''), COALESCE(address_city,''), COALESCE(address_zip,'') FROM users WHERE id = ?", userID).
		Scan(&old.Email, &old.Phone, &old.AddressStreet, &old.AddressNumber, &old.AddressCity, &old.AddressZip)

	query := `
	UPDATE users SET
		name = ?, email = ?, phone = ?, address_street = ?, address_number = ?, address_city = ?, address_zip = ?
	WHERE id = ?`

	_, err := s.db.Exec(query, req.Name, req.Email, req.Phone, req.AddressStreet, req.AddressNumber, req.AddressCity, req.AddressZip, userID)
	if err != nil {
		http.Error(w, "Erro ao salvar perfil no banco", http.StatusInternalServerError)
		return
	}
	var changed []string
	if !strings.EqualFold(strings.TrimSpace(old.Email), strings.TrimSpace(req.Email)) {
		changed = append(changed, "e-mail")
	}
	if strings.TrimSpace(old.Phone) != strings.TrimSpace(req.Phone) {
		changed = append(changed, "telefone")
	}
	if strings.TrimSpace(old.AddressStreet) != strings.TrimSpace(req.AddressStreet) || strings.TrimSpace(old.AddressNumber) != strings.TrimSpace(req.AddressNumber) ||
		strings.TrimSpace(old.AddressCity) != strings.TrimSpace(req.AddressCity) || strings.TrimSpace(old.AddressZip) != strings.TrimSpace(req.AddressZip) {
		changed = append(changed, "endereço")
	}
	s.recordProfileChange(r, userID, changed)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"message": "Perfil atualizado com sucesso!"})
}

func (s *Server) handleGetProducts(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query("SELECT id, name, price, category, stock FROM products ORDER BY id DESC")
	if err != nil {
		http.Error(w, "Erro ao buscar produtos", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var products []Product
	for rows.Next() {
		var p Product
		if err := rows.Scan(&p.ID, &p.Name, &p.Price, &p.Category, &p.Stock); err != nil {
			http.Error(w, "Erro ao ler produto", http.StatusInternalServerError)
			return
		}
		products = append(products, p)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(products)
}

func (s *Server) handleCreateProduct(w http.ResponseWriter, r *http.Request) {
	var req CreateProductRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || req.Price <= 0 || req.Stock < 0 || req.Stock > maxStockUnits {
		http.Error(w, fmt.Sprintf("Produto inválido: nome obrigatório, preço > 0 e estoque entre 0 e %d", maxStockUnits), http.StatusBadRequest)
		return
	}

	res, err := s.db.Exec(
		"INSERT INTO products (name, price, category, stock) VALUES (?, ?, ?, ?)",
		req.Name, req.Price, req.Category, req.Stock,
	)
	if err != nil {
		http.Error(w, "Erro ao cadastrar produto", http.StatusInternalServerError)
		return
	}

	id, _ := res.LastInsertId()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(Product{
		ID:       int(id),
		Name:     req.Name,
		Price:    req.Price,
		Category: req.Category,
		Stock:    req.Stock,
	})
}

func (s *Server) handleUpdateStock(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	prodID, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "ID inválido", http.StatusBadRequest)
		return
	}

	var req UpdateStockRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	if req.Stock == nil || *req.Stock < 0 || *req.Stock > maxStockUnits {
		http.Error(w, fmt.Sprintf("Informe 'stock' entre 0 e %d", maxStockUnits), http.StatusBadRequest)
		return
	}
	newStock := *req.Stock

	// Leitura do saldo anterior e gravação na mesma transação: o "de X para Y" da auditoria
	// reflete o saldo realmente substituído (F1-BUG-05).
	tx, err := s.db.Begin()
	if err != nil {
		http.Error(w, "Erro ao atualizar estoque", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()
	var oldStock int
	var prodName string
	if err := tx.QueryRow("SELECT stock, name FROM products WHERE id = ?", prodID).Scan(&oldStock, &prodName); err != nil {
		http.Error(w, "Produto não encontrado", http.StatusNotFound)
		return
	}
	if _, err := tx.Exec("UPDATE products SET stock = ? WHERE id = ?", newStock, prodID); err != nil {
		http.Error(w, "Erro ao atualizar estoque", http.StatusInternalServerError)
		return
	}
	if err := tx.Commit(); err != nil {
		http.Error(w, "Erro ao atualizar estoque", http.StatusInternalServerError)
		return
	}

	userID := getUserID(r)
	if userID == "" {
		userID = "admin"
	}
	s.logSecurityEvent("stock_audit", userID, getClientIP(r),
		fmt.Sprintf("Auditoria de estoque: produto #%d (%s) alterado de %d para %d por %s", prodID, prodName, oldStock, newStock, userID),
		"INFO",
	)

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"message": "Estoque atualizado", "id": prodID, "old_stock": oldStock, "new_stock": newStock})
}

func (s *Server) handleAddToCart(w http.ResponseWriter, r *http.Request) {
	var req AddToCartRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	var p Product
	err := s.db.QueryRow("SELECT id, name, price, category, stock FROM products WHERE id = ?", req.ProductID).
		Scan(&p.ID, &p.Name, &p.Price, &p.Category, &p.Stock)

	if err == sql.ErrNoRows {
		http.Error(w, "Produto não encontrado", http.StatusNotFound)
		return
	} else if err != nil {
		http.Error(w, "Erro no banco", http.StatusInternalServerError)
		return
	}

	userID := getUserID(r)

	s.mu.Lock()
	defer s.mu.Unlock()

	countInCart := 0
	for _, item := range s.userCarts[userID] {
		if item.ID == p.ID {
			countInCart++
		}
	}

	if countInCart >= p.Stock {
		s.recordCheckoutRejection("stock_limit", "stock_limit")
		http.Error(w, "Estoque máximo atingido no carrinho", http.StatusBadRequest)
		return
	}

	if len(s.userCarts[userID]) == 0 {
		s.userCartStartedAt[userID] = time.Now().UTC()
		s.totalCartsStarted++
	}
	s.userCarts[userID] = append(s.userCarts[userID], p)
	currentCart := s.userCarts[userID]

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"message": "Produto adicionado", "cart": currentCart})
}

func (s *Server) handleGetCart(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)

	s.mu.RLock()
	userItems := s.userCarts[userID]
	s.mu.RUnlock()

	var total float64
	for _, item := range userItems {
		total += item.Price
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"user_id": userID,
		"count":   len(userItems),
		"total":   total,
		"items":   userItems,
	})
}

func (s *Server) handleGetCoupons(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.Query("SELECT id, code, discount_type, discount_value, active FROM coupons ORDER BY id DESC")
	if err != nil {
		http.Error(w, "Erro ao buscar cupons", http.StatusInternalServerError)
		return
	}
	defer rows.Close()

	var coupons []Coupon
	for rows.Next() {
		var c Coupon
		var activeInt int
		if err := rows.Scan(&c.ID, &c.Code, &c.DiscountType, &c.DiscountValue, &activeInt); err != nil {
			http.Error(w, "Erro ao processar cupom", http.StatusInternalServerError)
			return
		}
		c.Active = activeInt == 1
		coupons = append(coupons, c)
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(coupons)
}

func (s *Server) handleCreateCoupon(w http.ResponseWriter, r *http.Request) {
	var req CreateCouponRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	req.Code = strings.ToUpper(strings.TrimSpace(req.Code))
	res, err := s.db.Exec("INSERT INTO coupons (code, discount_type, discount_value, active) VALUES (?, ?, ?, 1)", req.Code, req.DiscountType, req.DiscountValue)
	if err != nil {
		http.Error(w, "Cupom já existe", http.StatusConflict)
		return
	}

	id, _ := res.LastInsertId()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(Coupon{ID: int(id), Code: req.Code, DiscountType: req.DiscountType, DiscountValue: req.DiscountValue, Active: true})
}

func (s *Server) handleToggleCoupon(w http.ResponseWriter, r *http.Request) {
	idStr := r.PathValue("id")
	couponID, err := strconv.Atoi(idStr)
	if err != nil {
		http.Error(w, "ID inválido", http.StatusBadRequest)
		return
	}

	_, err = s.db.Exec("UPDATE coupons SET active = CASE WHEN active = 1 THEN 0 ELSE 1 END WHERE id = ?", couponID)
	if err != nil {
		http.Error(w, "Erro ao alterar cupom", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Status atualizado"})
}

func (s *Server) handleApplyCoupon(w http.ResponseWriter, r *http.Request) {
	var req ApplyCouponRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "JSON inválido", http.StatusBadRequest)
		return
	}

	code := strings.ToUpper(strings.TrimSpace(req.Code))
	if s.isHoneyCoupon(code) {
		s.honeytokenHit(iscaCupom, r, "cupom")
		http.Error(w, "Cupom inválido", http.StatusNotFound)
		return
	}

	var c Coupon
	var activeInt int
	err := s.db.QueryRow("SELECT id, code, discount_type, discount_value, active FROM coupons WHERE UPPER(code) = ?", code).
		Scan(&c.ID, &c.Code, &c.DiscountType, &c.DiscountValue, &activeInt)

	if err == sql.ErrNoRows || activeInt == 0 {
		details := fmt.Sprintf("Tentativa de aplicar cupom inválido ou inativo: '%s'", code)
		if r.Header.Get("X-Lab-Simulation") == "1" {
			details = "Simulação: " + details
		}
		s.logSecurityEvent("coupon_invalid", getUserID(r), getClientIP(r), details, "WARNING")
		http.Error(w, "Cupom inválido", http.StatusNotFound)
		return
	}

	c.Active = (activeInt == 1)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(c)
}

func (s *Server) handleCheckout(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)

	// Um checkout por usuário por vez: duplo clique/retry não pode consumir o mesmo carrinho
	// duas vezes (F1-BUG-02). O carrinho só é limpo após o commit.
	if _, busy := checkoutInflight.LoadOrStore(userID, struct{}{}); busy {
		http.Error(w, "Já existe um checkout em andamento para este carrinho", http.StatusConflict)
		return
	}
	defer checkoutInflight.Delete(userID)

	var req CheckoutRequest
	_ = json.NewDecoder(r.Body).Decode(&req)
	now := time.Now()
	method, card, payErr := resolvePayment(req.Payment, now)
	if payErr != "" {
		s.recordCheckoutRejection("checkout_rejected", "invalid_payment")
		http.Error(w, payErr, http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	cartItems, exists := s.userCarts[userID]
	if !exists || len(cartItems) == 0 {
		s.mu.Unlock()
		s.recordCheckoutRejection("checkout_rejected", "empty_cart")
		http.Error(w, "Carrinho vazio", http.StatusBadRequest)
		return
	}
	s.mu.Unlock()

	itemCounts := make(map[int]int)
	var subtotal float64
	for _, item := range cartItems {
		itemCounts[item.ID]++
		subtotal += item.Price
	}

	for prodID, requiredQty := range itemCounts {
		var availableStock int
		var prodName string
		err := s.db.QueryRow("SELECT name, stock FROM products WHERE id = ?", prodID).Scan(&prodName, &availableStock)
		if err != nil || availableStock < requiredQty {
			checkoutOutOfStock.Add(1)
			s.recordCheckoutRejection("checkout_rejected", "stock_unavailable")
			http.Error(w, "Estoque insuficiente para: "+prodName, http.StatusConflict)
			return
		}
	}

	var discount float64
	appliedCouponCode := ""
	if req.CouponCode != "" {
		code := strings.ToUpper(strings.TrimSpace(req.CouponCode))
		if s.isHoneyCoupon(code) {
			s.honeytokenHit(iscaCupom, r, "checkout")
		}
		var c Coupon
		var activeInt int
		err := s.db.QueryRow("SELECT id, code, discount_type, discount_value, active FROM coupons WHERE UPPER(code) = ?", code).
			Scan(&c.ID, &c.Code, &c.DiscountType, &c.DiscountValue, &activeInt)

		if err == nil && activeInt == 1 {
			appliedCouponCode = c.Code
			if c.DiscountType == "percentage" {
				discount = subtotal * (c.DiscountValue / 100.0)
			} else if c.DiscountType == "fixed" {
				discount = c.DiscountValue
			}
			if discount > subtotal {
				discount = subtotal
			}
		}
	}

	total := subtotal - discount
	source := "live"
	if r.Header.Get("X-Lab-Simulation") == "1" {
		source = "simulation"
	}
	// Antifraude antes do emissor: um pagamento bloqueado nem chega a ser autorizado.
	fraud := FraudDecision{Decision: "approve", Hits: []FraudRuleHit{}}
	result, code := ResultApproved, "approved"
	switch method {
	case PaymentLegacy:
		if !approvePayment(total) {
			result, code = ResultDeclined, "generic_decline"
		}
	default:
		fraud = evaluateFraud(s.loadFraudSignals(userID, card, method, total, now))
		switch {
		case fraud.Decision == "block":
			result, code = ResultFraudBlocked, "fraud_suspected"
		case method == PaymentCard:
			result, code = labAcquirer(card.pan)
		}
	}
	paymentApproved := result == ResultApproved
	status := orderStatusFor(result)

	tx, err := s.db.Begin()
	if err != nil {
		http.Error(w, "Erro ao iniciar transação", http.StatusInternalServerError)
		return
	}
	defer tx.Rollback()

	res, err := tx.Exec(
		"INSERT INTO orders (user_id, subtotal, discount, total, coupon_applied, status, source, payment_method, payment_code, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
		userID, subtotal, discount, total, appliedCouponCode, status, source, method, code, now.Format("2006-01-02 15:04:05"),
	)
	if err != nil {
		http.Error(w, "Erro ao criar pedido", http.StatusInternalServerError)
		return
	}

	orderID64, _ := res.LastInsertId()
	orderID := int(orderID64)

	var recordedItems []OrderItem
	for _, item := range cartItems {
		_, err := tx.Exec(
			"INSERT INTO order_items (order_id, product_id, product_name, unit_price) VALUES (?, ?, ?, ?)",
			orderID, item.ID, item.Name, item.Price,
		)
		if err != nil {
			http.Error(w, "Erro ao salvar itens", http.StatusInternalServerError)
			return
		}
		recordedItems = append(recordedItems, OrderItem{OrderID: orderID, ProductID: item.ID, ProductName: item.Name, UnitPrice: item.Price})
	}

	if paymentApproved {
		for prodID, qty := range itemCounts {
			res, err := tx.Exec("UPDATE products SET stock = stock - ? WHERE id = ? AND stock >= ?", qty, prodID, qty)
			if err != nil {
				http.Error(w, "Erro ao debitar estoque", http.StatusInternalServerError)
				return
			}
			// A checagem de estoque acima roda fora da transação; outra compra pode ter levado a
			// última unidade nesse intervalo. Sem linha debitada, o pedido inteiro é desfeito (defer Rollback).
			if rows, _ := res.RowsAffected(); rows != 1 {
				recordStockConflict(prodID)
				s.recordCheckoutRejection("checkout_rejected", "stock_unavailable")
				s.logSecurityEvent("stock_conflict", userID, getClientIP(r), fmt.Sprintf("Overselling evitado: estoque insuficiente no débito do produto #%d", prodID), "WARNING")
				http.Error(w, "Estoque insuficiente para: "+productNameFor(cartItems, prodID), http.StatusConflict)
				return
			}
		}
	}

	if err := tx.Commit(); err != nil {
		http.Error(w, "Erro ao comitar pedido", http.StatusInternalServerError)
		return
	}
	if method != PaymentLegacy {
		s.recordPaymentAttempt(orderID, userID, method, card, total, result, code, fraud, source, now)
	}
	// v3 feature 2: o pedido fecha uma cadeia de conta invadida? (nunca derruba o checkout)
	if source == "live" {
		s.checkFraudChain(userID, getClientIP(r), orderID, total, status, fraud.Decision, now)
	}
	cardRef := ""
	if card != nil {
		cardRef = fmt.Sprintf(" (%s final %s)", card.Brand, card.Last4) // nunca o número completo
	}
	switch {
	case result == ResultFraudBlocked:
		severity, event := "WARNING", "fraud_blocked"
		for _, h := range fraud.Hits {
			if h.Rule == "card_testing" {
				severity, event = "CRITICAL", "card_testing"
			}
		}
		s.logSecurityEvent(event, userID, getClientIP(r), fmt.Sprintf("Antifraude bloqueou o pedido #%d de R$ %.2f%s · score %d · regras: %s", orderID, total, cardRef, fraud.Score, ruleNames(fraud.Hits)), severity)
	case fraud.Decision == "review":
		s.logSecurityEvent("fraud_review", userID, getClientIP(r), fmt.Sprintf("Antifraude marcou o pedido #%d para revisão%s · score %d · regras: %s", orderID, cardRef, fraud.Score, ruleNames(fraud.Hits)), "WARNING")
	case result == ResultError:
		s.logSecurityEvent("payment_error", userID, getClientIP(r), fmt.Sprintf("Falha técnica no processamento do pedido #%d%s", orderID, cardRef), "WARNING")
	}

	if paymentApproved {
		s.logSecurityEvent("checkout_completed", userID, getClientIP(r), fmt.Sprintf("Pedido #%d aprovado com sucesso no valor de R$ %.2f", orderID, total), "INFO")
		s.mu.Lock()
		s.totalCartsConverted++
		if started, ok := s.userCartStartedAt[userID]; ok {
			s.recordYoungConversionLocked(started, time.Now().UTC())
		}
		delete(s.userCarts, userID)
		delete(s.userCartStartedAt, userID)
		s.mu.Unlock()

		payment := map[string]any{"method": method}
		if card != nil {
			payment["brand"], payment["last4"] = card.Brand, card.Last4
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"message":        "Checkout aprovado!",
			"order_id":       orderID,
			"status":         "completed",
			"subtotal":       subtotal,
			"discount":       discount,
			"total":          total,
			"coupon_applied": appliedCouponCode,
			"items":          recordedItems,
			"payment":        payment,
		})
		return
	}
	if result == ResultDeclined {
		s.logSecurityEvent("payment_failed", userID, getClientIP(r), fmt.Sprintf("Risco de Pagamento: Transação recusada para o pedido #%d no valor de R$ %.2f%s · motivo %s", orderID, total, cardRef, code), "WARNING")
	}
	httpStatus := http.StatusPaymentRequired
	if result == ResultError {
		httpStatus = http.StatusBadGateway
	}
	message := declineMessages[code]
	if message == "" {
		message = "Pagamento recusado."
	}
	// O código exato da recusa fica no registro interno; o cliente vê só a categoria segura.
	publicCode := code
	if code == "stolen_card" || code == "insufficient_funds" {
		publicCode = "card_declined"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(httpStatus)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"message":  message,
		"order_id": orderID,
		"status":   status,
		"code":     publicCode,
		"total":    total,
	})
}

func (s *Server) handleGetOrders(w http.ResponseWriter, r *http.Request) {
	userID := getUserID(r)
	s.fetchOrdersResponse(w, "WHERE user_id = ? ORDER BY id DESC", userID)
}

func (s *Server) handleAdminGetOrders(w http.ResponseWriter, r *http.Request) {
	s.fetchOrdersResponse(w, "ORDER BY id DESC")
}

func parseSQLiteTime(value string) time.Time {
	value = strings.Split(value, " m=")[0]
	for _, layout := range []string{
		"2006-01-02 15:04:05.999999999 -0700 MST",
		"2006-01-02 15:04:05.999999999 -0700",
		"2006-01-02 15:04:05.999999999-07:00",
		"2006-01-02 15:04:05",
		time.RFC3339Nano,
	} {
		if parsed, err := time.Parse(layout, value); err == nil {
			return parsed
		}
	}
	return time.Time{}
}

func (s *Server) fetchOrdersResponse(w http.ResponseWriter, querySuffix string, args ...any) {
	query := "SELECT id, user_id, subtotal, discount, total, coupon_applied, status, source, created_at FROM orders " + querySuffix
	rows, err := s.db.Query(query, args...)
	if err != nil {
		http.Error(w, "Erro ao buscar pedidos", http.StatusInternalServerError)
		return
	}

	var orders []Order
	for rows.Next() {
		var o Order
		var createdAtStr string
		if err := rows.Scan(&o.ID, &o.UserID, &o.Subtotal, &o.Discount, &o.Total, &o.CouponApplied, &o.Status, &o.Source, &createdAtStr); err != nil {
			rows.Close()
			http.Error(w, "Erro ao processar pedidos", http.StatusInternalServerError)
			return
		}
		o.CreatedAt = parseSQLiteTime(createdAtStr)

		orders = append(orders, o)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		http.Error(w, "Erro ao buscar pedidos", http.StatusInternalServerError)
		return
	}
	rows.Close()
	for i := range orders {
		itemRows, err := s.db.Query("SELECT id, order_id, product_id, product_name, unit_price FROM order_items WHERE order_id = ?", orders[i].ID)
		if err != nil {
			http.Error(w, "Erro ao buscar itens do pedido", http.StatusInternalServerError)
			return
		}
		for itemRows.Next() {
			var item OrderItem
			if err := itemRows.Scan(&item.ID, &item.OrderID, &item.ProductID, &item.ProductName, &item.UnitPrice); err != nil {
				itemRows.Close()
				http.Error(w, "Erro ao ler item do pedido", http.StatusInternalServerError)
				return
			}
			orders[i].Items = append(orders[i].Items, item)
		}
		if err := itemRows.Err(); err != nil {
			itemRows.Close()
			http.Error(w, "Erro ao buscar itens do pedido", http.StatusInternalServerError)
			return
		}
		itemRows.Close()
	}

	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(orders)
}

type statusResponseWriter struct {
	http.ResponseWriter
	statusCode int
}

func (w *statusResponseWriter) WriteHeader(code int) {
	w.statusCode = code
	w.ResponseWriter.WriteHeader(code)
}

func (s *Server) telemetryMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		wrapped := &statusResponseWriter{ResponseWriter: w, statusCode: http.StatusOK}
		next.ServeHTTP(wrapped, r)
		duration := time.Since(start)

		path := r.URL.Path
		if path != "/metrics" && path != "/health" {
			s.telemetry.observeOrigin(r.Method, path, wrapped.statusCode, duration, r.UserAgent(), trafficOrigin(r))
		}
		// Ignora assets estáticos para não poluir o banco de métricas
		if !strings.HasSuffix(path, ".css") && !strings.HasSuffix(path, ".js") && !strings.HasSuffix(path, ".png") && !strings.HasSuffix(path, ".ico") {
			clientIP := getClientIP(r)
			durationMs := float64(duration.Microseconds()) / 1000.0
			go func(route, method string, code int, ms float64, ip string, t time.Time) {
				_, _ = s.db.Exec(
					"INSERT INTO http_metrics (route, method, status_code, duration_ms, ip_address, created_at) VALUES (?, ?, ?, ?, ?, ?)",
					route, method, code, ms, ip, t.Format("2006-01-02 15:04:05"),
				)
			}(path, r.Method, wrapped.statusCode, durationMs, clientIP, start)
		}
		log.Printf("[%s] %s | %d | %s | %v", r.Method, path, wrapped.statusCode, getClientIP(r), duration)
	})
}

func (s *Server) handleServeDashboardPage(w http.ResponseWriter, r *http.Request) {
	dashboardURL := getPublicDashboardURL()
	http.Redirect(w, r, dashboardURL+"/dashboard.html", http.StatusSeeOther)
}

// storeTodayStart devolve a meia-noite de São Paulo do dia de now, no fuso de now (o mesmo em que a janela é
// formatada). Só muda o cálculo da janela "Hoje"; o created_at gravado não é tocado.
func storeTodayStart(now time.Time) time.Time {
	return brtDayStart(now, brtLocation()).In(now.Location())
}

func (s *Server) handleGetAdminMetrics(w http.ResponseWriter, r *http.Request) {
	pt := newPhaseTimer()
	// PERF-LOJA: scope=risk (só pela rota interna) pula o que o relatório de cenários do painel não lê:
	// categorias, produtos mais vendidos, indicadores de checkout, feed e indicadores de segurança.
	// O que fica de fora sai como null, nunca zero.
	riskOnly := r.URL.Query().Get("scope") == "risk" && r.Context().Value(internalMetricsCtxKey{}) != nil
	period := r.URL.Query().Get("period")
	if period == "" {
		period = "all"
	}

	now := time.Now()
	var startTime time.Time
	hasStart := false

	switch period {
	case "today":
		startTime = storeTodayStart(now)
		hasStart = true
	case "7days":
		// Mesma janela dos indicadores (buildCheckoutIndicators): dia civil BRT, de hoje−6 às 00:00 BRT.
		startTime = brtDayStart(now, brtLocation()).AddDate(0, 0, -6).In(now.Location())
		hasStart = true
	case "30days":
		startTime = brtDayStart(now, brtLocation()).AddDate(0, 0, -29).In(now.Location())
		hasStart = true
	default:
		hasStart = false
	}

	var startTimeStr string
	if hasStart {
		// created_at é gravado em UTC: o início da janela é comparado em UTC, qualquer que seja o fuso do host.
		startTimeStr = startTime.UTC().Format("2006-01-02 15:04:05")
	}

	// PERF-SEC: scope=security (só pela rota interna) devolve só o que o resumo de segurança do painel lê:
	// contagem de eventos por tipo e indicadores de segurança. Pula pedidos, latência e o resto.
	if r.URL.Query().Get("scope") == "security" && r.Context().Value(internalMetricsCtxKey{}) != nil {
		counts := s.securityEventCounts(hasStart, startTimeStr)
		pt.mark("sec_types")
		indicators := s.securityIndicatorsSince(startTime, hasStart)
		pt.mark("sec_ind")
		w.Header().Set("Server-Timing", pt.header())
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"scope":               "security",
			"period":              period,
			"kri":                 map[string]any{"events_by_type": counts},
			"security_indicators": indicators,
		})
		return
	}

	var kpi KPISummary
	var kri KRISummary
	var periodSamples []orderSample
	var realTotal, realCompleted, periodDiscarded int

	// 1. Consulta de Pedidos (GMV, AOV, Conversão, Descontos)
	queryOrders := "SELECT status, total, discount, source, created_at FROM orders"
	var rows *sql.Rows
	var err error
	if hasStart {
		queryOrders += " WHERE created_at >= ?"
		rows, err = s.db.Query(queryOrders, startTimeStr)
	} else {
		rows, err = s.db.Query(queryOrders)
	}

	if err != nil {
		http.Error(w, "Métricas da loja indisponíveis", http.StatusServiceUnavailable)
		return
	}
	for rows.Next() {
		var status, source, createdStr string
		var total, discount float64
		if err := rows.Scan(&status, &total, &discount, &source, &createdStr); err != nil {
			http.Error(w, "Falha ao ler métricas da loja", http.StatusServiceUnavailable)
			return
		}
		if at := parseSQLiteTime(createdStr); !at.IsZero() {
			periodSamples = append(periodSamples, orderSample{Status: status, Total: total, Real: source == "live", At: at.UTC()})
		} else {
			periodDiscarded++
		}
		kpi.TotalOrders++
		if source != "live" {
			kpi.SimulatedOrders++
		}
		if source == "live" {
			realTotal++
		}
		if status == "completed" {
			kpi.CompletedOrders++
			if source == "live" {
				realCompleted++
				kpi.GMV += total // GMV legado só com pedidos reais; simulados ficam em indicators[*].simulated
			}
			kpi.TotalDiscounts += discount
		} else if status == "failed" {
			kpi.FailedOrders++
			kri.PaymentFailedValue += total
		} else if status == "fraud_blocked" {
			kri.FraudBlockedCount++
			kri.FraudBlockedValue += total
		} else if status == "error" {
			kri.PaymentErrorCount++
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		http.Error(w, "Falha ao concluir a coleta de métricas", http.StatusServiceUnavailable)
		return
	}
	rows.Close()
	pt.mark("orders")
	// A recuperação é uma leitura adicional só de pedidos live. Os agregados
	// legados acima permanecem intactos, inclusive para simulações.
	liveFailed, recovered, err := s.countRecoveredFailedOrders(startTime, hasStart)
	if err != nil {
		http.Error(w, "Falha ao calcular recuperação de pedidos", http.StatusServiceUnavailable)
		return
	}
	kri.FailedRecovered = recovered
	kri.FailedUnrecovered = liveFailed - recovered
	kri.RecoveryWindowMin = int(recoveryWindow / time.Minute)
	if realTotal > 0 {
		kri.PaymentFailureRateNet = float64(kri.FailedUnrecovered) / float64(realTotal) * 100
	}

	if realCompleted > 0 {
		kpi.AverageOrder = ptrF(kpi.GMV / float64(realCompleted))
	}
	if realTotal > 0 {
		kpi.ApprovalRate = ptrF(float64(realCompleted) / float64(realTotal) * 100.0)
	}
	if kpi.TotalOrders > 0 {
		kri.PaymentFailureRate = (float64(kpi.FailedOrders) / float64(kpi.TotalOrders)) * 100.0
		kri.FraudBlockRate = (float64(kri.FraudBlockedCount) / float64(kpi.TotalOrders)) * 100.0
		kri.PaymentErrorRate = (float64(kri.PaymentErrorCount) / float64(kpi.TotalOrders)) * 100.0
	}

	_ = s.db.QueryRow("SELECT COUNT(*) FROM coupons WHERE active = 1").Scan(&kpi.ActiveCoupons)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM users WHERE role = 'customer'").Scan(&kpi.RegisteredUsers)

	pt.mark("recovered")
	if !riskOnly {
		// Top Categorias
		catQuery := `
		SELECT p.category, COALESCE(SUM(oi.unit_price), 0), COUNT(oi.id)
		FROM order_items oi
		JOIN orders o ON oi.order_id = o.id
		JOIN products p ON oi.product_id = p.id
		WHERE o.status = 'completed' AND o.source = 'live'`
		if hasStart {
			catQuery += " AND o.created_at >= ? GROUP BY p.category ORDER BY SUM(oi.unit_price) DESC"
			rows, err = s.db.Query(catQuery, startTimeStr)
		} else {
			catQuery += " GROUP BY p.category ORDER BY SUM(oi.unit_price) DESC"
			rows, err = s.db.Query(catQuery)
		}
		if err == nil {
			for rows.Next() {
				var cs CategorySales
				if err := rows.Scan(&cs.Category, &cs.Total, &cs.Count); err == nil {
					kpi.TopCategories = append(kpi.TopCategories, cs)
				}
			}
			rows.Close()
		}

		pt.mark("categories")
		// Top Produtos
		prodQuery := `
		SELECT p.id, p.name, p.category, p.stock,
		       COALESCE(COUNT(o.id), 0) as sold_qty,
		       COALESCE(SUM(CASE WHEN o.id IS NOT NULL THEN oi.unit_price ELSE 0 END), 0) as revenue
		FROM products p
		LEFT JOIN order_items oi ON p.id = oi.product_id
		LEFT JOIN orders o ON oi.order_id = o.id AND o.status = 'completed' AND o.source = 'live'
	`
		if hasStart {
			prodQuery += " AND o.created_at >= ? GROUP BY p.id ORDER BY sold_qty DESC, revenue DESC LIMIT 5"
			rows, err = s.db.Query(prodQuery, startTimeStr)
		} else {
			prodQuery += " GROUP BY p.id ORDER BY sold_qty DESC, revenue DESC LIMIT 5"
			rows, err = s.db.Query(prodQuery)
		}
		if err == nil {
			for rows.Next() {
				var ps ProductStat
				if err := rows.Scan(&ps.ID, &ps.Name, &ps.Category, &ps.Stock, &ps.SoldQty, &ps.Revenue); err == nil {
					kpi.TopProducts = append(kpi.TopProducts, ps)
				}
			}
			rows.Close()
		}

	}
	pt.mark("top_products")
	// Série diária em dia civil BRT, derivada dos mesmos pedidos (sem buckets fabricados).
	brt := brtLocation()
	daily := buildDaily(periodSamples, brt)
	for _, d := range daily {
		kpi.Timeline = append(kpi.Timeline, TimelinePoint{Date: d.Date, ApprovedTotal: d.RealGMV, ApprovedCount: d.RealCompleted, FailedCount: d.RealFailed})
	}

	var indicators map[string]MetricIndicator
	if !riskOnly {
		// Indicadores de checkout (Fatia KPI-VENDAS): respeita o period (today|7days|30days|all) com comparação ao período anterior.
		// Erro de leitura => indisponível, nunca zero.
		var samplesSince time.Time
		switch period {
		case "today":
			samplesSince = brtDayStart(now, brt).AddDate(0, 0, -2)
		case "7days":
			samplesSince = brtDayStart(now, brt).AddDate(0, 0, -16)
		case "30days":
			samplesSince = brtDayStart(now, brt).AddDate(0, 0, -65)
		case "all":
			samplesSince = time.Time{}
		default:
			samplesSince = brtDayStart(now, brt).AddDate(0, 0, -16)
		}

		indicators = unavailableIndicators(time.Now(), period, brt)
		if iSamples, discarded, ok := s.loadOrderSamples(samplesSince); ok {
			indicators = buildCheckoutIndicators(iSamples, time.Now(), brt, period)
			for k, ind := range indicators {
				ind.DiscardedCount = discarded
				indicators[k] = ind
			}
		}

	}
	pt.mark("checkout_ind")
	// 2. Indicadores de Risco (KRI)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM products WHERE stock = 0").Scan(&kri.OutOfStockCount)
	_ = s.db.QueryRow("SELECT COUNT(*) FROM products WHERE stock > 0 AND stock <= 2").Scan(&kri.LowStockCount)

	critRows, err := s.db.Query("SELECT id, name, price, category, stock FROM products WHERE stock <= 2 ORDER BY stock ASC, id ASC LIMIT 10")
	if err == nil {
		for critRows.Next() {
			var p Product
			if err := critRows.Scan(&p.ID, &p.Name, &p.Price, &p.Category, &p.Stock); err == nil {
				kri.CriticalStockItems = append(kri.CriticalStockItems, p)
			}
		}
		critRows.Close()
	}

	pt.mark("kri_stock")
	// Eventos de Segurança por Tipo
	kri.EventsByType = s.securityEventCounts(hasStart, startTimeStr)
	kri.BruteForceAttempts = kri.EventsByType["login_failed"]
	kri.UnauthorizedAttempts = kri.EventsByType["unauthorized_access"]
	kri.CouponAbuseAttempts = kri.EventsByType["coupon_invalid"]

	pt.mark("sec_types")
	if !riskOnly {
		// Últimos 15 eventos de segurança para o feed de auditoria
		evQuery := "SELECT id, event_type, user_id, ip_address, details, severity, created_at FROM security_events"
		var evRows *sql.Rows
		if hasStart {
			evRows, err = s.db.Query(evQuery+" WHERE created_at >= ? ORDER BY id DESC LIMIT 15", startTimeStr)
		} else {
			evRows, err = s.db.Query(evQuery + " ORDER BY id DESC LIMIT 15")
		}
		if err == nil {
			for evRows.Next() {
				var se SecurityEvent
				var createdStr string
				if err := evRows.Scan(&se.ID, &se.EventType, &se.UserID, &se.IPAddress, &se.Details, &se.Severity, &createdStr); err == nil {
					se.CreatedAt = parseSQLiteTime(createdStr)
					kri.RecentEvents = append(kri.RecentEvents, se)
				}
			}
			evRows.Close()
		}

	}
	pt.mark("sec_feed")
	var secIndicators map[string]SecurityIndicator
	if !riskOnly {
		secIndicators = s.securityIndicatorsSince(startTime, hasStart)

	}
	pt.mark("sec_ind")
	// Telemetria de Infraestrutura (Latência Média & Erros 5xx)
	var totalHttp, count5xx int
	if hasStart {
		_ = s.db.QueryRow("SELECT COALESCE(AVG(duration_ms), 0), COUNT(*), COALESCE(SUM(CASE WHEN status_code >= 500 THEN 1 ELSE 0 END), 0) FROM http_metrics WHERE created_at >= ?", startTimeStr).
			Scan(&kri.AvgLatencyMs, &totalHttp, &count5xx)
	} else {
		// Período "all": totais mantidos por gatilho (setupHTTPMetricsTotals), sem varrer a tabela inteira.
		var sumMs float64
		if err := s.db.QueryRow("SELECT total, sum_ms, count_5xx FROM http_metrics_totals WHERE id = 1").Scan(&totalHttp, &sumMs, &count5xx); err == nil && totalHttp > 0 {
			kri.AvgLatencyMs = sumMs / float64(totalHttp)
		}
	}
	if totalHttp > 0 {
		kri.Error5xxRate = (float64(count5xx) / float64(totalHttp)) * 100.0
	}

	pt.mark("http")
	// Cobertura de Estoque (vendas 7d por produto)
	sales7dByProduct := make(map[int]int)
	s7Rows, err := s.db.Query(`
		SELECT oi.product_id, COUNT(oi.id)
		FROM order_items oi
		JOIN orders o ON oi.order_id = o.id
		WHERE o.status = 'completed' AND o.created_at >= datetime('now', '-7 days')
		GROUP BY oi.product_id
	`)
	if err == nil {
		for s7Rows.Next() {
			var pid, sold int
			if err := s7Rows.Scan(&pid, &sold); err == nil {
				sales7dByProduct[pid] = sold
			}
		}
		s7Rows.Close()
	}

	var totalProductsCount, okCoverageCount int
	allProdRows, err := s.db.Query("SELECT id, name, category, stock FROM products ORDER BY id ASC")
	if err == nil {
		for allProdRows.Next() {
			var pcs ProductCoverageStat
			if err := allProdRows.Scan(&pcs.ID, &pcs.Name, &pcs.Category, &pcs.Stock); err == nil {
				totalProductsCount++
				sold7d := sales7dByProduct[pcs.ID]
				pcs.Sales7d = sold7d
				if sold7d > 0 {
					avgDaily := float64(sold7d) / 7.0
					cov := float64(pcs.Stock) / avgDaily
					pcs.CoverageDays = &cov
					if cov >= 14.0 {
						okCoverageCount++
					}
				} else {
					pcs.CoverageDays = nil
					if pcs.Stock > 0 {
						okCoverageCount++
					}
				}
				kri.ProductCoverage = append(kri.ProductCoverage, pcs)
			}
		}
		allProdRows.Close()
	}

	if totalProductsCount > 0 {
		kri.StockCoverageRatio = (float64(okCoverageCount) / float64(totalProductsCount)) * 100.0
	}

	pt.mark("coverage")
	// Conflitos de Overselling e Abandono de Carrinho
	stockConflicts.mu.Lock()
	var totalConflicts int64
	for _, c := range stockConflicts.byID {
		totalConflicts += int64(c)
	}
	stockConflicts.mu.Unlock()
	kri.StockConflicts = totalConflicts

	cartRatio, abandonedCarts, eligibleCarts := s.cartAbandonmentStatsAt(time.Now().UTC())
	kri.CartAbandonmentRate = cartRatio
	kri.AbandonedCartsCount = abandonedCarts
	kri.CartAbandonmentEligible = eligibleCarts
	kri.FaultInjection = labFaults.status(time.Now())

	pt.mark("carts")
	// Cálculo da Matriz de Risco Global (Score de 0 a 100)
	riskScore := 0
	if kri.PaymentFailureRate >= 30.0 {
		riskScore += 25
	} else if kri.PaymentFailureRate >= 15.0 {
		riskScore += 12
	}

	if kri.FraudBlockedCount >= 5 {
		riskScore += 20
	} else if kri.FraudBlockedCount >= 1 {
		riskScore += 8
	}
	if kri.PaymentErrorRate >= 5.0 {
		riskScore += 10
	}

	if kri.BruteForceAttempts >= 8 {
		riskScore += 30
	} else if kri.BruteForceAttempts >= 3 {
		riskScore += 15
	}

	if kri.UnauthorizedAttempts >= 4 {
		riskScore += 25
	} else if kri.UnauthorizedAttempts >= 1 {
		riskScore += 12
	}

	if kri.OutOfStockCount >= 3 {
		riskScore += 20
	} else if kri.OutOfStockCount >= 1 || kri.LowStockCount >= 2 {
		riskScore += 10
	}

	if kri.Error5xxRate >= 5.0 || kri.AvgLatencyMs >= 400.0 {
		riskScore += 20
	}

	if riskScore > 100 {
		riskScore = 100
	}
	kri.OverallRiskScore = riskScore

	if riskScore >= 60 {
		kri.OverallRiskLevel = "CRÍTICO"
	} else if riskScore >= 35 {
		kri.OverallRiskLevel = "ALTO"
	} else if riskScore >= 15 {
		kri.OverallRiskLevel = "MÉDIO"
	} else {
		kri.OverallRiskLevel = "BAIXO"
	}

	resp := ExecutiveMetricsResponse{
		Period:               period,
		Status:               "available",
		Source:               "MercadoGO / SQLite",
		Nature:               map[bool]string{true: "mixed", false: "real"}[kpi.SimulatedOrders > 0],
		CollectedAt:          time.Now().UTC().Format(time.RFC3339),
		KPI:                  kpi,
		KRI:                  kri,
		Indicators:           indicators,
		Daily:                daily,
		OrdersUnreadableDate: periodDiscarded,
		SecurityIndicators:   secIndicators,
	}
	if riskOnly {
		resp.Scope = "risk"
	}

	pt.mark("score")
	w.Header().Set("Server-Timing", pt.header())
	if pt.total() > 300*time.Millisecond {
		log.Printf("métricas: leitura lenta (period=%s): %s", period, pt.header())
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(resp)
}

func (s *Server) Routes() []RouteDefinition {
	return []RouteDefinition{
		// 1. Assets e Páginas Públicas
		{Method: "GET", Path: "/{$}", Auth: "public", PublicByDecision: true, PublicReason: "Vitrine pública", Documented: true, Handler: s.handleServeIndexPage},
		{Method: "GET", Path: "/index.html", Auth: "public", PublicByDecision: true, PublicReason: "Vitrine pública", Documented: true, Handler: s.handleServeIndexPage},
		{Method: "GET", Path: "/profile.html", Auth: "public", PublicByDecision: true, PublicReason: "Página estática; dados exigem sessão em /profile", Documented: true, Handler: s.handleServeProfilePage},
		{Method: "GET", Path: "/admin.html", Auth: "public", PublicByDecision: true, PublicReason: "Página estática; dados exigem perfil admin", Documented: true, Handler: s.handleServeAdminPage},
		{Method: "GET", Path: "/dashboard.html", Auth: "public", PublicByDecision: true, PublicReason: "Página estática; dados exigem perfil admin", Documented: true, Handler: s.handleServeDashboardPage},
		{Method: "GET", Path: "/login.html", Auth: "public", PublicByDecision: true, PublicReason: "Formulário de login", Documented: true, Handler: s.handleServeLoginPage},
		{Method: "GET", Path: "/api/v1/public-config", Auth: "public", PublicByDecision: true, PublicReason: "URLs públicas da aplicação", Documented: true, Handler: s.handleGetPublicConfig},
		{Method: "GET", Path: "/style.css", Auth: "public", PublicByDecision: true, PublicReason: "Asset estático", Documented: true, Handler: func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, "./public/style.css")
		}},
		{Method: "GET", Path: "/app.js", Auth: "public", PublicByDecision: true, PublicReason: "Asset estático", Documented: true, Handler: func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, "./public/app.js")
		}},
		{Method: "GET", Path: "/notify.js", Auth: "public", PublicByDecision: true, PublicReason: "Asset estático", Documented: true, Handler: func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, "./public/notify.js")
		}},
		{Method: "GET", Path: "/annotations.css", Auth: "public", PublicByDecision: true, PublicReason: "Asset estático", Documented: true, Handler: func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, "./public/annotations.css")
		}},
		{Method: "GET", Path: "/annotations.js", Auth: "public", PublicByDecision: true, PublicReason: "Asset estático", Documented: true, Handler: func(w http.ResponseWriter, r *http.Request) {
			http.ServeFile(w, r, "./public/annotations.js")
		}},
		{Method: "GET", Path: "/brands/{file}", Auth: "public", PublicByDecision: true, PublicReason: "Asset estático", Documented: true, Handler: s.handleBrand},
		{Method: "GET", Path: "/config.legacy.js", Auth: "public", PublicByDecision: true, PublicReason: "Isca de leitura (v3): ler não abre caso; usar a chave ou o cupom, sim", Documented: true, Handler: s.handleLegacyConfig},
		{Method: "GET", Path: "/health", Auth: "public", PublicByDecision: true, PublicReason: "Health check do Blackbox", Documented: true, Handler: s.handleHealth},
		{
			Method:           "GET",
			Path:             "/metrics",
			Auth:             "public",
			PublicByDecision: true,
			PublicReason:     "Scrape do Prometheus — ACHADO: expõe telemetria da loja sem autenticação",
			Documented:       true,
			Handler:          s.handlePrometheusMetrics,
		},

		// 2. Autenticação e Sessão Pública
		{Method: "POST", Path: "/login", Auth: "public", PublicByDecision: true, PublicReason: "Entrada de autenticação", RatePerMinute: 10, BodyLimit: 1048576, Documented: true, Handler: s.handleLogin},
		{Method: "POST", Path: "/login/change-password", Auth: "public", PublicByDecision: true, PublicReason: "Troca obrigatória de senha temporária, protegida por desafio de uso único", RatePerMinute: 10, BodyLimit: 1048576, Documented: true, Handler: s.handleChangePassword},
		{Method: "POST", Path: "/register", Auth: "public", PublicByDecision: true, PublicReason: "Cadastro de cliente", RatePerMinute: 5, BodyLimit: 1048576, Documented: true, Handler: s.handleRegister},
		{Method: "POST", Path: "/logout", Auth: "public", PublicByDecision: true, PublicReason: "Encerramento de sessão", Documented: true, Handler: s.handleLogout},
		{Method: "GET", Path: "/auth/admin/login", Auth: "public", PublicByDecision: true, PublicReason: "Início do SSO", Documented: true, Handler: s.handleAdminSSOLogin},
		{Method: "GET", Path: "/auth/admin/callback", Auth: "public", PublicByDecision: true, PublicReason: "Retorno do SSO (valida state)", Documented: true, Handler: s.handleAdminSSOCallback},
		{Method: "GET", Path: "/auth/admin/logout", Auth: "public", PublicByDecision: true, PublicReason: "Saída do SSO", Documented: true, Handler: s.handleAdminSSOLogout},

		// 3. APIs Protegidas (Sessão do Cliente)
		{Method: "GET", Path: "/auth/me", Auth: "session", Documented: true, Handler: s.handleGetMe},
		{Method: "GET", Path: "/products", Auth: "session", Documented: true, Handler: s.handleGetProducts},
		{Method: "POST", Path: "/cart", Auth: "session", BodyLimit: 1048576, Documented: true, Handler: s.handleAddToCart},
		{Method: "GET", Path: "/cart", Auth: "session", Documented: true, Handler: s.handleGetCart},
		{Method: "POST", Path: "/coupons/apply", Auth: "session", BodyLimit: 1048576, Documented: true, Handler: s.handleApplyCoupon},
		{Method: "POST", Path: "/checkout", Auth: "session", RatePerMinute: 20, BodyLimit: 1048576, Documented: true, Handler: s.handleCheckout},
		{Method: "GET", Path: "/orders", Auth: "session", Documented: true, Handler: s.handleGetOrders},
		{Method: "GET", Path: "/profile", Auth: "session", Documented: true, Handler: s.handleGetProfile},
		{Method: "PUT", Path: "/profile", Auth: "session", BodyLimit: 1048576, Documented: true, Handler: s.handleUpdateProfile},

		// 4. APIs Backoffice & Inteligência Executiva (Admin)
		{Method: "POST", Path: "/products", Auth: "admin", BodyLimit: 1048576, Documented: true, Handler: s.handleCreateProduct},
		{Method: "PATCH", Path: "/products/{id}/stock", Auth: "admin", BodyLimit: 1048576, Documented: true, Handler: s.handleUpdateStock},
		{Method: "GET", Path: "/coupons", Auth: "admin", Documented: true, Handler: s.handleGetCoupons},
		{Method: "POST", Path: "/coupons", Auth: "admin", BodyLimit: 1048576, Documented: true, Handler: s.handleCreateCoupon},
		{Method: "PATCH", Path: "/coupons/{id}/toggle", Auth: "admin", Documented: true, Handler: s.handleToggleCoupon},
		{Method: "GET", Path: "/admin/orders", Auth: "admin", Documented: true, Handler: s.handleAdminGetOrders},
		{Method: "GET", Path: "/api/admin/metrics", Auth: "admin", Documented: true, Handler: s.handleGetAdminMetrics},
		{Method: "GET", Path: "/api/admin/observability", Auth: "admin", Documented: true, Handler: s.handleObservability},
		{Method: "GET", Path: "/api/admin/governance", Auth: "admin", Documented: true, Handler: s.handleGovernance},
		{Method: "POST", Path: "/api/admin/simulate", Auth: "admin", RatePerMinute: 3, BodyLimit: 1048576, Documented: true, Handler: s.handleSimulateTraffic},

		// 5. Endpoint Interno Mínimo para Coleta do Dashboard (Protegido por INTERNAL_API_KEY)
		{Method: "GET", Path: "/api/v1/internal/metrics", Auth: "internal_token", Documented: true, Handler: s.handleInternalMetrics},
		{Method: "POST", Path: "/api/v1/internal/restock", Auth: "internal_token", Documented: true, Handler: s.handleInternalRestock},
		{Method: "GET", Path: "/api/v1/internal/routes", Auth: "internal_token", Documented: true, Handler: s.handleGetInternalRoutes},
		{Method: "POST", Path: "/api/v1/internal/faults", Auth: "internal_token", BodyLimit: 4096, Documented: true, Handler: s.handleInternalFaults},
		{Method: "DELETE", Path: "/api/v1/internal/faults", Auth: "internal_token", BodyLimit: 4096, Documented: true, Handler: s.handleInternalFaults},
		{Method: "GET", Path: "/api/v1/internal/revenue-baseline", Auth: "internal_token", Documented: true, Handler: s.handleInternalRevenueBaseline},
		{Method: "GET", Path: "/api/v1/internal/env-query", Auth: "internal_token", Documented: true, Handler: s.handleInternalEnvQuery},
		{Method: "GET", Path: "/api/v1/internal/fraud-chains", Auth: "internal_token", Documented: true, Handler: s.handleInternalFraudChains},
		{Method: "GET", Path: "/api/v1/internal/honeytoken-hits", Auth: "internal_token", Documented: true, Handler: s.handleInternalHoneytokenHits},
	}
}

// Routes devolve o inventário com os controles derivados da configuração que BuildMux aplica,
// para que o inventário nunca declare um controle que não existe.
func (s *Server) inventoryRoutes() []RouteDefinition {
	routes := s.Routes()
	for i := range routes {
		routes[i].RateLimited = routes[i].RatePerMinute > 0
	}
	return routes
}

func (s *Server) GetRoutesInventory() RoutesInventoryResponse {
	routes := s.inventoryRoutes()
	total := len(routes)

	var authCount int
	var adminCount int
	var sensitiveRateLimitedCount, sensitiveTotalCount int
	var bodyLimitedCount, bodyTotalCount int
	var publicByDecision []string

	applicable := 0
	for _, r := range routes {
		// Rotas públicas por decisão documentada saem do denominador; pública sem decisão conta como falha.
		if !r.PublicByDecision {
			applicable++
			if r.Auth != "public" {
				authCount++
			}
		}
		if r.Auth == "admin" {
			adminCount++
		}
		if r.Method == "POST" || r.Method == "PUT" || r.Method == "PATCH" {
			bodyTotalCount++
			if r.BodyLimit > 0 {
				bodyLimitedCount++
			}
		}
		if r.Path == "/login" || r.Path == "/register" || r.Path == "/checkout" || r.Path == "/api/admin/simulate" {
			sensitiveTotalCount++
			if r.RateLimited {
				sensitiveRateLimitedCount++
			}
		}
		if r.PublicByDecision {
			reason := r.PublicReason
			if reason == "" {
				reason = "Público por decisão de arquitetura"
			}
			publicByDecision = append(publicByDecision, fmt.Sprintf("%s %s: %s", r.Method, r.Path, reason))
		}
	}

	authPct := 100.0
	if applicable > 0 {
		authPct = (float64(authCount) / float64(applicable)) * 100.0
	}
	// 100% por construção: BuildMux envolve toda rota "admin" em adminOnlyMiddleware, e
	// TestRoutesInventoryAuthAndParity prova o 403 sem perfil para cada uma delas.
	adminPct := 100.0
	sensitivePct := 100.0
	if sensitiveTotalCount > 0 {
		sensitivePct = (float64(sensitiveRateLimitedCount) / float64(sensitiveTotalCount)) * 100.0
	}
	bodyPct := 100.0
	if bodyTotalCount > 0 {
		bodyPct = (float64(bodyLimitedCount) / float64(bodyTotalCount)) * 100.0
	}

	return RoutesInventoryResponse{
		Routes: routes,
		Summary: RoutesInventorySummary{
			TotalRoutes:             total,
			AuthenticatedPct:        authPct,
			AdminRoleCheckedPct:     adminPct,
			SensitiveRateLimitedPct: sensitivePct,
			BodyLimitedPct:          bodyPct,
			PublicByDecision:        publicByDecision,
		},
	}
}

func (s *Server) BuildMux() *http.ServeMux {
	mux := http.NewServeMux()
	for _, r := range s.inventoryRoutes() {
		pattern := r.Method + " " + r.Path
		var handler http.HandlerFunc = r.Handler
		if r.BodyLimit > 0 {
			handler = withBodyLimit(r.BodyLimit, handler)
		}
		authenticated := r.Auth == "admin" || r.Auth == "session"
		// Em rotas autenticadas o limite roda depois da autenticação e por usuário: um anônimo
		// não consegue esgotar a cota de quem está logado (F1-BUG-06).
		if r.RatePerMinute > 0 && authenticated {
			handler = s.withRateLimit(pattern, r.RatePerMinute, handler)
		}
		switch r.Auth {
		case "admin":
			handler = s.adminOnlyMiddleware(handler)
		case "session":
			handler = s.requireAuthMiddleware(handler)
		}
		if r.RatePerMinute > 0 && !authenticated {
			handler = s.withRateLimit(pattern, r.RatePerMinute, handler)
		}
		mux.HandleFunc(pattern, handler)
	}
	return mux
}

func withBodyLimit(limit int64, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next(w, r)
	}
}

// routeLimiter é uma janela deslizante de 1 minuto por rota + IP.
type routeLimiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

var storeLimiter = &routeLimiter{hits: map[string][]time.Time{}}

func (l *routeLimiter) allow(key string, perMinute int, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-time.Minute)
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.hits, key)
	}
	if len(kept) >= perMinute {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

func (s *Server) withRateLimit(pattern string, perMinute int, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// IP da conexão, não X-Forwarded-For: a loja não fica atrás de proxy confiável e o cabeçalho é forjável.
		ip, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			ip = r.RemoteAddr
		}
		key := pattern + "|ip:" + ip
		if user := getUserID(r); user != "" {
			key = pattern + "|user:" + user
		}
		if !storeLimiter.allow(key, perMinute, time.Now()) {
			s.logSecurityEvent("rate_limited", getUserID(r), ip, "Limite de requisições excedido em "+pattern, "WARNING")
			w.Header().Set("Retry-After", "60")
			http.Error(w, "Muitas requisições. Tente novamente em instantes.", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func main() {
	dbPath := os.Getenv("DB_PATH")
	if dbPath == "" {
		dbPath = "ecommerce.db"
	}
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		log.Fatalf("Erro ao abrir banco: %v", err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)

	if err := setupDatabase(db); err != nil {
		log.Fatalf("Erro no banco: %v", err)
	}

	server := NewServer(db)
	server.startHTTPMetricsRetention()
	mux := server.BuildMux()
	// A falha injetada roda dentro da telemetria: o atraso precisa aparecer no histograma do INF-01.
	loggedMux := server.telemetryMiddleware(server.honeyKeyMiddleware(server.faultMiddleware(mux)))

	log.Println("Servidor MercadoGO rodando em http://localhost:8080...")
	log.Println("Loja: http://localhost:8080/ | Login: http://localhost:8080/login.html")
	log.Println("Backoffice: http://localhost:8080/admin.html | Dashboard Executivo: http://localhost:8080/dashboard.html")
	if err := http.ListenAndServe(":8080", loggedMux); err != nil {
		log.Fatal(err)
	}
}
