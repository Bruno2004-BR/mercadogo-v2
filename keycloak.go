package main

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// KeycloakConfig guarda as configurações do SSO com Keycloak.
type KeycloakConfig struct {
	InternalURL  string
	PublicURL    string
	Realm        string
	ClientID     string
	ClientSecret string
	RedirectURI  string
}

// KeycloakClient gerencia autenticação e validação OIDC.
type KeycloakClient struct {
	cfg        KeycloakConfig
	httpClient *http.Client

	mu         sync.RWMutex
	jwksCache  map[string]*rsa.PublicKey
	jwksExpiry time.Time
}

// KeycloakClaims mapeia os dados do token emitido pelo Keycloak.
type KeycloakClaims struct {
	jwt.RegisteredClaims
	AuthorizedParty   string `json:"azp,omitempty"`
	PreferredUsername string `json:"preferred_username"`
	Email             string `json:"email"`
	Name              string `json:"name"`
	RealmAccess       struct {
		Roles []string `json:"roles"`
	} `json:"realm_access"`
}

// HasRole verifica se o usuário possui determinada role no token.
func (c *KeycloakClaims) HasRole(targetRole string) bool {
	for _, role := range c.RealmAccess.Roles {
		if strings.EqualFold(role, targetRole) {
			return true
		}
	}
	return false
}

func isSafeRedirectURI(target string) bool {
	target = strings.TrimSpace(target)
	return target != "" &&
		strings.HasPrefix(target, "/") &&
		!strings.HasPrefix(target, "//") &&
		!strings.HasPrefix(target, "/\\") &&
		!strings.Contains(target, "://") &&
		!strings.ContainsAny(target, "\r\n\t")
}

// TokenResponse contém a resposta da troca de código por token.
type TokenResponse struct {
	AccessToken      string `json:"access_token"`
	ExpiresIn        int    `json:"expires_in"`
	RefreshExpiresIn int    `json:"refresh_expires_in"`
	RefreshToken     string `json:"refresh_token"`
	TokenType        string `json:"token_type"`
	IDToken          string `json:"id_token"`
	SessionState     string `json:"session_state"`
	Scope            string `json:"scope"`
}

func getEnvOrDefault(key, defaultVal string) string {
	if val := os.Getenv(key); val != "" {
		return val
	}
	return defaultVal
}

// NewKeycloakClient inicializa o cliente com base nas variáveis de ambiente.
func NewKeycloakClient() *KeycloakClient {
	publicAuthURL := strings.TrimRight(getEnvOrDefault("PUBLIC_AUTH_URL", getEnvOrDefault("KEYCLOAK_PUBLIC_URL", "http://127.0.0.1:8085")), "/")
	publicShopURL := strings.TrimRight(getEnvOrDefault("PUBLIC_SHOP_URL", getEnvOrDefault("SHOP_PUBLIC_URL", "http://127.0.0.1:8080")), "/")
	redirectURI := getEnvOrDefault("KEYCLOAK_REDIRECT_URI", publicShopURL+"/auth/admin/callback")
	cfg := KeycloakConfig{
		InternalURL:  strings.TrimRight(getEnvOrDefault("KEYCLOAK_INTERNAL_URL", "http://keycloak:8080"), "/"),
		PublicURL:    publicAuthURL,
		Realm:        getEnvOrDefault("KEYCLOAK_REALM", "mercadogo-internal"),
		ClientID:     getEnvOrDefault("KEYCLOAK_CLIENT_ID", "mercadogo-admin"),
		ClientSecret: os.Getenv("KEYCLOAK_CLIENT_SECRET"),
		RedirectURI:  redirectURI,
	}

	return &KeycloakClient{
		cfg:        cfg,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		jwksCache:  make(map[string]*rsa.PublicKey),
	}
}

// BuildAuthURL monta a URL para onde o navegador deve ser redirecionado para login no Keycloak.
func (kc *KeycloakClient) BuildAuthURL(state string) string {
	return kc.BuildAuthURLWithPKCE(state, "")
}

func (kc *KeycloakClient) BuildAuthURLWithPKCE(state, codeChallenge string) string {
	vals := url.Values{}
	vals.Set("client_id", kc.cfg.ClientID)
	vals.Set("response_type", "code")
	vals.Set("scope", "openid profile email roles")
	vals.Set("redirect_uri", kc.cfg.RedirectURI)
	vals.Set("state", state)
	if codeChallenge != "" {
		vals.Set("code_challenge", codeChallenge)
		vals.Set("code_challenge_method", "S256")
	}

	return fmt.Sprintf("%s/realms/%s/protocol/openid-connect/auth?%s",
		kc.cfg.PublicURL, kc.cfg.Realm, vals.Encode())
}

// BuildLogoutURL monta a URL para encerrar a sessão do Keycloak.
func (kc *KeycloakClient) BuildLogoutURL(postLogoutRedirect string) string {
	vals := url.Values{}
	vals.Set("client_id", kc.cfg.ClientID)
	if postLogoutRedirect != "" {
		vals.Set("post_logout_redirect_uri", postLogoutRedirect)
	}

	return fmt.Sprintf("%s/realms/%s/protocol/openid-connect/logout?%s",
		kc.cfg.PublicURL, kc.cfg.Realm, vals.Encode())
}

// ExchangeCode troca o Authorization Code recebido pelo conjunto de tokens.
func (kc *KeycloakClient) ExchangeCode(ctx context.Context, code string) (*TokenResponse, error) {
	return kc.ExchangeCodeWithPKCE(ctx, code, "")
}

func (kc *KeycloakClient) ExchangeCodeWithPKCE(ctx context.Context, code, codeVerifier string) (*TokenResponse, error) {
	data := url.Values{}
	data.Set("grant_type", "authorization_code")
	data.Set("code", code)
	data.Set("redirect_uri", kc.cfg.RedirectURI)
	data.Set("client_id", kc.cfg.ClientID)
	data.Set("client_secret", kc.cfg.ClientSecret)
	if codeVerifier != "" {
		data.Set("code_verifier", codeVerifier)
	}

	// Tenta primeiro a URL interna (rede docker); se falhar tenta a URL pública
	endpoints := []string{
		fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token", kc.cfg.InternalURL, kc.cfg.Realm),
		fmt.Sprintf("%s/realms/%s/protocol/openid-connect/token", kc.cfg.PublicURL, kc.cfg.Realm),
	}

	var lastErr error
	for _, endpoint := range endpoints {
		req, err := http.NewRequestWithContext(ctx, "POST", endpoint, strings.NewReader(data.Encode()))
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		resp, err := kc.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			var errBody map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&errBody)
			lastErr = fmt.Errorf("keycloak retornou status %d: %v", resp.StatusCode, errBody)
			continue
		}

		var tokResp TokenResponse
		if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil {
			return nil, fmt.Errorf("falha ao decodificar resposta do token: %w", err)
		}
		return &tokResp, nil
	}

	return nil, fmt.Errorf("falha ao trocar código por token em todos os endpoints: %w", lastErr)
}

type jwksResponse struct {
	Keys []struct {
		Kid string `json:"kid"`
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Use string `json:"use"`
		N   string `json:"n"`
		E   string `json:"e"`
	} `json:"keys"`
}

func (kc *KeycloakClient) fetchJWKS() error {
	kc.mu.Lock()
	defer kc.mu.Unlock()

	if time.Now().Before(kc.jwksExpiry) && len(kc.jwksCache) > 0 {
		return nil
	}

	endpoints := []string{
		fmt.Sprintf("%s/realms/%s/protocol/openid-connect/certs", kc.cfg.InternalURL, kc.cfg.Realm),
		fmt.Sprintf("%s/realms/%s/protocol/openid-connect/certs", kc.cfg.PublicURL, kc.cfg.Realm),
	}

	var lastErr error
	for _, endpoint := range endpoints {
		resp, err := kc.httpClient.Get(endpoint)
		if err != nil {
			lastErr = err
			continue
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			lastErr = fmt.Errorf("status %d em %s", resp.StatusCode, endpoint)
			continue
		}

		var jwks jwksResponse
		if err := json.NewDecoder(resp.Body).Decode(&jwks); err != nil {
			lastErr = err
			continue
		}

		newCache := make(map[string]*rsa.PublicKey)
		for _, k := range jwks.Keys {
			if k.Kty != "RSA" {
				continue
			}
			nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
			if err != nil {
				continue
			}
			eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
			if err != nil {
				continue
			}
			var eInt int
			for _, b := range eBytes {
				eInt = (eInt << 8) | int(b)
			}
			pubKey := &rsa.PublicKey{
				N: new(big.Int).SetBytes(nBytes),
				E: eInt,
			}
			newCache[k.Kid] = pubKey
		}

		kc.jwksCache = newCache
		kc.jwksExpiry = time.Now().Add(10 * time.Minute)
		return nil
	}

	return fmt.Errorf("não foi possível obter chaves públicas JWKS: %w", lastErr)
}

// ValidateToken decodifica e valida criptograficamente o JWT recebido do Keycloak.
func (kc *KeycloakClient) ValidateToken(tokenStr string) (*KeycloakClaims, error) {
	tokenStr = strings.TrimSpace(strings.TrimPrefix(tokenStr, "Bearer "))
	if tokenStr == "" {
		return nil, errors.New("token vazio")
	}

	// Tenta carregar JWKS
	_ = kc.fetchJWKS()

	claims := &KeycloakClaims{}
	token, err := jwt.ParseWithClaims(tokenStr, claims, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodRSA); !ok || t.Method.Alg() != "RS256" {
			return nil, fmt.Errorf("método de assinatura inesperado: %v (esperado RS256)", t.Header["alg"])
		}
		kid, _ := t.Header["kid"].(string)
		if kid == "" {
			return nil, errors.New("token sem cabeçalho kid")
		}

		kc.mu.RLock()
		pubKey, ok := kc.jwksCache[kid]
		kc.mu.RUnlock()

		if ok && pubKey != nil {
			return pubKey, nil
		}

		// Se a chave não estava no cache, força atualização
		if err := kc.fetchJWKS(); err == nil {
			kc.mu.RLock()
			pubKey, ok = kc.jwksCache[kid]
			kc.mu.RUnlock()
			if ok && pubKey != nil {
				return pubKey, nil
			}
		}

		return nil, fmt.Errorf("chave kid=%s não encontrada no JWKS do Keycloak", kid)
	})

	if err != nil {
		return nil, fmt.Errorf("token inválido ou expirado: %w", err)
	}

	if !token.Valid {
		return nil, errors.New("token marcado como inválido")
	}
	if claims.ExpiresAt == nil || claims.ExpiresAt.Time.IsZero() {
		return nil, errors.New("token sem expiração obrigatória")
	}

	expectedIssuers := []string{
		fmt.Sprintf("%s/realms/%s", kc.cfg.InternalURL, kc.cfg.Realm),
		fmt.Sprintf("%s/realms/%s", kc.cfg.PublicURL, kc.cfg.Realm),
	}
	if claims.Issuer == "" || (claims.Issuer != expectedIssuers[0] && claims.Issuer != expectedIssuers[1]) {
		return nil, fmt.Errorf("issuer inválido: %q", claims.Issuer)
	}

	hasExpectedAudience := false
	for _, audience := range claims.Audience {
		if audience == kc.cfg.ClientID {
			hasExpectedAudience = true
			break
		}
	}
	if claims.AuthorizedParty != kc.cfg.ClientID && !hasExpectedAudience {
		return nil, fmt.Errorf("token não pertence ao cliente %s", kc.cfg.ClientID)
	}

	return claims, nil
}
