package main

// v3 feature 1 (26/11/2026): página de pagamento com cabeçalhos de segurança e leitura do vigia.
//
// A página de pagamento é a vitrine (/ e /index.html): os campos do cartão ficam nela. O navegador do cliente
// recebe uma política que só deixa rodar script da própria loja (decisão do usuário: bloquear, não só vigiar).
// O vigia do painel lê a mesma página pela URL pública com o token interno: a página é estática e não traz dado
// do usuário, então ele recebe o que o cliente recebe, sem precisar de uma conta.

import "net/http"

// paymentPageCSP: script só da loja; estilo inline é preciso (atributos style= da página e do app.js).
const paymentPageCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; " +
	"connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'self'; object-src 'none'"

func setPaymentPageHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Security-Policy", paymentPageCSP)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
}

// CheckoutWatcherHeader marca a leitura do vigia (além do token interno), para o log e para a loja não contar a
// leitura como visita.
const CheckoutWatcherHeader = "X-Checkout-Watcher"

func isCheckoutWatcher(r *http.Request) bool {
	return r.Header.Get(CheckoutWatcherHeader) == "1" && validInternalToken(r)
}
