package main

// Consultas do ambiente (v3 feature 5, 25/11/2026): catálogo FECHADO de consultas agregadas, só leitura.
//
// Regras:
//   - quem pergunta (o painel, a pedido da IA) escolhe só o id da consulta e o período (24h, 7d, 30d);
//     nada de SQL, filtro ou coluna vindos de fora. Id ou período desconhecido = 400, nunca um padrão.
//   - só contagens e somas. Agrupa apenas por colunas que a própria loja preenche com valores fixos
//     (status, método, resultado, decisão, tipo de evento). Cupom, rota, e-mail e user agent ficam de fora:
//     são texto que um atacante escreve.
//   - pedidos e pagamentos contam só o uso real (source='live'); eventos de segurança não distinguem
//     simulação, e a nota da consulta diz isso.
//   - created_at é UTC e começa com "AAAA-MM-DD HH:MM:SS" nas três tabelas (formatos diferentes depois),
//     então o filtro compara por esse prefixo e os dias são montados em Go no horário de Brasília.

import (
	"crypto/subtle"
	"encoding/json"
	"net/http"
	"sort"
	"time"
)

type envColumn struct {
	Key   string `json:"key"`
	Label string `json:"label"`
	Kind  string `json:"kind"` // texto | numero | reais
}

type envQueryResult struct {
	Query   string           `json:"query"`
	Period  string           `json:"period"`
	From    string           `json:"from"`
	To      string           `json:"to"`
	At      string           `json:"at"`
	Columns []envColumn      `json:"columns"`
	Rows    []map[string]any `json:"rows"`
	Note    string           `json:"note"`
}

var envPeriods = map[string]time.Duration{"24h": 24 * time.Hour, "7d": 7 * 24 * time.Hour, "30d": 30 * 24 * time.Hour}

var brt = time.FixedZone("BRT", -3*3600)

type envQuerySpec struct {
	columns []envColumn
	note    string
	run     func(s *Server, since string) ([]map[string]any, error)
}

func moneyCents(v float64) int64 {
	if v < 0 {
		return int64(v*100 - 0.5)
	}
	return int64(v*100 + 0.5)
}

// groupCount roda "SELECT <col>, COUNT(*), COALESCE(SUM(<sum>),0) ... GROUP BY <col>" com SQL fixo do catálogo.
func (s *Server) groupRows(q string, since string, keyCol string, withSum bool) ([]map[string]any, error) {
	rows, err := s.db.Query(q, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var k string
		var n int64
		var sum float64
		if withSum {
			err = rows.Scan(&k, &n, &sum)
		} else {
			err = rows.Scan(&k, &n)
		}
		if err != nil {
			return nil, err
		}
		r := map[string]any{keyCol: k, "quantidade": n}
		if withSum {
			r["valor_centavos"] = moneyCents(sum)
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// hourly devolve {hora UTC "AAAA-MM-DD HH" → contagem, soma}.
func (s *Server) hourly(q, since string) (map[string][2]float64, error) {
	rows, err := s.db.Query(q, since)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string][2]float64{}
	for rows.Next() {
		var h string
		var n, sum float64
		if err := rows.Scan(&h, &n, &sum); err != nil {
			return nil, err
		}
		out[h] = [2]float64{n, sum}
	}
	return out, rows.Err()
}

func brtBucket(hourUTC, layout string) (string, bool) {
	t, err := time.ParseInLocation("2006-01-02 15", hourUTC, time.UTC)
	if err != nil {
		return "", false
	}
	return t.In(brt).Format(layout), true
}

var envQueries = map[string]envQuerySpec{
	"pedidos_por_status": {
		columns: []envColumn{{"status", "Situação do pedido", "texto"}, {"quantidade", "Pedidos", "numero"}, {"valor_centavos", "Valor", "reais"}},
		note:    "Só pedidos reais; a simulação de clientes não entra.",
		run: func(s *Server, since string) ([]map[string]any, error) {
			return s.groupRows(`SELECT status, COUNT(*), COALESCE(SUM(total),0) FROM orders WHERE source='live' AND created_at >= ? GROUP BY status ORDER BY 2 DESC, 1`, since, "status", true)
		},
	},
	"vendas_por_dia": {
		columns: []envColumn{{"dia", "Dia (Brasília)", "texto"}, {"quantidade", "Pedidos aprovados", "numero"}, {"valor_centavos", "Receita", "reais"}},
		note:    "Só pedidos reais aprovados; a simulação de clientes não entra. Dias sem venda não aparecem.",
		run: func(s *Server, since string) ([]map[string]any, error) {
			h, err := s.hourly(`SELECT substr(created_at,1,13), COUNT(*), COALESCE(SUM(total),0) FROM orders WHERE source='live' AND status='completed' AND created_at >= ? GROUP BY 1`, since)
			if err != nil {
				return nil, err
			}
			days := map[string][2]float64{}
			for k, v := range h {
				if d, ok := brtBucket(k, "2006-01-02"); ok {
					days[d] = [2]float64{days[d][0] + v[0], days[d][1] + v[1]}
				}
			}
			keys := make([]string, 0, len(days))
			for d := range days {
				keys = append(keys, d)
			}
			sort.Strings(keys)
			out := []map[string]any{}
			for _, d := range keys {
				t, _ := time.Parse("2006-01-02", d)
				out = append(out, map[string]any{"dia": t.Format("02/01/2006"), "quantidade": int64(days[d][0]), "valor_centavos": moneyCents(days[d][1])})
			}
			return out, nil
		},
	},
	"pagamentos_por_metodo": {
		columns: []envColumn{{"metodo", "Método", "texto"}, {"resultado", "Resultado", "texto"}, {"quantidade", "Tentativas", "numero"}, {"valor_centavos", "Valor", "reais"}},
		note:    "Tentativas de pagamento reais; a simulação de clientes não entra.",
		run: func(s *Server, since string) ([]map[string]any, error) {
			rows, err := s.db.Query(`SELECT method, result, COUNT(*), COALESCE(SUM(amount),0) FROM payment_attempts WHERE source='live' AND created_at >= ? GROUP BY method, result ORDER BY 3 DESC, 1, 2`, since)
			if err != nil {
				return nil, err
			}
			defer rows.Close()
			out := []map[string]any{}
			for rows.Next() {
				var m, r string
				var n int64
				var sum float64
				if err := rows.Scan(&m, &r, &n, &sum); err != nil {
					return nil, err
				}
				out = append(out, map[string]any{"metodo": m, "resultado": r, "quantidade": n, "valor_centavos": moneyCents(sum)})
			}
			return out, rows.Err()
		},
	},
	"antifraude_decisoes": {
		columns: []envColumn{{"decisao", "Decisão do antifraude", "texto"}, {"quantidade", "Tentativas", "numero"}, {"valor_centavos", "Valor", "reais"}},
		note:    "Tentativas de pagamento reais; a simulação de clientes não entra.",
		run: func(s *Server, since string) ([]map[string]any, error) {
			return s.groupRows(`SELECT fraud_decision, COUNT(*), COALESCE(SUM(amount),0) FROM payment_attempts WHERE source='live' AND created_at >= ? GROUP BY fraud_decision ORDER BY 2 DESC, 1`, since, "decisao", true)
		},
	},
	"eventos_seguranca_por_tipo": {
		columns: []envColumn{{"tipo", "Tipo de evento", "texto"}, {"quantidade", "Eventos", "numero"}},
		note:    "Eventos de segurança da loja. Inclui o tráfego do simulador de clientes, que a loja não separa nesta tabela.",
		run: func(s *Server, since string) ([]map[string]any, error) {
			return s.groupRows(`SELECT event_type, COUNT(*) FROM security_events WHERE created_at >= ? GROUP BY event_type ORDER BY 2 DESC, 1`, since, "tipo", false)
		},
	},
	"logins_falhos_por_hora": {
		columns: []envColumn{{"hora", "Hora (Brasília)", "texto"}, {"quantidade", "Logins com falha", "numero"}},
		note:    "Inclui o tráfego do simulador de clientes. Horas sem falha não aparecem.",
		run: func(s *Server, since string) ([]map[string]any, error) {
			h, err := s.hourly(`SELECT substr(created_at,1,13), COUNT(*), 0 FROM security_events WHERE event_type='login_failed' AND created_at >= ? GROUP BY 1`, since)
			if err != nil {
				return nil, err
			}
			type kv struct {
				k string
				n int64
			}
			list := []kv{}
			for k, v := range h {
				if b, ok := brtBucket(k, "2006-01-02 15"); ok {
					list = append(list, kv{b, int64(v[0])})
				}
			}
			sort.Slice(list, func(i, j int) bool { return list[i].k < list[j].k })
			out := []map[string]any{}
			for _, it := range list {
				t, _ := time.Parse("2006-01-02 15", it.k)
				out = append(out, map[string]any{"hora": t.Format("02/01/2006 15h"), "quantidade": it.n})
			}
			return out, nil
		},
	},
}

func (s *Server) handleInternalEnvQuery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	expectedKey := getEnvOrDefault("INTERNAL_API_KEY", "")
	if expectedKey == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-Internal-Token")), []byte(expectedKey)) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "Unauthorized", "message": "Token de serviço interno inválido ou não fornecido"})
		return
	}
	id, period := r.URL.Query().Get("q"), r.URL.Query().Get("period")
	spec, okQ := envQueries[id]
	dur, okP := envPeriods[period]
	if !okQ || !okP {
		w.WriteHeader(http.StatusBadRequest)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "consulta_invalida", "message": "Consulta ou período fora do catálogo."})
		return
	}
	now := time.Now().UTC()
	from := now.Add(-dur)
	rows, err := spec.run(s, sqliteTime(from))
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "consulta_falhou", "message": "A loja não conseguiu ler os dados agora."})
		return
	}
	_ = json.NewEncoder(w).Encode(envQueryResult{Query: id, Period: period, From: from.Format(time.RFC3339), To: now.Format(time.RFC3339), At: now.Format(time.RFC3339),
		Columns: spec.columns, Rows: rows, Note: spec.note})
}
