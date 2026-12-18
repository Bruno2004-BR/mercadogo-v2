package main

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"time"
)

// The initial register is a documented laboratory assessment. Operational
// incidents are separate records and are created only from observed requests.
func setupGovernance(db *sql.DB) error {
	_, err := db.Exec(`
	CREATE TABLE IF NOT EXISTS governance_assets (
		id TEXT PRIMARY KEY, name TEXT NOT NULL, process TEXT NOT NULL,
		criticality INTEGER NOT NULL CHECK(criticality BETWEEN 1 AND 5),
		source TEXT NOT NULL, evidence TEXT NOT NULL
	);
	CREATE TABLE IF NOT EXISTS governance_risks (
		id TEXT PRIMARY KEY, title TEXT NOT NULL, asset_id TEXT NOT NULL,
		probability INTEGER NOT NULL CHECK(probability BETWEEN 1 AND 5),
		impact INTEGER NOT NULL CHECK(impact BETWEEN 1 AND 5),
		residual_probability INTEGER NOT NULL CHECK(residual_probability BETWEEN 1 AND 5),
		residual_impact INTEGER NOT NULL CHECK(residual_impact BETWEEN 1 AND 5),
		owner TEXT NOT NULL, treatment TEXT NOT NULL, source TEXT NOT NULL,
		evidence TEXT NOT NULL, FOREIGN KEY(asset_id) REFERENCES governance_assets(id)
	);
	CREATE TABLE IF NOT EXISTS governance_vulnerabilities (
		id TEXT PRIMARY KEY, title TEXT NOT NULL, asset_id TEXT NOT NULL,
		severity TEXT NOT NULL, status TEXT NOT NULL, source TEXT NOT NULL,
		evidence TEXT NOT NULL, FOREIGN KEY(asset_id) REFERENCES governance_assets(id)
	);
	CREATE TABLE IF NOT EXISTS governance_controls (
		id TEXT PRIMARY KEY, title TEXT NOT NULL, asset_id TEXT NOT NULL,
		applicable INTEGER NOT NULL, implemented INTEGER NOT NULL,
		status TEXT NOT NULL, source TEXT NOT NULL, evidence TEXT NOT NULL,
		FOREIGN KEY(asset_id) REFERENCES governance_assets(id)
	);
	CREATE TABLE IF NOT EXISTS governance_actions (
		id TEXT PRIMARY KEY, title TEXT NOT NULL, risk_id TEXT NOT NULL,
		owner TEXT NOT NULL, due_date TEXT NOT NULL, status TEXT NOT NULL,
		created_at TEXT NOT NULL, closed_at TEXT, source TEXT NOT NULL,
		evidence TEXT NOT NULL, FOREIGN KEY(risk_id) REFERENCES governance_risks(id)
	);
	CREATE TABLE IF NOT EXISTS governance_incidents (
		id INTEGER PRIMARY KEY AUTOINCREMENT, category TEXT NOT NULL,
		severity TEXT NOT NULL, status TEXT NOT NULL, started_at TEXT NOT NULL,
		detected_at TEXT, resolved_at TEXT, source TEXT NOT NULL,
		evidence TEXT NOT NULL
	);`)
	if err != nil {
		return err
	}
	_, err = db.Exec(`
	INSERT OR IGNORE INTO governance_assets VALUES
	('A1','Loja e API','Vendas',5,'avaliação de cenário','main.go: rotas de login, checkout e pedidos'),
	('A2','Banco SQLite','Dados de clientes e pedidos',5,'avaliação de cenário','main.go: setupDatabase; seed.sql'),
	('A3','Autenticação e sessão','Identidade',5,'avaliação de cenário','main.go: getUserID e handleLogin'),
	('A4','Prometheus e Blackbox','Monitoramento',4,'avaliação de cenário','compose.yaml; monitoring/prometheus.yml'),
	('A5','Grafana e Alertmanager','Investigação e resposta',4,'avaliação de cenário','compose.yaml; monitoring/grafana/; monitoring/alertmanager.yml');
	INSERT OR IGNORE INTO governance_risks VALUES
	('R1','Sequestro de sessão por identificador não assinado','A3',5,5,5,5,'Equipe de desenvolvimento','Substituir sessão por token assinado e validar autorização no servidor','avaliação de cenário','main.go: getUserID; README.md: limitação de autenticação'),
	('R2','Exposição de credenciais armazenadas em texto simples','A2',4,5,4,5,'Equipe de desenvolvimento','Migrar senhas para hash forte e invalidar credenciais de laboratório','avaliação de cenário','main.go: users.password e handleLogin; seed.sql'),
	('R3','Indisponibilidade da loja ou do banco','A1',3,5,3,4,'Operação','Definir recuperação, backup e teste de restauração','avaliação de cenário','/health e regras Prometheus de disponibilidade'),
	('R4','Perda de rastreabilidade de eventos de segurança','A4',3,4,3,3,'Segurança','Centralizar logs e conservar evidências com retenção definida','avaliação de cenário','main.go: security_events; observability.go: telemetria em memória'),
	('R5','Atraso na resposta a alertas críticos','A5',3,4,3,3,'Operação','Definir responsáveis, escalonamento e registro de resposta','avaliação de cenário','monitoring/alerts.yml; monitoring/alertmanager.yml');
	INSERT OR IGNORE INTO governance_vulnerabilities VALUES
	('V1','Senha em texto simples','A2','CRITICAL','aberta','inspeção de código','main.go: users.password e comparação direta em handleLogin'),
	('V2','Identidade aceita por cookie ou cabeçalho sem assinatura','A3','CRITICAL','aberta','inspeção de código','main.go: getUserID'),
	('V3','Origem IP aceita de cabeçalhos sem proxy confiável','A1','HIGH','aberta','inspeção de código','main.go: getClientIP');
	INSERT OR IGNORE INTO governance_controls VALUES
	('C1','Monitoramento de disponibilidade','A4',1,1,'implementado','inspeção de configuração','monitoring/prometheus.yml; monitoring/blackbox.yml; /health'),
	('C2','Alertas de indisponibilidade e erro','A5',1,1,'implementado','inspeção de configuração','monitoring/alerts.yml; monitoring/alertmanager.yml'),
	('C3','Hash de senha e proteção da sessão','A3',1,0,'gap crítico','inspeção de código','main.go: handleLogin e getUserID'),
	('C4','Backup e teste de recuperação do SQLite','A2',1,0,'gap crítico','avaliação de cenário','Sem rotina de backup/restauração no repositório'),
	('C5','Procedimento documentado de resposta a incidente','A5',1,0,'pendente','avaliação de cenário','Sem playbook ou registro de resposta no repositório');
	INSERT OR IGNORE INTO governance_actions VALUES
	('T1','Corrigir sessão e autorização','R1','Equipe de desenvolvimento',date('now','-7 days'),'planejada',datetime('now','-30 days'),NULL,'plano de cenário','R1; C3'),
	('T2','Migrar armazenamento de senha','R2','Equipe de desenvolvimento',date('now','-3 days'),'planejada',datetime('now','-21 days'),NULL,'plano de cenário','R2; V1'),
	('T3','Testar restauração de backup','R3','Operação',date('now','+14 days'),'planejada',datetime('now','-14 days'),NULL,'plano de cenário','R3; C4'),
	('T4','Definir playbook e escalonamento','R5','Segurança',date('now','+21 days'),'em andamento',datetime('now','-7 days'),NULL,'plano de cenário','R5; C5');`)
	return err
}

type governanceAsset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Process     string `json:"process"`
	Criticality int    `json:"criticality"`
	Source      string `json:"source"`
	Evidence    string `json:"evidence"`
}
type governanceRisk struct {
	ID                  string `json:"id"`
	Title               string `json:"title"`
	AssetID             string `json:"asset_id"`
	Probability         int    `json:"probability"`
	Impact              int    `json:"impact"`
	ResidualProbability int    `json:"residual_probability"`
	ResidualImpact      int    `json:"residual_impact"`
	Owner               string `json:"owner"`
	Treatment           string `json:"treatment"`
	Source              string `json:"source"`
	Evidence            string `json:"evidence"`
}
type governanceVulnerability struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	AssetID  string `json:"asset_id"`
	Severity string `json:"severity"`
	Status   string `json:"status"`
	Source   string `json:"source"`
	Evidence string `json:"evidence"`
}
type governanceControl struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	AssetID     string `json:"asset_id"`
	Applicable  bool   `json:"applicable"`
	Implemented bool   `json:"implemented"`
	Status      string `json:"status"`
	Source      string `json:"source"`
	Evidence    string `json:"evidence"`
}
type governanceAction struct {
	ID        string  `json:"id"`
	Title     string  `json:"title"`
	RiskID    string  `json:"risk_id"`
	Owner     string  `json:"owner"`
	DueDate   string  `json:"due_date"`
	Status    string  `json:"status"`
	CreatedAt string  `json:"created_at"`
	ClosedAt  *string `json:"closed_at"`
	Source    string  `json:"source"`
	Evidence  string  `json:"evidence"`
}
type governanceIncident struct {
	ID         int     `json:"id"`
	Category   string  `json:"category"`
	Severity   string  `json:"severity"`
	Status     string  `json:"status"`
	StartedAt  string  `json:"started_at"`
	DetectedAt *string `json:"detected_at"`
	ResolvedAt *string `json:"resolved_at"`
	Source     string  `json:"source"`
	Evidence   string  `json:"evidence"`
}
type originCount struct {
	IP    string `json:"ip"`
	Count int    `json:"count"`
}
type governanceSummary struct {
	CriticalRisks       int      `json:"critical_risks"`
	OpenIncidents       int      `json:"open_incidents"`
	OverdueActions      int      `json:"overdue_actions"`
	ApplicableControls  int      `json:"applicable_controls"`
	ImplementedControls int      `json:"implemented_controls"`
	MTTDSeconds         *float64 `json:"mttd_seconds"`
	MTTRSeconds         *float64 `json:"mttr_seconds"`
}
type governanceResponse struct {
	CollectedAt     string                    `json:"collected_at"`
	Assessment      string                    `json:"assessment"`
	Summary         governanceSummary         `json:"summary"`
	Assets          []governanceAsset         `json:"assets"`
	Risks           []governanceRisk          `json:"risks"`
	Vulnerabilities []governanceVulnerability `json:"vulnerabilities"`
	Controls        []governanceControl       `json:"controls"`
	Actions         []governanceAction        `json:"actions"`
	Incidents       []governanceIncident      `json:"incidents"`
	Origins         []originCount             `json:"origins"`
}

func (s *Server) handleGovernance(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	out := governanceResponse{CollectedAt: time.Now().UTC().Format(time.RFC3339), Assessment: "Registro inicial de cenário: estimativas manuais, não medições automáticas. Incidentes e origens derivam de requisições e eventos registrados.", Assets: []governanceAsset{}, Risks: []governanceRisk{}, Vulnerabilities: []governanceVulnerability{}, Controls: []governanceControl{}, Actions: []governanceAction{}, Incidents: []governanceIncident{}, Origins: []originCount{}}
	read := func(query string, scan func(*sql.Rows) error) error {
		rows, err := s.db.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			if err := scan(rows); err != nil {
				return err
			}
		}
		return rows.Err()
	}
	var err error
	err = read(`SELECT id,name,process,criticality,source,evidence FROM governance_assets ORDER BY criticality DESC,id`, func(rows *sql.Rows) error {
		var a governanceAsset
		e := rows.Scan(&a.ID, &a.Name, &a.Process, &a.Criticality, &a.Source, &a.Evidence)
		out.Assets = append(out.Assets, a)
		return e
	})
	if err == nil {
		err = read(`SELECT id,title,asset_id,probability,impact,residual_probability,residual_impact,owner,treatment,source,evidence FROM governance_risks ORDER BY probability*impact DESC,id`, func(rows *sql.Rows) error {
			var x governanceRisk
			e := rows.Scan(&x.ID, &x.Title, &x.AssetID, &x.Probability, &x.Impact, &x.ResidualProbability, &x.ResidualImpact, &x.Owner, &x.Treatment, &x.Source, &x.Evidence)
			out.Risks = append(out.Risks, x)
			return e
		})
	}
	if err == nil {
		err = read(`SELECT id,title,asset_id,severity,status,source,evidence FROM governance_vulnerabilities ORDER BY id`, func(rows *sql.Rows) error {
			var x governanceVulnerability
			e := rows.Scan(&x.ID, &x.Title, &x.AssetID, &x.Severity, &x.Status, &x.Source, &x.Evidence)
			out.Vulnerabilities = append(out.Vulnerabilities, x)
			return e
		})
	}
	if err == nil {
		err = read(`SELECT id,title,asset_id,applicable,implemented,status,source,evidence FROM governance_controls ORDER BY id`, func(rows *sql.Rows) error {
			var x governanceControl
			var a, i int
			e := rows.Scan(&x.ID, &x.Title, &x.AssetID, &a, &i, &x.Status, &x.Source, &x.Evidence)
			x.Applicable = a == 1
			x.Implemented = i == 1
			out.Controls = append(out.Controls, x)
			return e
		})
	}
	if err == nil {
		err = read(`SELECT id,title,risk_id,owner,due_date,status,created_at,closed_at,source,evidence FROM governance_actions ORDER BY due_date,id`, func(rows *sql.Rows) error {
			var x governanceAction
			var closed sql.NullString
			e := rows.Scan(&x.ID, &x.Title, &x.RiskID, &x.Owner, &x.DueDate, &x.Status, &x.CreatedAt, &closed, &x.Source, &x.Evidence)
			if closed.Valid {
				x.ClosedAt = &closed.String
			}
			out.Actions = append(out.Actions, x)
			return e
		})
	}
	if err == nil {
		err = read(`SELECT id,category,severity,status,started_at,detected_at,resolved_at,source,evidence FROM governance_incidents ORDER BY id DESC LIMIT 50`, func(rows *sql.Rows) error {
			var x governanceIncident
			var detected, resolved sql.NullString
			e := rows.Scan(&x.ID, &x.Category, &x.Severity, &x.Status, &x.StartedAt, &detected, &resolved, &x.Source, &x.Evidence)
			if detected.Valid {
				x.DetectedAt = &detected.String
			}
			if resolved.Valid {
				x.ResolvedAt = &resolved.String
			}
			out.Incidents = append(out.Incidents, x)
			return e
		})
	}
	if err == nil {
		err = read(`SELECT ip_address,COUNT(*) FROM security_events WHERE event_type IN ('login_failed','unauthorized_access') GROUP BY ip_address ORDER BY COUNT(*) DESC LIMIT 5`, func(rows *sql.Rows) error {
			var x originCount
			e := rows.Scan(&x.IP, &x.Count)
			out.Origins = append(out.Origins, x)
			return e
		})
	}
	if err != nil {
		http.Error(w, "Falha ao consultar registro de governança: "+err.Error(), http.StatusInternalServerError)
		return
	}
	for _, x := range out.Risks {
		if x.Probability*x.Impact >= 15 {
			out.Summary.CriticalRisks++
		}
	}
	for _, x := range out.Controls {
		if x.Applicable {
			out.Summary.ApplicableControls++
			if x.Implemented {
				out.Summary.ImplementedControls++
			}
		}
	}
	today := time.Now().UTC().Format("2006-01-02")
	for _, x := range out.Actions {
		if x.Status != "concluída" && x.DueDate < today {
			out.Summary.OverdueActions++
		}
	}
	var detectionTotal, repairTotal float64
	var detectionCount, repairCount int
	for _, x := range out.Incidents {
		if x.Status != "resolvido" {
			out.Summary.OpenIncidents++
		}
		start, e := time.Parse(time.RFC3339, x.StartedAt)
		if e != nil {
			continue
		}
		if x.DetectedAt != nil {
			detected, e := time.Parse(time.RFC3339, *x.DetectedAt)
			if e == nil {
				detectionTotal += detected.Sub(start).Seconds()
				detectionCount++
				if x.ResolvedAt != nil {
					resolved, e := time.Parse(time.RFC3339, *x.ResolvedAt)
					if e == nil {
						repairTotal += resolved.Sub(detected).Seconds()
						repairCount++
					}
				}
			}
		}
	}
	if detectionCount > 0 {
		v := detectionTotal / float64(detectionCount)
		out.Summary.MTTDSeconds = &v
	}
	if repairCount > 0 {
		v := repairTotal / float64(repairCount)
		out.Summary.MTTRSeconds = &v
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
