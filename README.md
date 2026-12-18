# MercadoGO — laboratório de governança em cibersegurança

Loja fictícia de e-commerce usada como fonte de dados para o Projeto Integrador IV. A Sprint 1 coleta métricas da aplicação e do contêiner da loja com Prometheus. O painel MercadoGO também apresenta as quatro visões de `contexto/exemplos_dashboard.md`, com registro inicial de governança no SQLite e indicação da origem de cada dado; o Grafana segue como ferramenta de investigação.

## Início rápido

Requisitos: Docker com daemon ativo e Docker Compose.

1. **Configuração de Variáveis e Segredos**:
   Copie `.env.example` para `.env` e defina valores fortes para o seu laboratório local:
   ```sh
   cp .env.example .env
   ```

   No PowerShell, use `Copy-Item .env.example .env`. Defina também `WEBHOOK_ENCRYPTION_KEY` com 64 caracteres hexadecimais aleatórios; o Dashboard não inicia sem essa chave porque URLs e segredos de integração precisam permanecer criptografados no PostgreSQL.
   *Atenção: O arquivo `.env` é ignorado pelo Git para garantir que nenhum segredo seja versionado.*

2. **Inicialização dos Serviços**:
   Na primeira execução, o volume `app_data` recebe um SQLite novo a partir de `seed.sql`; o `ecommerce.db` do diretório de trabalho não entra na imagem nem é alterado.
   ```sh
   docker compose up -d --build
   docker compose ps
   ```

Endereços locais:
- **Loja (E-Commerce)**: http://127.0.0.1:8080/
- **Dashboard Executivo & Governança**: http://127.0.0.1:8081/dashboard.html
- **Keycloak (SSO Corporativo)**: http://127.0.0.1:8085
- **Prometheus**: http://127.0.0.1:9090
- **Grafana (SSO integrado)**: http://127.0.0.1:3000
- **Alertmanager**: http://127.0.0.1:9093

### Credenciais e Perfis (Configurados via `.env`)
- **Keycloak Admin**: Usuário `admin` com a senha definida em `KEYCLOAK_ADMIN_PASSWORD` (realm `master`)
- **Dashboard Admin**: `admin` (role: `admin` — acesso total, configurações e gestão)
- **Dashboard Analista**: `analyst` (role: `analyst` — operação, incidentes e simulações)
- **Dashboard Auditor**: `auditor` (role: `auditor` — visualização estrita de governança/métricas, sem mutações)
- **Clientes da Loja (Banco Local SQLite)**: `cliente1` / `lab123`, `cliente2` / `lab123`
- **Grafana**: login via botão "Keycloak SSO" ou credenciais administrativas definidas em `GRAFANA_ADMIN_PASSWORD`

Os três usuários do Dashboard são opcionais. Para criá-los em um ambiente novo, defina `BOOTSTRAP_DEMO_USERS=true` e informe as três variáveis `KEYCLOAK_*_USER_PASSWORD` no `.env`. O bootstrap preserva as credenciais de contas que já existem.

A seção **Triagem** persiste e agrupa alertas antes da conversão em incidente. Ela aplica políticas versionadas, atribui responsáveis do Keycloak, guarda evidências cifradas e oferece investigação somente leitura com o **Gopher AI**. A arquitetura e as APIs estão descritas em [docs/implementacao-triagem-gopher-ai.md](docs/implementacao-triagem-gopher-ai.md).

A sessão opaca do Dashboard dura uma hora por padrão. Ajuste `DASHBOARD_SESSION_TTL` no `.env` com uma duração aceita pelo Go, como `30m`, `1h` ou `8h`.

Na primeira inicialização, o bootstrap do Keycloak pode levar até três minutos enquanto o banco é criado e o realm é importado. O Compose tenta o bootstrap novamente em caso de falha transitória. O cliente `dashboard-app` recebe automaticamente o escopo OIDC `basic`, necessário para incluir o identificador `sub` nos tokens e completar o SSO.

## Arquitetura de Identidade e Serviços

~~~mermaid
flowchart TD
  subgraph Workforce ["Força de Trabalho Interna (SSO)"]
    Admin["Admin"]
    Analyst["Analista"]
    Auditor["Auditor"]
  end

  subgraph IAM ["IAM / SSO"]
    Keycloak["Keycloak (8085)<br/>Realm: mercadogo-internal<br/>OIDC + PKCE S256"]
  end

  subgraph DashboardApp ["Dashboard Independente (8081)"]
    DashSvc["cmd/dashboard<br/>APIs /api/v1/*<br/>Sessões OidC Opacas"]
    DashDB[(PostgreSQL<br/>dashboard_db)]
  end

  subgraph StoreApp ["Loja E-commerce (8080)"]
    StoreSvc["MercadoGO Core<br/>Autenticação Clientes (bcrypt)"]
    StoreDB[(SQLite<br/>ecommerce.db)]
  end

  subgraph Obs ["Observabilidade"]
    Prometheus["Prometheus (9090)"]
    Grafana["Grafana (3000)"]
    Blackbox["Blackbox Exporter"]
  end

  Workforce -->|OIDC PKCE| Keycloak
  DashSvc -->|Validação JWKS| Keycloak
  DashSvc -->|Persistência e Auditoria| DashDB
  DashSvc -->|Métricas / Coleta Segura| StoreSvc
  DashSvc -->|PromQL / Alertas| Prometheus
  StoreSvc -->|Exposição /metrics| Prometheus
  StoreSvc -->|Healthcheck| Blackbox
  DashSvc -->|Healthcheck| Blackbox
  Prometheus --> Grafana
~~~

### Segurança e Governança
1. **OIDC / PKCE Estrito**: Autenticação corporativa com validação criptográfica RSA-256 via JWKS do Keycloak (sem fallback insecure `ParseUnverified`), nonce e PKCE (`S256`).
2. **Sessões Opacas no Servidor**: O navegador recebe apenas um identificador de sessão opaco em cookie `HttpOnly`, `SameSite=Lax` e `Secure` quando TLS ativo. Nenhum token JWT é armazenado em cookie no navegador.
3. **Controle Baseado em Papéis (RBAC)**:
   - `admin`: Permissões `read`, `operate`, `admin`.
   - `analyst`: Permissões `read`, `operate` (incidentes, ações, simulações).
   - `auditor`: Permissão `read` estrita (bloqueio de mutações e botão de simulação).
4. **Trilha Estruturada de Auditoria**: Tabela `audit_events` no PostgreSQL registra acessos, logins, logouts, alterações de estado e negações de permissão.
5. **Decoplamento Completo**: A loja (8080) é uma fonte monitorada com SQLite próprio; o dashboard (8081) tem ciclo de vida, rotas `/api/v1/*` e PostgreSQL (`dashboard_db`) dedicados.

### Ambiente e proteção

O dashboard organiza serviços, hosts, proteção de endpoints e identidade em cards
com estado da coleta e filtros por categoria. As fontes de entrada são cadastradas
em **Integrações → Adicionar fonte**; notificações Discord/Slack continuam na área
de saída. Estão disponíveis SentinelOne e SecuritySnares (API key), além de
BeyondTrust Password Safe e PRA (Client ID + Client Secret). A coleta é de leitura,
com segredos criptografados e ciclo de 5 minutos. Serviços locais abrem indicadores
em modal, e cada integração mostra diagnósticos por operação da API.

Veja [configuração, cobertura e atualização no Windows](docs/ambiente-protecao.md).
