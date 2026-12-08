-- =============================================================================
-- Artex Database Schema — PostgreSQL 16+
-- =============================================================================
-- Extensions
-- =============================================================================
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- =============================================================================
-- Core Tables
-- =============================================================================

-- Users & RBAC
CREATE TABLE users (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username        VARCHAR(64) NOT NULL UNIQUE,
    email           VARCHAR(255) NOT NULL UNIQUE,
    password_hash   VARCHAR(255) NOT NULL,          -- argon2id
    role            VARCHAR(32) NOT NULL DEFAULT 'operator',  -- admin, operator, viewer
    mfa_enabled     BOOLEAN NOT NULL DEFAULT false,
    mfa_secret      VARCHAR(255),
    last_login      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_users_email ON users(email);
CREATE INDEX idx_users_role ON users(role);

-- API Keys (for CI/CD, external integrations)
CREATE TABLE api_keys (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            VARCHAR(128) NOT NULL,
    key_hash        VARCHAR(255) NOT NULL,          -- sha256(key)
    prefix          VARCHAR(16) NOT NULL,           -- first 8 chars for identification
    scopes          TEXT[] NOT NULL DEFAULT '{}',   -- read:campaigns, write:campaigns, admin
    expires_at      TIMESTAMPTZ,
    last_used_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_api_keys_user ON api_keys(user_id);
CREATE INDEX idx_api_keys_prefix ON api_keys(prefix);

-- Campaigns (top-level engagement)
CREATE TABLE campaigns (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name            VARCHAR(255) NOT NULL,
    description     TEXT,
    scope           JSONB NOT NULL DEFAULT '{}',    -- targets, exclusions, rules
    status          VARCHAR(32) NOT NULL DEFAULT 'draft',  -- draft, active, paused, completed, archived
    owner_id        UUID NOT NULL REFERENCES users(id),
    approval_policy JSONB NOT NULL DEFAULT '{}',    -- require_justification, auto_approve_read_only, approvers[]
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_campaigns_owner ON campaigns(owner_id);
CREATE INDEX idx_campaigns_status ON campaigns(status);
CREATE INDEX idx_campaigns_scope ON campaigns USING GIN (scope);

-- Planner Graph Memory (strategic layer)
CREATE TABLE planner_graph (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    node_type       VARCHAR(64) NOT NULL,           -- objective, strategy, tactic, technique, asset, credential, finding
    node_id         VARCHAR(128) NOT NULL,          -- stable identifier within graph
    label           VARCHAR(255) NOT NULL,
    properties      JSONB NOT NULL DEFAULT '{}',    -- flexible attributes
    confidence      REAL NOT NULL DEFAULT 0.5,      -- 0.0 - 1.0
    source          VARCHAR(32) NOT NULL,           -- planner, worker, manual, external
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_planner_graph_campaign ON planner_graph(campaign_id);
CREATE INDEX idx_planner_graph_type ON planner_graph(node_type);
CREATE INDEX idx_planner_graph_node_id ON planner_graph(campaign_id, node_id);
CREATE INDEX idx_planner_graph_props ON planner_graph USING GIN (properties);

-- Planner Graph Edges (relationships)
CREATE TABLE planner_graph_edges (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    source_node_id  VARCHAR(128) NOT NULL,
    target_node_id  VARCHAR(128) NOT NULL,
    edge_type       VARCHAR(64) NOT NULL,           -- leads_to, requires, discovers, exploits, contains, mitigates
    weight          REAL NOT NULL DEFAULT 1.0,
    properties      JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_planner_edges_campaign ON planner_graph_edges(campaign_id);
CREATE INDEX idx_planner_edges_source ON planner_graph_edges(campaign_id, source_node_id);
CREATE INDEX idx_planner_edges_target ON planner_graph_edges(campaign_id, target_node_id);
CREATE INDEX idx_planner_edges_type ON planner_graph_edges(edge_type);

-- Worker Graph Memory (tactical layer — per worker)
CREATE TABLE worker_graphs (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    worker_id       VARCHAR(64) NOT NULL,           -- worker identifier
    node_type       VARCHAR(64) NOT NULL,           -- host, service, vuln, cred, session, file, process
    node_id         VARCHAR(128) NOT NULL,
    label           VARCHAR(255) NOT NULL,
    properties      JSONB NOT NULL DEFAULT '{}',
    confidence      REAL NOT NULL DEFAULT 0.5,
    source          VARCHAR(32) NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_worker_graphs_campaign ON worker_graphs(campaign_id);
CREATE INDEX idx_worker_graphs_worker ON worker_graphs(campaign_id, worker_id);
CREATE INDEX idx_worker_graphs_type ON worker_graphs(node_type);
CREATE INDEX idx_worker_graphs_node_id ON worker_graphs(campaign_id, worker_id, node_id);
CREATE INDEX idx_worker_graphs_props ON worker_graphs USING GIN (properties);

-- Worker Graph Edges
CREATE TABLE worker_graph_edges (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    worker_id       VARCHAR(64) NOT NULL,
    source_node_id  VARCHAR(128) NOT NULL,
    target_node_id  VARCHAR(128) NOT NULL,
    edge_type       VARCHAR(64) NOT NULL,
    weight          REAL NOT NULL DEFAULT 1.0,
    properties      JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_worker_edges_campaign ON worker_graph_edges(campaign_id);
CREATE INDEX idx_worker_edges_worker ON worker_graph_edges(campaign_id, worker_id);
CREATE INDEX idx_worker_edges_source ON worker_graph_edges(campaign_id, worker_id, source_node_id);
CREATE INDEX idx_worker_edges_target ON worker_graph_edges(campaign_id, worker_id, target_node_id);

-- Findings (evidence-backed results)
CREATE TABLE findings (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    planner_node_id UUID REFERENCES planner_graph(id),
    worker_graph_id UUID REFERENCES worker_graphs(id),
    title           VARCHAR(255) NOT NULL,
    description     TEXT NOT NULL,
    severity        VARCHAR(16) NOT NULL,           -- critical, high, medium, low, info
    cvss_vector     VARCHAR(255),
    cvss_score      REAL,
    mitre_techniques TEXT[] NOT NULL DEFAULT '{}',  -- T1059.001, T1003.001, etc.
    evidence        JSONB NOT NULL DEFAULT '{}',    -- commands, output, screenshots, logs
    remediation     TEXT,
    references      TEXT[] NOT NULL DEFAULT '{}',
    status          VARCHAR(32) NOT NULL DEFAULT 'open',  -- open, triaged, fixed, false_positive, accepted_risk
    assignee_id     UUID REFERENCES users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_findings_campaign ON findings(campaign_id);
CREATE INDEX idx_findings_severity ON findings(severity);
CREATE INDEX idx_findings_status ON findings(status);
CREATE INDEX idx_findings_mitre ON findings USING GIN (mitre_techniques);
CREATE INDEX idx_findings_evidence ON findings USING GIN (evidence);

-- Approval Requests (human-in-the-loop gates)
CREATE TABLE approval_requests (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    worker_id       VARCHAR(64) NOT NULL,
    action_type     VARCHAR(64) NOT NULL,           -- exploit, lateral_move, privilege_escalation, data_access, persistence, exfiltration
    target          VARCHAR(255) NOT NULL,
    description     TEXT NOT NULL,
    risk_level      VARCHAR(16) NOT NULL,           -- critical, high, medium, low
    justification   TEXT,                           -- operator justification
    requested_by    UUID NOT NULL REFERENCES users(id),
    approvers       UUID[] NOT NULL DEFAULT '{}',   -- required approvers
    approvals       JSONB NOT NULL DEFAULT '{}',    -- {approver_id: {approved: bool, comment: str, at: timestamp}}
    status          VARCHAR(32) NOT NULL DEFAULT 'pending',  -- pending, approved, rejected, expired
    expires_at      TIMESTAMPTZ NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_approvals_campaign ON approval_requests(campaign_id);
CREATE INDEX idx_approvals_status ON approval_requests(status);
CREATE INDEX idx_approvals_approvers ON approval_requests USING GIN (approvers);

-- Audit Log (immutable, append-only)
CREATE TABLE audit_log (
    id              BIGSERIAL PRIMARY KEY,
    campaign_id     UUID REFERENCES campaigns(id) ON DELETE SET NULL,
    user_id         UUID REFERENCES users(id) ON DELETE SET NULL,
    actor_type      VARCHAR(32) NOT NULL,           -- user, worker, planner, system
    actor_id        VARCHAR(128) NOT NULL,
    action          VARCHAR(64) NOT NULL,           -- campaign.create, approval.request, finding.create, graph.write, config.change
    resource_type   VARCHAR(64),
    resource_id     VARCHAR(128),
    details         JSONB NOT NULL DEFAULT '{}',
    ip_address      INET,
    user_agent      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_audit_campaign ON audit_log(campaign_id);
CREATE INDEX idx_audit_user ON audit_log(user_id);
CREATE INDEX idx_audit_action ON audit_log(action);
CREATE INDEX idx_audit_created ON audit_log(created_at DESC);
CREATE INDEX idx_audit_actor ON audit_log(actor_type, actor_id);

-- LLM Usage Tracking (cost control)
CREATE TABLE llm_usage (
    id              BIGSERIAL PRIMARY KEY,
    campaign_id     UUID REFERENCES campaigns(id) ON DELETE SET NULL,
    worker_id       VARCHAR(64),
    model           VARCHAR(64) NOT NULL,
    provider        VARCHAR(32) NOT NULL,
    prompt_tokens   INTEGER NOT NULL,
    completion_tokens INTEGER NOT NULL,
    total_tokens    INTEGER NOT NULL,
    estimated_cost  NUMERIC(10,6) NOT NULL,         -- USD
    request_type    VARCHAR(32) NOT NULL,           -- planner, worker, summary, classification
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX idx_llm_campaign ON llm_usage(campaign_id);
CREATE INDEX idx_llm_created ON llm_usage(created_at DESC);

-- Module Configurations (per-campaign module toggles)
CREATE TABLE module_configs (
    id              UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    campaign_id     UUID NOT NULL REFERENCES campaigns(id) ON DELETE CASCADE,
    module_name     VARCHAR(64) NOT NULL,           -- cloud, cs_bof, adcs, k8s, mcp
    enabled         BOOLEAN NOT NULL DEFAULT true,
    config          JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (campaign_id, module_name)
);

-- =============================================================================
-- Default Admin User (password set via env var at deploy time)
-- =============================================================================
-- INSERT INTO users (username, email, password_hash, role)
-- VALUES ('artex', 'admin@artex.local', '$argon2id$v=19$m=65536,t=3,p=4$...', 'admin');
-- Password hash generated by: argon2id -m 65536 -t 3 -p 4 -l 32 -e <password>

-- =============================================================================
-- Helpful Views
-- =============================================================================
CREATE VIEW campaign_summary AS
SELECT
    c.id,
    c.name,
    c.status,
    c.owner_id,
    u.username AS owner_name,
    COUNT(DISTINCT f.id) AS finding_count,
    COUNT(DISTINCT f.id) FILTER (WHERE f.severity IN ('critical','high')) AS critical_high_count,
    c.started_at,
    c.completed_at,
    c.created_at
FROM campaigns c
JOIN users u ON c.owner_id = u.id
LEFT JOIN findings f ON f.campaign_id = c.id
GROUP BY c.id, u.username;

CREATE VIEW approval_pending AS
SELECT
    ar.id,
    ar.campaign_id,
    c.name AS campaign_name,
    ar.action_type,
    ar.target,
    ar.risk_level,
    ar.requested_by,
    u.username AS requester_name,
    ar.expires_at,
    ar.created_at
FROM approval_requests ar
JOIN campaigns c ON ar.campaign_id = c.id
JOIN users u ON ar.requested_by = u.id
WHERE ar.status = 'pending' AND ar.expires_at > now();

-- =============================================================================
-- Row Level Security (enable for multi-tenant deployments)
-- =============================================================================
-- ALTER TABLE campaigns ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY campaign_owner ON campaigns USING (owner_id = current_user_id());
-- ... repeat for all tables