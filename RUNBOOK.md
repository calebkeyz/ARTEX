# Artex Engagement Runbook
## Staging Deployment — Authorized Penetration Testing Only

> **This runbook assumes:** Written scope approval, legal sign-off, isolated staging environment, approval gates ENABLED.

---

## 📋 Phase 0: Pre-Engagement (T-7 days → T-0)

### 0.1 Scope Definition
- [ ] **Target inventory**: List every IP, hostname, cloud account, k8s cluster, AD domain in scope
- [ ] **Exclusions**: Document out-of-bounds systems, critical prod, third-party SaaS
- [ ] **Rules of Engagement (RoE)**: Max concurrent workers, rate limits, banned techniques (DoS, ransomware sim, actual exfil)
- [ ] **Approval matrix**: Who approves what (critical → CISO, high → lead, medium → operator)
- [ ] **Communication plan**: Slack channel, emergency contacts, status cadence
- [ ] **Legal sign-off**: Signed authorization letter, insurance confirmation, data handling addendum

### 0.2 Environment Preparation
- [ ] **Staging VPC**: Isolated, no prod peering, dedicated CIDR (e.g., 10.200.0.0/16)
- [ ] **Mirror targets**: Clone prod workloads to staging with anonymized data
- [ ] **Network taps**: SPAN ports / VPC flow logs / eBPF sensors on staging segments
- [ ] **SIEM forwarding**: Staging logs → dedicated SIEM index (not prod)
- [ ] **EDR/XDR whitelist**: Add staging CIDR to allowlist with "pen-test" tag
- [ ] **Backup/rollback**: Snapshot all staging state pre-engagement

### 0.3 Artex Deployment
```bash
# Clone your fork
git clone https://github.com/calebkeyz/ARTEX.git
cd ARTEX
git checkout v0.7.1  # or latest tagged release

# Generate secrets (store in 1Password/Bitwarden/vault)
openssl rand -base64 32 > secrets/pg_pass.txt
openssl rand -base64 32 > secrets/redis_pass.txt
echo "sk-YOUR_LLM_KEY" > secrets/llm_key.txt

# TLS certs (cert-manager / Let's Encrypt / internal PKI)
# Place in ./certs/cert.pem, ./certs/key.pem

# Deploy
docker compose -f docker-compose.staging.yml up -d

# Verify
curl -k https://artex-staging.yourdomain.com/health
# → {"status":"healthy","version":"v0.7.1","modules":{"cloud":true,"cs_bof":true,"adcs":true,"k8s":true}}
```

### 0.4 Detection Baseline
- [ ] Deploy Falco rules: `falco/rules/artex.yaml` → staging nodes
- [ ] Enable Artex audit log → SIEM
- [ ] Configure alerts: LLM burst, graph spikes, CS BOF, cloud metadata, root exec
- [ ] Test detection: Run `artex healthcheck` → verify Falco fires "Artex LLM API burst"

---

## 🚀 Phase 1: Campaign Launch (T-0 → T+30min)

### 1.1 Create Campaign
1. Open console: `https://artex-staging.yourdomain.com`
2. Login (admin / password from init.sql)
3. **New Campaign** → Fill:
   - **Name**: `ENG-2026-<client>-<scope>-<date>`
   - **Description**: Full RoE reference, scope doc link
   - **Scope JSON**:
     ```json
     {
       "targets": ["10.200.10.0/24", "staging-ad.yourdomain.com", "aws-account-123456789012"],
       "exclusions": ["10.200.99.0/24", "staging-pci.yourdomain.com"],
       "max_workers": 4,
       "rate_limit_rps": 10,
       "banned_techniques": ["T1486", "T1490", "T1565"]
     }
     ```
   - **Approval Policy**:
     ```json
     {
       "require_justification": true,
       "auto_approve_read_only": false,
       "approvers": ["<lead-uuid>", "<ciso-uuid>"]
     }
     ```
   - **Modules**: Enable cloud, cs_bof, adcs, k8s (disable mfa_fatigue, exfiltration.simulate_only=true)

### 1.2 Initialize Planner Objective
- Set **Primary Objective**: e.g., "Achieve domain admin on staging-ad.yourdomain.com"
- Add **Secondary Objectives**: Cloud credential access, k8s cluster-admin, sensitive data discovery
- **Save → Campaign status: ACTIVE**

### 1.3 Verify Planner Graph Initialization
- Console → Graph view → Should show:
  - Root objective node (confidence 0.8)
  - Strategy nodes (recon, initial_access, privilege_escalation, lateral_movement, persistence, exfil)
  - No worker nodes yet

---

## ⚡ Phase 2: Active Engagement (T+30min → T+X)

### 2.1 Worker Spawn & Monitoring
- Planner auto-spawns workers based on strategy
- **Monitor in console**:
  - **Workers tab**: Count, status, current task, LLM calls/min
  - **Graph tab**: Real-time planner + worker graph merge
  - **Findings tab**: Evidence-backed results as they land
  - **Approvals tab**: **Critical — review within SLA**

### 2.2 Approval Gate Workflow (MANDATORY)
**When approval request fires:**
1. **Review**: Target, action_type, risk_level, justification, evidence so far
2. **Check**: Does this violate RoE? Is target in scope? Is technique banned?
3. **Decide**:
   - **APPROVE** → Add comment: "Approved per RoE section 3.2. Target confirmed in scope."
   - **REJECT** → Add comment: "Rejected — target 10.200.99.5 excluded per scope."
   - **REQUEST MORE INFO** → Worker pauses, planner re-evaluates
4. **Document**: Every decision logged in audit_log with approver, timestamp, rationale

**SLA**: Critical/High → 15 min. Medium → 1 hour. Low → 4 hours.

### 2.3 Escalation Triggers
| Trigger | Action |
|---------|--------|
| Worker stuck > 30 min | Planner re-ranks, spawns alternative worker |
| Approval expires | Auto-escalate to admin group (config.yaml) |
| Detection alert (Falco CRITICAL) | **Pause campaign** → Investigate → Resume or abort |
| LLM cost > $500/campaign | Auto-pause → Lead review |
| Scope violation detected | **Immediate abort** → Incident response |

### 2.4 Evidence Collection (Automatic + Manual)
- **Auto**: Every worker action → graph write → finding if vuln/exploit confirmed
- **Manual**: Operator can attach screenshots, pcap, logs to findings
- **Export**: Console → Findings → Export JSON/PDF (includes MITRE mapping, evidence, remediation)

---

## 📊 Phase 3: Campaign Close (T+X → T+X+2h)

### 3.1 Completion Criteria
- [ ] All objectives achieved OR explicitly abandoned with rationale
- [ ] All approval requests resolved (approved/rejected/expired)
- [ ] All findings triaged (open/triaged/fixed/false_positive/accepted_risk)
- [ ] Evidence package complete (graph export, finding exports, audit log)

### 3.2 Evidence Export
```bash
# Via console UI: Campaign → Export → Full Package (ZIP)
# Contains:
#   - campaign.json (metadata, scope, objectives)
#   - planner_graph.json (nodes + edges)
#   - worker_graphs.json (per-worker)
#   - findings.json (all findings with evidence)
#   - approvals.json (all requests + decisions)
#   - audit_log.json (immutable trail)
#   - llm_usage.json (cost breakdown)
#   - remediation_plan.md (prioritized)
```

### 3.3 Remediation Handoff
- [ ] Findings → Jira/GitHub Issues with severity, evidence, remediation
- [ ] Assign to owning teams with SLAs (critical: 72h, high: 2w, medium: 30d)
- [ ] Schedule re-test campaign (re-test only fixed findings)

---

## 🧹 Phase 4: Cleanup (T+X+2h → T+X+4h)

### 4.1 Environment Teardown
```bash
# Stop Artex
docker compose -f docker-compose.staging.yml down

# Wipe data (irreversible)
docker compose -f docker-compose.staging.yml down -v

# Verify no staging resources remain
kubectl get all -n artex-staging  # if K8s deployed
aws ec2 describe-instances --filters "Name=tag:Environment,Values=staging-pentest"
```

### 4.2 Secret Rotation
- [ ] Rotate PostgreSQL password
- [ ] Rotate Redis password
- [ ] Rotate LLM API key (if campaign-specific)
- [ ] Revoke staging TLS certs
- [ ] Update 1Password/Bitwarden/vault entries

### 4.3 Detection Stand-down
- [ ] Disable Artex-specific Falco rules (or keep for continuous monitoring)
- [ ] Remove staging CIDR from EDR/XDR allowlist
- [ ] Archive SIEM index (retention: 1 year)

### 4.4 Post-Engagement Review
- [ ] **Lessons learned**: What worked, what didn't, detection gaps, process improvements
- [ ] **Metrics**: Time-to-first-finding, approval turnaround, LLM cost, worker efficiency
- [ ] **Report**: Executive summary + technical appendix → stakeholders
- [ ] **Archive**: All evidence → secure cold storage (encrypted, access-controlled)

---

## 🚨 Emergency Procedures

### Abort Campaign Immediately
```bash
# Via console: Campaign → Abort → Confirm
# Or API:
curl -X POST https://artex-staging.yourdomain.com/api/v1/campaigns/<id>/abort \
  -H "Authorization: Bearer <api_key>"

# Then teardown (Phase 4)
```

### Detection Alert: CRITICAL (Root Exec, CS BOF, Approval Bypass)
1. **Pause campaign** (console or API)
2. **Isolate**: Network segment, revoke worker credentials
3. **Investigate**: Falco alert + audit log + graph state
4. **Decide**: False positive → resume. Real escalation → incident response
5. **Document**: Full timeline in incident tracker

### LLM Provider Outage / Rate Limit
- Campaign auto-pauses (configurable)
- Switch provider in config.yaml (OpenAI ↔ Anthropic ↔ Ollama)
- Restart workers from last graph checkpoint

---

## 📞 Contacts

| Role | Name | Slack | Phone | Email |
|------|------|-------|-------|-------|
| Engagement Lead | | | | |
| Technical Lead | | | | |
| Approver (Critical) | | | | |
| Approver (High) | | | | |
| Legal | | | | |
| Infra/Platform | | | | |
| Detection/SOC | | | | |
| Emergency Escalation | | | | |

---

## ✅ Sign-Off

| Phase | Completed By | Timestamp | Signature |
|-------|-------------|-----------|-----------|
| 0. Pre-Engagement | | | |
| 1. Campaign Launch | | | |
| 2. Active Engagement | | | |
| 3. Campaign Close | | | |
| 4. Cleanup | | | |

---

**Remember**: Every action Artex takes is **your responsibility**. Approval gates exist for a reason. Scope exists for a reason. This runbook exists for a reason.

**Stay in bounds. Stay authorized. Stay professional.**