//! Unified Defense-Side Exposure & Attack-Graph Engine with Top-K Choke-Point Pruning (v1.1.4).
//!
//! Correlates verified evidence across SAST, Dependency CVE/CISA KEV, IaC, MCP/AI Agent configs,
//! Live Host/Network Harness, Multi-Host Fleet SSH snapshots, and Streaming Log Forensics into a
//! deterministic, 100% offline (`NET TX: 0 B`), read-only causal exposure graph.
//!
//! Hard Security Invariants:
//! 1. Strict Air-Gapped & Read-Only execution (`net_tx_bytes == 0`, zero network or mutating I/O).
//! 2. Zero Hallucination: only verified, non-false-positive findings are ingested; every node,
//!    edge, attack path, and choke-point recommendation is anchored to real finding evidence
//!    (`alert_id`, `file_path:line`, `host_target`, or log stream anchor).
//! 3. Cycle-Safe & Bounded: simple-path DFS enforces a strict recursion stack `visited` set,
//!    bounded depth (`DEFAULT_MAX_PATH_DEPTH = 6`), and path caps (`MAX_ATTACK_PATHS = 64`).
//! 4. Deterministic: all collections use canonical sorted keys so identical inputs always yield
//!    identical graph topology, risk scores, choke-point rankings, and rendered outputs.

use crate::fleet::{FleetCorrelationKind, FleetHostStatus, FleetReport};
use crate::log_forensics::{LogAlertCategory, LogForensicReport};
use crate::models::{
    AlertSourceKind, ComplianceTag, EvidenceSnippet, RemediationDiff, ScanSummary, Severity, Tier,
    VerificationStatus, VerifiedAlert,
};
use crate::network_harness::{
    HarnessReport, HarnessSeverity, HarnessVerificationStatus, HIGH_RISK_PORTS,
};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Write as FmtWrite};

/// Maximum number of prioritized attack paths retained in an `ExposureGraphReport`.
pub const MAX_ATTACK_PATHS: usize = 64;

/// Default maximum edge depth explored when enumerating simple attack paths.
pub const DEFAULT_MAX_PATH_DEPTH: usize = 6;

/// Default number of Top-K choke points returned when callers omit a custom `K`.
pub const DEFAULT_TOP_K_CHOKE_POINTS: usize = 5;

/// Upper bound on raw candidate paths collected during DFS to guarantee sub-10ms execution.
const MAX_RAW_CANDIDATE_PATHS: usize = 2_048;

/// Maximum number of attack-path alerts emitted by `exposure_graph_to_verified_alerts`.
const MAX_EXPORTED_PATH_ALERTS: usize = 16;

/// Classification of an entity node in the defense-side exposure graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntityNodeKind {
    /// Publicly reachable port (`0.0.0.0`), Nginx/Ingress, GitHub Actions trigger, exposed `http://` MCP.
    ExternalEntrypoint,
    /// SSH host, container, runtime service, or code workspace.
    WorkloadOrHost,
    /// Vulnerable source file (SAST) or software package carrying a CVE / CISA KEV.
    CodeOrPackage,
    /// MCP server or AI agent tool with unsafe configuration, poisoning, or broad privileges.
    McpToolOrAgent,
    /// Brute-forced/sprayed account, leaked secret, credential, IAM role, or token.
    IdentityOrSecret,
    /// External attacking IP, C2/DGA domain, or active canary tripper.
    AttackerIndicator,
    /// Protected Crown-Jewel asset (DB, Key Vault, `pg_hba.conf`, root/admin host, secret store).
    CrownJewel,
}

impl EntityNodeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EntityNodeKind::ExternalEntrypoint => "external_entrypoint",
            EntityNodeKind::WorkloadOrHost => "workload_or_host",
            EntityNodeKind::CodeOrPackage => "code_or_package",
            EntityNodeKind::McpToolOrAgent => "mcp_tool_or_agent",
            EntityNodeKind::IdentityOrSecret => "identity_or_secret",
            EntityNodeKind::AttackerIndicator => "attacker_indicator",
            EntityNodeKind::CrownJewel => "crown_jewel",
        }
    }

    pub fn display_badge(&self) -> &'static str {
        match self {
            EntityNodeKind::ExternalEntrypoint => "ENTRY",
            EntityNodeKind::WorkloadOrHost => "HOST",
            EntityNodeKind::CodeOrPackage => "CODE/PKG",
            EntityNodeKind::McpToolOrAgent => "MCP/AI",
            EntityNodeKind::IdentityOrSecret => "IDENT",
            EntityNodeKind::AttackerIndicator => "ATTACKER",
            EntityNodeKind::CrownJewel => "CROWN",
        }
    }

    fn is_source(self) -> bool {
        matches!(
            self,
            EntityNodeKind::AttackerIndicator | EntityNodeKind::ExternalEntrypoint
        )
    }
}

impl fmt::Display for EntityNodeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Concrete entity node anchored to real observed evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityNode {
    /// Canonical deterministic node identifier (e.g., `entry:iac:nginx.conf`, `pkg:openssl@1.1.1`).
    pub id: String,
    pub kind: EntityNodeKind,
    pub label: String,
    pub severity: Severity,
    #[serde(default)]
    pub crown_jewel: bool,
    #[serde(default)]
    pub is_cisa_kev: bool,
    #[serde(default)]
    pub source_anchors: Vec<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
}

/// Directed causal relationship connecting two entities in the exposure graph.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CausalEdgeKind {
    /// Entrypoint exposes a workload, code endpoint, or MCP server.
    Exposes,
    /// Workload depends on a vulnerable package (CVE / CISA KEV).
    DependsOnVulnerable,
    /// Workload or MCP tool executes with elevated privilege / identity.
    ExecutesWithPrivilege,
    /// Code, MCP tool, or identity can access secrets or Crown-Jewel data.
    AccessesSecretOrData,
    /// External attacker indicator actively targets an entrypoint, workload, or identity.
    Targets,
    /// Lateral movement / pivot path from Workload A to Workload B.
    PivotsTo,
    /// Active attacker or host triggered a registered canary/honeytoken trap.
    TriggersCanary,
}

impl CausalEdgeKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            CausalEdgeKind::Exposes => "exposes",
            CausalEdgeKind::DependsOnVulnerable => "depends_on_vulnerable",
            CausalEdgeKind::ExecutesWithPrivilege => "executes_with_privilege",
            CausalEdgeKind::AccessesSecretOrData => "accesses_secret_or_data",
            CausalEdgeKind::Targets => "targets",
            CausalEdgeKind::PivotsTo => "pivots_to",
            CausalEdgeKind::TriggersCanary => "triggers_canary",
        }
    }

    pub fn stage_label(&self) -> &'static str {
        match self {
            CausalEdgeKind::Exposes => "External Exposure",
            CausalEdgeKind::DependsOnVulnerable => "Vulnerable Dependency",
            CausalEdgeKind::ExecutesWithPrivilege => "Privilege Execution",
            CausalEdgeKind::AccessesSecretOrData => "Crown-Jewel / Data Access",
            CausalEdgeKind::Targets => "Active Attacker Targeting",
            CausalEdgeKind::PivotsTo => "Lateral Movement Pivot",
            CausalEdgeKind::TriggersCanary => "Canary Tripwire Activated",
        }
    }
}

impl fmt::Display for CausalEdgeKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Directed causal edge anchored to a real rule ID, rationale, and HITL remediation hint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalEdge {
    pub from: String,
    pub to: String,
    pub kind: CausalEdgeKind,
    /// Exploitation cost (lower = more dangerous: `1` Critical/KEV/Canary/0.0.0.0, `2` High, `4` Medium, `6` Low).
    pub weight: u32,
    pub evidence_rule_id: String,
    pub rationale: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mitre_attack: Option<String>,
    pub remediation_hint: String,
}

/// End-to-end directed simple attack path from an entry/attacker node to a sensitive target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttackPath {
    pub id: String,
    pub entry_node_id: String,
    pub target_node_id: String,
    pub node_ids: Vec<String>,
    pub edge_rules: Vec<String>,
    /// Deterministic risk score in `0..=100`.
    pub risk_score: u32,
    pub severity: Severity,
    pub summary: String,
    #[serde(default)]
    pub mitre_chain: Vec<String>,
}

/// Prioritized remediation choke point selected by greedy hitting-set path-breaking cover.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChokePoint {
    pub rank: usize,
    pub node_id: String,
    pub label: String,
    pub kind: EntityNodeKind,
    /// Number of attack paths eliminated when this node is remediated/blocked.
    pub paths_broken: usize,
    /// Sum of `risk_score` across the attack paths broken by this choke point.
    pub total_risk_reduced: u32,
    /// Percentage (`0.0..=100.0`) of total detected `AttackPath`s broken by this choke point.
    pub coverage_pct: f32,
    pub primary_rule_id: String,
    /// Read-only HITL remediation instruction grounded in the originating finding.
    pub recommended_fix: String,
}

/// Unified incident dossier grouping correlated attack paths and active threat signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IncidentCase {
    pub case_id: String,
    pub title: String,
    pub severity: Severity,
    pub stages_observed: Vec<String>,
    pub affected_nodes: Vec<String>,
    pub attack_path_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_choke_point: Option<String>,
}

/// Complete defense-side exposure graph analysis report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExposureGraphReport {
    pub generated_at: String,
    pub workspace_or_scope: String,
    pub nodes: Vec<EntityNode>,
    pub edges: Vec<CausalEdge>,
    pub attack_paths: Vec<AttackPath>,
    pub choke_points: Vec<ChokePoint>,
    pub incident_cases: Vec<IncidentCase>,
    pub external_entrypoints: usize,
    pub crown_jewels: usize,
    pub active_attacker_signals: usize,
    /// Strict air-gapped invariant: always `0`.
    pub net_tx_bytes: u64,
}

#[derive(Debug, Clone)]
struct NodeRemediation {
    severity: Severity,
    rule_id: String,
    fix: String,
    is_direct_finding: bool,
}

/// Deterministic offline builder that ingests heterogeneous VAegis reports into a unified graph.
#[derive(Debug, Clone)]
pub struct ExposureGraphBuilder {
    scope: String,
    max_depth: usize,
    nodes: BTreeMap<String, EntityNode>,
    edges: BTreeMap<(String, String, CausalEdgeKind, String), CausalEdge>,
    node_fixes: BTreeMap<String, NodeRemediation>,
    attacker_hosts: BTreeMap<String, BTreeSet<String>>,
    host_addresses: BTreeMap<String, String>,
}

impl ExposureGraphBuilder {
    /// Creates a new empty builder scoped to a workspace path, cluster name, or engagement label.
    pub fn new(scope: impl Into<String>) -> Self {
        let raw = scope.into();
        let trimmed = raw.trim();
        let scope = if trimmed.is_empty() {
            "workspace".to_string()
        } else {
            trimmed.to_string()
        };
        Self {
            scope,
            max_depth: DEFAULT_MAX_PATH_DEPTH,
            nodes: BTreeMap::new(),
            edges: BTreeMap::new(),
            node_fixes: BTreeMap::new(),
            attacker_hosts: BTreeMap::new(),
            host_addresses: BTreeMap::new(),
        }
    }

    /// Overrides the maximum edge depth used during bounded simple-path search (`1..=12`).
    pub fn with_max_depth(mut self, max_depth: usize) -> Self {
        self.max_depth = max_depth.clamp(1, 12);
        self
    }

    /// Inserts or merges an `EntityNode` deterministically (preserving highest severity and all anchors).
    pub fn add_node(&mut self, node: EntityNode) -> &mut Self {
        self.upsert_node(node);
        self
    }

    /// Inserts or merges a `CausalEdge` deterministically (keeping lowest exploitation weight).
    pub fn add_edge(&mut self, edge: CausalEdge) -> &mut Self {
        if edge.from == edge.to {
            return self;
        }
        let key = (
            edge.from.clone(),
            edge.to.clone(),
            edge.kind,
            edge.evidence_rule_id.clone(),
        );
        match self.edges.get_mut(&key) {
            Some(existing) => {
                if edge.weight < existing.weight {
                    existing.weight = edge.weight;
                }
                if existing.mitre_attack.is_none() && edge.mitre_attack.is_some() {
                    existing.mitre_attack = edge.mitre_attack;
                }
                if existing.remediation_hint.trim().is_empty()
                    && !edge.remediation_hint.trim().is_empty()
                {
                    existing.remediation_hint = edge.remediation_hint;
                }
            }
            None => {
                self.edges.insert(key, edge);
            }
        }
        self
    }

    fn upsert_node(&mut self, mut incoming: EntityNode) {
        dedup_preserve_order(&mut incoming.source_anchors);
        match self.nodes.get_mut(&incoming.id) {
            Some(existing) => {
                if incoming.severity > existing.severity {
                    existing.severity = incoming.severity;
                }
                existing.crown_jewel |= incoming.crown_jewel;
                existing.is_cisa_kev |= incoming.is_cisa_kev;
                // Promote to CrownJewel only if explicitly marked as a CrownJewel kind.
                if incoming.kind == EntityNodeKind::CrownJewel {
                    existing.kind = EntityNodeKind::CrownJewel;
                }
                for anchor in incoming.source_anchors {
                    if !anchor.is_empty() && !existing.source_anchors.contains(&anchor) {
                        existing.source_anchors.push(anchor);
                    }
                }
                for (k, v) in incoming.metadata {
                    existing.metadata.entry(k).or_insert(v);
                }
            }
            None => {
                self.nodes.insert(incoming.id.clone(), incoming);
            }
        }
    }

    fn record_node_fix(
        &mut self,
        node_id: &str,
        severity: Severity,
        rule_id: impl Into<String>,
        fix: impl Into<String>,
        is_direct_finding: bool,
    ) {
        let rule_id = rule_id.into();
        let fix = fix.into();
        if fix.trim().is_empty() {
            return;
        }
        let replace = match self.node_fixes.get(node_id) {
            None => true,
            Some(prev) => {
                (is_direct_finding, severity) > (prev.is_direct_finding, prev.severity)
            }
        };
        if replace {
            self.node_fixes.insert(
                node_id.to_string(),
                NodeRemediation {
                    severity,
                    rule_id,
                    fix,
                    is_direct_finding,
                },
            );
        }
    }

    fn track_attacker_host(&mut self, attacker_id: &str, host_id: &str) {
        self.attacker_hosts
            .entry(attacker_id.to_string())
            .or_default()
            .insert(host_id.to_string());
    }

    /// Ingests verified alerts from a `ScanSummary` (SAST, Deps/KEV, IaC, MCP, Canary, Logs).
    ///
    /// Unverified hallucinations, false positives, and recursive `ExposureGraph` alerts are skipped.
    pub fn ingest_scan_summary(&mut self, summary: &ScanSummary) -> &mut Self {
        let verified_alerts: Vec<&VerifiedAlert> = summary
            .alerts
            .iter()
            .filter(|a| {
                a.verification_status.is_verified()
                    && !a.false_positive
                    && a.source_kind != AlertSourceKind::ExposureGraph
            })
            .collect();

        if verified_alerts.is_empty() {
            return self;
        }

        let target_label = if summary.target_path.trim().is_empty() {
            self.scope.clone()
        } else {
            summary.target_path.clone()
        };
        let workspace_slug = canonical_slug(&target_label);
        let workload_id = format!("workload:{workspace_slug}");

        self.upsert_node(EntityNode {
            id: workload_id.clone(),
            kind: EntityNodeKind::WorkloadOrHost,
            label: format!("Workspace: {}", compact_path_label(&target_label)),
            severity: Severity::Info,
            crown_jewel: false,
            is_cisa_kev: false,
            source_anchors: vec![target_label.clone()],
            metadata: BTreeMap::from([
                ("scope".to_string(), target_label.clone()),
                (
                    "scanned_files".to_string(),
                    summary.scanned_files.to_string(),
                ),
            ]),
        });

        for alert in verified_alerts {
            let anchor = format!("{}:{}", alert.evidence.file_path, alert.evidence.line_start);
            let fix_hint = extract_alert_remediation(alert, &anchor);
            let base_weight = alert_edge_weight(alert);
            let file_basename = basename_of(&alert.evidence.file_path);
            let file_slug = canonical_slug(&alert.evidence.file_path);
            let upper_id = alert.id.to_ascii_uppercase();
            let upper_title = alert.title.to_ascii_uppercase();
            let upper_quote = alert
                .exact_quote
                .as_deref()
                .unwrap_or_default()
                .to_ascii_uppercase();

            match alert.source_kind {
                AlertSourceKind::IacConfig => {
                    let is_exposed_0000 = upper_title.contains("0.0.0.0")
                        || upper_quote.contains("0.0.0.0")
                        || upper_id.contains("IAC-TF-001")
                        || upper_id.contains("IAC-SYS");
                    let is_root_or_priv = upper_title.contains("ROOT")
                        || upper_title.contains("PRIVILEG")
                        || upper_title.contains("HOSTNETWORK")
                        || upper_id.contains("DOCKER-001")
                        || upper_id.contains("K8S-001")
                        || upper_id.contains("K8S-002");
                    let is_crown_config = alert.crown_jewel
                        || is_crown_jewel_path(&alert.evidence.file_path)
                        || upper_title.contains("PG_HBA")
                        || upper_title.contains("VAULT");

                    if is_crown_config && !is_exposed_0000 {
                        let crown_id = format!("crown:iac:{file_slug}");
                        self.upsert_node(EntityNode {
                            id: crown_id.clone(),
                            kind: EntityNodeKind::CrownJewel,
                            label: format!("Crown Jewel Config: {file_basename}"),
                            severity: alert.severity,
                            crown_jewel: true,
                            is_cisa_kev: alert.is_cisa_kev,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.add_edge(CausalEdge {
                            from: workload_id.clone(),
                            to: crown_id,
                            kind: CausalEdgeKind::AccessesSecretOrData,
                            weight: base_weight,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!("{} ({})", alert.title, anchor),
                            mitre_attack: alert.mitre_attack.clone(),
                            remediation_hint: fix_hint.clone(),
                        });
                        self.record_node_fix(
                            &workload_id,
                            alert.severity,
                            &alert.id,
                            &fix_hint,
                            false,
                        );
                    } else {
                        let entry_id = format!("entry:iac:{file_slug}");
                        let weight = if is_exposed_0000 { 1 } else { base_weight };
                        self.upsert_node(EntityNode {
                            id: entry_id.clone(),
                            kind: EntityNodeKind::ExternalEntrypoint,
                            label: format!("Exposed IaC: {file_basename}"),
                            severity: alert.severity,
                            crown_jewel: false,
                            is_cisa_kev: alert.is_cisa_kev,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.record_node_fix(
                            &entry_id,
                            alert.severity,
                            &alert.id,
                            &fix_hint,
                            true,
                        );
                        self.add_edge(CausalEdge {
                            from: entry_id,
                            to: workload_id.clone(),
                            kind: CausalEdgeKind::Exposes,
                            weight,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!("{} ({})", alert.title, anchor),
                            mitre_attack: alert
                                .mitre_attack
                                .clone()
                                .or_else(|| Some("T1190".to_string())),
                            remediation_hint: fix_hint.clone(),
                        });

                        if is_root_or_priv || is_crown_config {
                            let target_id = if is_crown_config {
                                format!("crown:iac:{file_slug}")
                            } else {
                                format!("ident:priv:{workspace_slug}")
                            };
                            let target_kind = if is_crown_config {
                                EntityNodeKind::CrownJewel
                            } else {
                                EntityNodeKind::IdentityOrSecret
                            };
                            self.upsert_node(EntityNode {
                                id: target_id.clone(),
                                kind: target_kind,
                                label: if is_crown_config {
                                    format!("Crown Jewel: {file_basename}")
                                } else {
                                    format!(
                                        "Privileged Container/Root ({})",
                                        compact_path_label(&target_label)
                                    )
                                },
                                severity: alert.severity,
                                crown_jewel: is_crown_config,
                                is_cisa_kev: alert.is_cisa_kev,
                                source_anchors: vec![anchor.clone()],
                                metadata: alert_metadata(alert),
                            });
                            self.add_edge(CausalEdge {
                                from: workload_id.clone(),
                                to: target_id,
                                kind: CausalEdgeKind::ExecutesWithPrivilege,
                                weight: base_weight,
                                evidence_rule_id: alert.id.clone(),
                                rationale: format!(
                                    "Privileged IaC configuration in {} ({})",
                                    file_basename, anchor
                                ),
                                mitre_attack: alert
                                    .mitre_attack
                                    .clone()
                                    .or_else(|| Some("T1611".to_string())),
                                remediation_hint: fix_hint,
                            });
                        }
                    }
                }

                AlertSourceKind::DependencyCve => {
                    let pkg_name = alert
                        .package_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(file_basename);
                    let pkg_id = match alert
                        .package_version
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                    {
                        Some(ver) => format!(
                            "pkg:{}@{}",
                            canonical_slug(pkg_name),
                            canonical_slug(ver)
                        ),
                        None => format!("pkg:{}", canonical_slug(pkg_name)),
                    };
                    let pkg_label = match alert.package_version.as_deref() {
                        Some(ver) if !ver.trim().is_empty() => format!("{pkg_name}@{ver}"),
                        _ => pkg_name.to_string(),
                    };
                    let pkg_fix = match (&alert.fixed_in, &alert.cve_id) {
                        (Some(fixed), Some(cve)) => {
                            format!("Upgrade `{pkg_label}` to >= `{fixed}` to remediate {cve} ({anchor})")
                        }
                        (Some(fixed), None) => {
                            format!("Upgrade `{pkg_label}` to >= `{fixed}` ({anchor})")
                        }
                        _ => fix_hint.clone(),
                    };

                    let mut meta = alert_metadata(alert);
                    meta.insert("package".to_string(), pkg_label.clone());
                    if let Some(ref cve) = alert.cve_id {
                        meta.insert("cve_id".to_string(), cve.clone());
                    }
                    if let Some(ref fixed) = alert.fixed_in {
                        meta.insert("fixed_in".to_string(), fixed.clone());
                    }

                    self.upsert_node(EntityNode {
                        id: pkg_id.clone(),
                        kind: EntityNodeKind::CodeOrPackage,
                        label: if alert.is_cisa_kev {
                            format!("Package {pkg_label} [CISA KEV]")
                        } else {
                            format!("Package {pkg_label}")
                        },
                        severity: alert.severity,
                        crown_jewel: alert.crown_jewel,
                        is_cisa_kev: alert.is_cisa_kev,
                        source_anchors: vec![anchor.clone()],
                        metadata: meta,
                    });
                    self.record_node_fix(
                        &pkg_id,
                        alert.severity,
                        &alert.id,
                        &pkg_fix,
                        true,
                    );

                    self.add_edge(CausalEdge {
                        from: workload_id.clone(),
                        to: pkg_id.clone(),
                        kind: CausalEdgeKind::DependsOnVulnerable,
                        weight: if alert.is_cisa_kev { 1 } else { base_weight },
                        evidence_rule_id: alert.id.clone(),
                        rationale: format!(
                            "Workload depends on vulnerable {} ({})",
                            pkg_label, anchor
                        ),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1190".to_string())),
                        remediation_hint: pkg_fix.clone(),
                    });

                    let is_rce_or_critical = alert.is_cisa_kev
                        || alert.severity == Severity::Critical
                        || alert.crown_jewel
                        || upper_title.contains("RCE")
                        || upper_title.contains("REMOTE CODE")
                        || upper_title.contains("AUTH BYPASS")
                        || upper_title.contains("DESERIALIZ");
                    if is_rce_or_critical {
                        let crown_id = format!("crown:runtime:{workspace_slug}");
                        self.upsert_node(EntityNode {
                            id: crown_id.clone(),
                            kind: EntityNodeKind::CrownJewel,
                            label: format!(
                                "Crown Jewel Runtime/Secrets ({})",
                                compact_path_label(&target_label)
                            ),
                            severity: alert.severity,
                            crown_jewel: true,
                            is_cisa_kev: alert.is_cisa_kev,
                            source_anchors: vec![anchor.clone()],
                            metadata: BTreeMap::from([
                                ("trigger_package".to_string(), pkg_label.clone()),
                                ("rule_id".to_string(), alert.id.clone()),
                            ]),
                        });
                        self.add_edge(CausalEdge {
                            from: pkg_id,
                            to: crown_id,
                            kind: CausalEdgeKind::ExecutesWithPrivilege,
                            weight: if alert.is_cisa_kev { 1 } else { base_weight },
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!(
                                "Exploitation of {} grants runtime/data compromise ({})",
                                pkg_label, anchor
                            ),
                            mitre_attack: alert
                                .mitre_attack
                                .clone()
                                .or_else(|| Some("T1059".to_string())),
                            remediation_hint: pkg_fix,
                        });
                    }
                }

                AlertSourceKind::StaticSast => {
                    let is_secret = upper_id.contains("SECRET")
                        || upper_title.contains("SECRET")
                        || upper_title.contains("API KEY")
                        || upper_title.contains("PRIVATE KEY")
                        || upper_title.contains("CREDENTIAL")
                        || upper_title.contains("TOKEN");
                    let is_high_impact_sast = alert.crown_jewel
                        || is_crown_jewel_path(&alert.evidence.file_path)
                        || upper_id.contains("SQLI")
                        || upper_id.contains("PICKLE")
                        || upper_id.contains("INJ")
                        || upper_id.contains("IDOR")
                        || upper_title.contains("SQL")
                        || upper_title.contains("INJECTION")
                        || upper_title.contains("DESERIAL")
                        || upper_title.contains("IDOR");

                    let code_id = format!("code:{file_slug}");
                    self.upsert_node(EntityNode {
                        id: code_id.clone(),
                        kind: EntityNodeKind::CodeOrPackage,
                        label: format!("Code: {file_basename}"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: alert.is_cisa_kev,
                        source_anchors: vec![anchor.clone()],
                        metadata: alert_metadata(alert),
                    });
                    self.record_node_fix(
                        &code_id,
                        alert.severity,
                        &alert.id,
                        &fix_hint,
                        true,
                    );

                    self.add_edge(CausalEdge {
                        from: workload_id.clone(),
                        to: code_id.clone(),
                        kind: CausalEdgeKind::Exposes,
                        weight: base_weight,
                        evidence_rule_id: alert.id.clone(),
                        rationale: format!("{} ({})", alert.title, anchor),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix_hint.clone(),
                    });

                    if is_secret {
                        let ident_id = format!("ident:secret:{file_slug}");
                        self.upsert_node(EntityNode {
                            id: ident_id.clone(),
                            kind: EntityNodeKind::IdentityOrSecret,
                            label: format!("Exposed Secret: {file_basename}"),
                            severity: alert.severity,
                            crown_jewel: alert.crown_jewel,
                            is_cisa_kev: false,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.record_node_fix(
                            &ident_id,
                            alert.severity,
                            &alert.id,
                            &fix_hint,
                            true,
                        );
                        self.add_edge(CausalEdge {
                            from: code_id,
                            to: ident_id.clone(),
                            kind: CausalEdgeKind::AccessesSecretOrData,
                            weight: base_weight,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!(
                                "Hardcoded secret exposed in {} ({})",
                                file_basename, anchor
                            ),
                            mitre_attack: alert
                                .mitre_attack
                                .clone()
                                .or_else(|| Some("T1552.001".to_string())),
                            remediation_hint: fix_hint.clone(),
                        });
                        if alert.crown_jewel {
                            let crown_id = format!("crown:secret:{file_slug}");
                            self.upsert_node(EntityNode {
                                id: crown_id.clone(),
                                kind: EntityNodeKind::CrownJewel,
                                label: format!("Crown Jewel Secret Store: {file_basename}"),
                                severity: alert.severity,
                                crown_jewel: true,
                                is_cisa_kev: false,
                                source_anchors: vec![anchor.clone()],
                                metadata: alert_metadata(alert),
                            });
                            self.add_edge(CausalEdge {
                                from: ident_id,
                                to: crown_id,
                                kind: CausalEdgeKind::AccessesSecretOrData,
                                weight: 1,
                                evidence_rule_id: alert.id.clone(),
                                rationale: format!(
                                    "Exposed credential unlocks Crown-Jewel resource ({anchor})"
                                ),
                                mitre_attack: alert
                                    .mitre_attack
                                    .clone()
                                    .or_else(|| Some("T1078".to_string())),
                                remediation_hint: fix_hint,
                            });
                        }
                    } else if is_high_impact_sast {
                        let crown_id = format!("crown:data:{file_slug}");
                        self.upsert_node(EntityNode {
                            id: crown_id.clone(),
                            kind: EntityNodeKind::CrownJewel,
                            label: format!("Crown Jewel Data/Asset: {file_basename}"),
                            severity: alert.severity,
                            crown_jewel: true,
                            is_cisa_kev: alert.is_cisa_kev,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.add_edge(CausalEdge {
                            from: code_id,
                            to: crown_id,
                            kind: CausalEdgeKind::AccessesSecretOrData,
                            weight: base_weight,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!(
                                "{} allows unauthorized data/code access ({})",
                                alert.title, anchor
                            ),
                            mitre_attack: alert
                                .mitre_attack
                                .clone()
                                .or_else(|| Some("T1190".to_string())),
                            remediation_hint: fix_hint,
                        });
                    }
                }

                AlertSourceKind::McpAgent => {
                    let server_name = alert
                        .package_name
                        .as_deref()
                        .filter(|s| !s.trim().is_empty())
                        .unwrap_or(file_basename);
                    let mcp_slug = canonical_slug(server_name);
                    let mcp_id = format!("mcp:{mcp_slug}");

                    self.upsert_node(EntityNode {
                        id: mcp_id.clone(),
                        kind: EntityNodeKind::McpToolOrAgent,
                        label: format!("MCP Tool/Server: {server_name}"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: alert.is_cisa_kev,
                        source_anchors: vec![anchor.clone()],
                        metadata: alert_metadata(alert),
                    });
                    self.record_node_fix(
                        &mcp_id,
                        alert.severity,
                        &alert.id,
                        &fix_hint,
                        true,
                    );

                    // Link from workspace workload to MCP server
                    self.add_edge(CausalEdge {
                        from: workload_id.clone(),
                        to: mcp_id.clone(),
                        kind: CausalEdgeKind::Exposes,
                        weight: base_weight,
                        evidence_rule_id: alert.id.clone(),
                        rationale: format!(
                            "Workspace loads MCP server `{server_name}` ({anchor})"
                        ),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix_hint.clone(),
                    });

                    // Exposed remote MCP, unpinned package, shadow MCP, or tool poisoning also forms an ExternalEntrypoint
                    let is_external_mcp_vector = upper_id.contains("MCP-001")
                        || upper_id.contains("MCP-002")
                        || upper_id.contains("MCP-005")
                        || upper_id.contains("MCP-006")
                        || upper_title.contains("POISON")
                        || upper_title.contains("INJECTION")
                        || upper_title.contains("HTTP://")
                        || upper_title.contains("0.0.0.0")
                        || upper_title.contains("RUG")
                        || upper_title.contains("SHADOW")
                        || upper_title.contains("UNPINNED")
                        || upper_quote.contains("HTTP://")
                        || upper_quote.contains("0.0.0.0");

                    if is_external_mcp_vector {
                        let entry_id = format!("entry:mcp:{mcp_slug}");
                        self.upsert_node(EntityNode {
                            id: entry_id.clone(),
                            kind: EntityNodeKind::ExternalEntrypoint,
                            label: format!("MCP Entrypoint: {server_name}"),
                            severity: alert.severity,
                            crown_jewel: false,
                            is_cisa_kev: false,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.record_node_fix(
                            &entry_id,
                            alert.severity,
                            &alert.id,
                            &fix_hint,
                            true,
                        );
                        self.add_edge(CausalEdge {
                            from: entry_id,
                            to: mcp_id.clone(),
                            kind: CausalEdgeKind::Exposes,
                            weight: 1,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!("{} ({})", alert.title, anchor),
                            mitre_attack: alert
                                .mitre_attack
                                .clone()
                                .or_else(|| Some("AML.T0051".to_string())),
                            remediation_hint: fix_hint.clone(),
                        });
                    }

                    // MCP executes with agent/workspace credentials or secrets
                    let ident_id = format!("ident:mcp:{mcp_slug}");
                    self.upsert_node(EntityNode {
                        id: ident_id.clone(),
                        kind: EntityNodeKind::IdentityOrSecret,
                        label: format!("MCP Identity/Env Secrets: {server_name}"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: alert_metadata(alert),
                    });
                    self.add_edge(CausalEdge {
                        from: mcp_id,
                        to: ident_id.clone(),
                        kind: CausalEdgeKind::ExecutesWithPrivilege,
                        weight: base_weight,
                        evidence_rule_id: alert.id.clone(),
                        rationale: format!(
                            "MCP tool `{server_name}` executes with host/token privileges ({anchor})"
                        ),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1059".to_string())),
                        remediation_hint: fix_hint.clone(),
                    });

                    if alert.crown_jewel || alert.severity >= Severity::High {
                        let crown_id = format!("crown:mcp:{mcp_slug}");
                        self.upsert_node(EntityNode {
                            id: crown_id.clone(),
                            kind: EntityNodeKind::CrownJewel,
                            label: format!("Crown Jewel Secrets/Workspace: {server_name}"),
                            severity: alert.severity,
                            crown_jewel: true,
                            is_cisa_kev: false,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.add_edge(CausalEdge {
                            from: ident_id,
                            to: crown_id,
                            kind: CausalEdgeKind::AccessesSecretOrData,
                            weight: base_weight,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!(
                                "Compromised MCP identity reaches protected workspace/secrets ({anchor})"
                            ),
                            mitre_attack: alert
                                .mitre_attack
                                .clone()
                                .or_else(|| Some("T1552".to_string())),
                            remediation_hint: fix_hint,
                        });
                    }
                }

                AlertSourceKind::CanaryTripwire => {
                    let attacker_id = format!("attacker:canary:{file_slug}");
                    let crown_id = format!("crown:canary:{file_slug}");
                    self.upsert_node(EntityNode {
                        id: attacker_id.clone(),
                        kind: EntityNodeKind::AttackerIndicator,
                        label: format!("Canary Tripper ({file_basename})"),
                        severity: Severity::Critical,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: alert_metadata(alert),
                    });
                    self.record_node_fix(
                        &attacker_id,
                        Severity::Critical,
                        &alert.id,
                        &fix_hint,
                        true,
                    );
                    self.upsert_node(EntityNode {
                        id: crown_id.clone(),
                        kind: EntityNodeKind::CrownJewel,
                        label: format!("Canary Decoy / Protected Asset: {file_basename}"),
                        severity: Severity::Critical,
                        crown_jewel: true,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: alert_metadata(alert),
                    });
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: crown_id,
                        kind: CausalEdgeKind::TriggersCanary,
                        weight: 1,
                        evidence_rule_id: alert.id.clone(),
                        rationale: format!("Canary tripwire activated: {} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1083".to_string())),
                        remediation_hint: fix_hint,
                    });
                }

                AlertSourceKind::LiveHarness | AlertSourceKind::LogForensics => {
                    let entry_id = format!("attacker:signal:{file_slug}");
                    self.upsert_node(EntityNode {
                        id: entry_id.clone(),
                        kind: EntityNodeKind::AttackerIndicator,
                        label: format!("Observed Threat Signal: {}", alert.id),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: alert_metadata(alert),
                    });
                    self.record_node_fix(
                        &entry_id,
                        alert.severity,
                        &alert.id,
                        &fix_hint,
                        true,
                    );
                    self.add_edge(CausalEdge {
                        from: entry_id,
                        to: workload_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: base_weight,
                        evidence_rule_id: alert.id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix_hint.clone(),
                    });
                    if alert.crown_jewel || alert.severity >= Severity::High {
                        let crown_id = format!("crown:runtime:{workspace_slug}");
                        self.upsert_node(EntityNode {
                            id: crown_id.clone(),
                            kind: EntityNodeKind::CrownJewel,
                            label: format!(
                                "Crown Jewel Runtime ({})",
                                compact_path_label(&target_label)
                            ),
                            severity: alert.severity,
                            crown_jewel: true,
                            is_cisa_kev: false,
                            source_anchors: vec![anchor.clone()],
                            metadata: alert_metadata(alert),
                        });
                        self.add_edge(CausalEdge {
                            from: workload_id.clone(),
                            to: crown_id,
                            kind: CausalEdgeKind::AccessesSecretOrData,
                            weight: base_weight,
                            evidence_rule_id: alert.id.clone(),
                            rationale: format!("High-severity live/log threat on workload ({anchor})"),
                            mitre_attack: alert.mitre_attack.clone(),
                            remediation_hint: fix_hint,
                        });
                    }
                }

                AlertSourceKind::ExposureGraph => {}
            }
        }

        self
    }

    /// Ingests read-only host, socket, process, DNS, IP-access, package, and verified finding
    /// telemetry from a `HarnessReport`.
    pub fn ingest_harness_report(&mut self, report: &HarnessReport) -> &mut Self {
        let verified_findings: Vec<_> = report
            .findings
            .iter()
            .filter(|f| f.verification_status == HarnessVerificationStatus::Verified)
            .collect();

        let has_suspicious_sockets = report
            .sockets
            .as_ref()
            .map(|s| {
                s.sockets.iter().any(|sock| {
                    !sock.suspicious_reasons.is_empty() || is_exposed_risky_listener(sock)
                })
            })
            .unwrap_or(false);
        let has_suspicious_procs = report
            .processes
            .as_ref()
            .map(|p| p.processes.iter().any(|proc| !proc.suspicious_reasons.is_empty()))
            .unwrap_or(false);
        let has_suspicious_dns = report
            .dns_analysis
            .as_ref()
            .map(|d| d.analyses.iter().any(|a| a.dga_suspect || a.beaconing_suspect))
            .unwrap_or(false);
        let has_suspicious_ips = report
            .ip_access
            .as_ref()
            .map(|ip| {
                ip.entries
                    .iter()
                    .any(|e| e.failed_auth_count > 0 || !e.risk_signals.is_empty())
            })
            .unwrap_or(false);
        let has_critical_os_pkgs = report
            .os_packages
            .as_ref()
            .map(|o| o.updates.iter().any(|u| u.is_critical_exposed))
            .unwrap_or(false);

        if verified_findings.is_empty()
            && !has_suspicious_sockets
            && !has_suspicious_procs
            && !has_suspicious_dns
            && !has_suspicious_ips
            && !has_critical_os_pkgs
        {
            return self;
        }

        let host_label = resolve_harness_host_label(report);
        let host_slug = canonical_slug(&host_label);
        let host_id = format!("host:{host_slug}");
        let crown_host_id = format!("crown:host:{host_slug}");

        self.host_addresses
            .insert(host_id.clone(), host_label.clone());

        let mut host_meta = BTreeMap::from([
            ("target".to_string(), report.target.clone()),
            ("mode".to_string(), report.mode.clone()),
        ]);
        if let Some(ref tel) = report.host_telemetry {
            host_meta.insert("os".to_string(), tel.os_label.clone());
            host_meta.insert("kernel".to_string(), tel.kernel_release.clone());
        }

        self.upsert_node(EntityNode {
            id: host_id.clone(),
            kind: EntityNodeKind::WorkloadOrHost,
            label: format!("Host: {host_label}"),
            severity: Severity::Info,
            crown_jewel: false,
            is_cisa_kev: false,
            source_anchors: vec![format!("host:{}", report.target)],
            metadata: host_meta,
        });

        // 1. Open high-risk / exposed sockets & remote peer connections
        if let Some(ref sockets) = report.sockets {
            for sock in &sockets.sockets {
                let port = extract_port(&sock.local_addr).or(sock.remote_port);
                let is_high_risk_port = port.map(|p| HIGH_RISK_PORTS.contains(&p)).unwrap_or(false);
                let is_listener = sock.state.to_ascii_uppercase().contains("LISTEN");
                let sock_anchor = format!("{host_label}:socket:{}", sock.local_addr);

                if is_listener && (is_exposed_risky_listener(sock) || !sock.suspicious_reasons.is_empty()) {
                    let entry_id = format!(
                        "entry:port:{}:{}",
                        host_slug,
                        canonical_slug(&sock.local_addr)
                    );
                    let sev = if is_high_risk_port || !sock.suspicious_reasons.is_empty() {
                        Severity::Critical
                    } else {
                        Severity::High
                    };
                    let fix = format!(
                        "Restrict listening socket `{}` ({}) on `{host_label}` via firewall or bind to 127.0.0.1",
                        sock.local_addr, sock.proc_name
                    );
                    self.upsert_node(EntityNode {
                        id: entry_id.clone(),
                        kind: EntityNodeKind::ExternalEntrypoint,
                        label: format!("Exposed Port {} ({})", sock.local_addr, sock.proc_name),
                        severity: sev,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![sock_anchor.clone()],
                        metadata: BTreeMap::from([
                            ("proto".to_string(), sock.proto.clone()),
                            ("process".to_string(), sock.proc_name.clone()),
                        ]),
                    });
                    self.record_node_fix(
                        &entry_id,
                        sev,
                        "VAEGIS-LIVE-NET-PORT",
                        &fix,
                        true,
                    );
                    self.add_edge(CausalEdge {
                        from: entry_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Exposes,
                        weight: if sev == Severity::Critical { 1 } else { 2 },
                        evidence_rule_id: "VAEGIS-LIVE-NET-PORT".to_string(),
                        rationale: format!(
                            "Listening socket {} exposed on {} ({})",
                            sock.local_addr,
                            host_label,
                            if sock.suspicious_reasons.is_empty() {
                                "wildcard bind".to_string()
                            } else {
                                sock.suspicious_reasons.join("; ")
                            }
                        ),
                        mitre_attack: Some("T1190".to_string()),
                        remediation_hint: fix,
                    });
                } else if !sock.suspicious_reasons.is_empty() && !sock.remote_addr.trim().is_empty() {
                    let remote_ip = strip_port(&sock.remote_addr);
                    if !remote_ip.is_empty() && remote_ip != "*" && remote_ip != "0.0.0.0" {
                        let attacker_id = format!("attacker:ip:{}", canonical_slug(remote_ip));
                        let peer_anchor = format!(
                            "{host_label}:socket:{}->{}",
                            sock.local_addr, sock.remote_addr
                        );
                        let fix = format!(
                            "Block suspicious remote peer `{remote_ip}` and inspect PID {:?} (`{}`) on `{host_label}`",
                            sock.pid, sock.proc_name
                        );
                        self.upsert_node(EntityNode {
                            id: attacker_id.clone(),
                            kind: EntityNodeKind::AttackerIndicator,
                            label: format!("Suspicious Peer IP: {remote_ip}"),
                            severity: Severity::Critical,
                            crown_jewel: false,
                            is_cisa_kev: false,
                            source_anchors: vec![peer_anchor.clone()],
                            metadata: BTreeMap::from([
                                ("remote_addr".to_string(), sock.remote_addr.clone()),
                                ("process".to_string(), sock.proc_name.clone()),
                            ]),
                        });
                        self.record_node_fix(
                            &attacker_id,
                            Severity::Critical,
                            "VAEGIS-LIVE-NET-C2",
                            &fix,
                            true,
                        );
                        self.track_attacker_host(&attacker_id, &host_id);
                        self.add_edge(CausalEdge {
                            from: attacker_id,
                            to: host_id.clone(),
                            kind: CausalEdgeKind::Targets,
                            weight: 1,
                            evidence_rule_id: "VAEGIS-LIVE-NET-C2".to_string(),
                            rationale: format!(
                                "Suspicious socket {} -> {} ({})",
                                sock.local_addr,
                                sock.remote_addr,
                                sock.suspicious_reasons.join("; ")
                            ),
                            mitre_attack: Some("T1071".to_string()),
                            remediation_hint: fix,
                        });
                    }
                }
            }
        }

        // 2. Suspicious processes
        if let Some(ref procs) = report.processes {
            for proc_entry in &procs.processes {
                if proc_entry.suspicious_reasons.is_empty() {
                    continue;
                }
                let proc_id = format!(
                    "proc:{}:{}:{}",
                    host_slug,
                    canonical_slug(&proc_entry.name),
                    proc_entry.pid
                );
                let proc_anchor = format!("{host_label}:pid:{}", proc_entry.pid);
                let is_root = proc_entry.user == "root" || proc_entry.user == "0";
                let sev = if is_root {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let fix = format!(
                    "Verify and contain suspicious process `{}` (PID {}, user `{}`) on `{host_label}`",
                    proc_entry.name, proc_entry.pid, proc_entry.user
                );
                self.upsert_node(EntityNode {
                    id: proc_id.clone(),
                    kind: EntityNodeKind::CodeOrPackage,
                    label: format!(
                        "Process {} (PID {}, user={})",
                        proc_entry.name, proc_entry.pid, proc_entry.user
                    ),
                    severity: sev,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![proc_anchor.clone()],
                    metadata: BTreeMap::from([
                        ("pid".to_string(), proc_entry.pid.to_string()),
                        ("user".to_string(), proc_entry.user.clone()),
                    ]),
                });
                self.record_node_fix(&proc_id, sev, "VAEGIS-LIVE-PROC", &fix, true);
                self.add_edge(CausalEdge {
                    from: host_id.clone(),
                    to: proc_id.clone(),
                    kind: CausalEdgeKind::ExecutesWithPrivilege,
                    weight: if is_root { 1 } else { 2 },
                    evidence_rule_id: "VAEGIS-LIVE-PROC".to_string(),
                    rationale: format!(
                        "Suspicious process {} (PID {}): {}",
                        proc_entry.name,
                        proc_entry.pid,
                        proc_entry.suspicious_reasons.join("; ")
                    ),
                    mitre_attack: Some("T1059".to_string()),
                    remediation_hint: fix.clone(),
                });

                self.ensure_host_crown_jewel(&crown_host_id, &host_label, sev, &proc_anchor);
                self.add_edge(CausalEdge {
                    from: proc_id,
                    to: crown_host_id.clone(),
                    kind: CausalEdgeKind::ExecutesWithPrivilege,
                    weight: if is_root { 1 } else { 2 },
                    evidence_rule_id: "VAEGIS-LIVE-PROC".to_string(),
                    rationale: format!(
                        "Suspicious process `{}` running as `{}` compromises host `{host_label}`",
                        proc_entry.name, proc_entry.user
                    ),
                    mitre_attack: Some("T1548".to_string()),
                    remediation_hint: fix,
                });
            }
        }

        // 3. C2 / DGA DNS suspects
        if let Some(ref dns) = report.dns_analysis {
            for domain in &dns.analyses {
                if !domain.dga_suspect && !domain.beaconing_suspect {
                    continue;
                }
                let attacker_id = format!("attacker:domain:{}", canonical_slug(&domain.domain));
                let dns_anchor = format!("{host_label}:dns:{}", domain.domain);
                let sev = if domain.dga_suspect && domain.beaconing_suspect {
                    Severity::Critical
                } else {
                    Severity::High
                };
                let fix = format!(
                    "Sinkhole/block C2/DGA domain `{}` in DNS resolver and isolate `{host_label}`",
                    domain.domain
                );
                self.upsert_node(EntityNode {
                    id: attacker_id.clone(),
                    kind: EntityNodeKind::AttackerIndicator,
                    label: format!("C2/DGA Domain: {}", domain.domain),
                    severity: sev,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![dns_anchor.clone()],
                    metadata: BTreeMap::from([
                        ("queries".to_string(), domain.query_count.to_string()),
                        ("dga_suspect".to_string(), domain.dga_suspect.to_string()),
                        (
                            "beaconing_suspect".to_string(),
                            domain.beaconing_suspect.to_string(),
                        ),
                    ]),
                });
                self.record_node_fix(&attacker_id, sev, "VAEGIS-LIVE-DNS-C2", &fix, true);
                self.track_attacker_host(&attacker_id, &host_id);
                self.add_edge(CausalEdge {
                    from: attacker_id,
                    to: host_id.clone(),
                    kind: CausalEdgeKind::Targets,
                    weight: if sev == Severity::Critical { 1 } else { 2 },
                    evidence_rule_id: "VAEGIS-LIVE-DNS-C2".to_string(),
                    rationale: format!(
                        "DNS C2/DGA activity for `{}` ({} queries, entropy={:.2})",
                        domain.domain, domain.query_count, domain.shannon_entropy
                    ),
                    mitre_attack: Some("T1071.004".to_string()),
                    remediation_hint: fix.clone(),
                });
                self.ensure_host_crown_jewel(&crown_host_id, &host_label, sev, &dns_anchor);
                self.add_edge(CausalEdge {
                    from: host_id.clone(),
                    to: crown_host_id.clone(),
                    kind: CausalEdgeKind::AccessesSecretOrData,
                    weight: 2,
                    evidence_rule_id: "VAEGIS-LIVE-DNS-C2".to_string(),
                    rationale: format!(
                        "Host `{host_label}` exhibits outbound DNS C2/DGA exfiltration channel"
                    ),
                    mitre_attack: Some("T1048".to_string()),
                    remediation_hint: fix,
                });
            }
        }

        // 4. External attacking IPs / SSH brute-force
        if let Some(ref ip_access) = report.ip_access {
            for entry in &ip_access.entries {
                if entry.failed_auth_count == 0 && entry.risk_signals.is_empty() {
                    continue;
                }
                let attacker_id = format!("attacker:ip:{}", canonical_slug(&entry.ip));
                let ip_anchor = format!("{host_label}:ip:{}", entry.ip);
                let compromised = entry.accepted_logins > 0 && entry.failed_auth_count > 0;
                let sev = if compromised {
                    Severity::Critical
                } else if entry.failed_auth_count >= 10 || !entry.risk_signals.is_empty() {
                    Severity::High
                } else {
                    Severity::Medium
                };
                let fix = format!(
                    "Block source IP `{}` on `{host_label}` (ufw/nftables) and enforce SSH key-only auth",
                    entry.ip
                );
                self.upsert_node(EntityNode {
                    id: attacker_id.clone(),
                    kind: EntityNodeKind::AttackerIndicator,
                    label: format!("Attacker IP: {} ({})", entry.ip, entry.scope),
                    severity: sev,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![ip_anchor.clone()],
                    metadata: BTreeMap::from([
                        (
                            "failed_auth_count".to_string(),
                            entry.failed_auth_count.to_string(),
                        ),
                        (
                            "accepted_logins".to_string(),
                            entry.accepted_logins.to_string(),
                        ),
                    ]),
                });
                self.record_node_fix(&attacker_id, sev, "VAEGIS-LIVE-IP-ACCESS", &fix, true);
                self.track_attacker_host(&attacker_id, &host_id);
                self.add_edge(CausalEdge {
                    from: attacker_id,
                    to: host_id.clone(),
                    kind: CausalEdgeKind::Targets,
                    weight: if sev == Severity::Critical { 1 } else { 2 },
                    evidence_rule_id: "VAEGIS-LIVE-IP-ACCESS".to_string(),
                    rationale: format!(
                        "IP {} targeted {} (failed={}, accepted={})",
                        entry.ip, host_label, entry.failed_auth_count, entry.accepted_logins
                    ),
                    mitre_attack: Some("T1110".to_string()),
                    remediation_hint: fix.clone(),
                });

                let targeted_users: Vec<String> = if entry.users_targeted.is_empty() {
                    vec!["ssh".to_string()]
                } else {
                    entry.users_targeted.iter().take(4).cloned().collect()
                };
                for user in targeted_users {
                    let ident_id =
                        format!("ident:user:{}:{}", host_slug, canonical_slug(&user));
                    let is_privileged_user =
                        user == "root" || user == "admin" || user == "ubuntu" || compromised;
                    self.upsert_node(EntityNode {
                        id: ident_id.clone(),
                        kind: EntityNodeKind::IdentityOrSecret,
                        label: format!("Host Account: {user}@{host_label}"),
                        severity: sev,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![ip_anchor.clone()],
                        metadata: BTreeMap::from([
                            ("user".to_string(), user.clone()),
                            ("host".to_string(), host_label.clone()),
                        ]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: ident_id.clone(),
                        kind: CausalEdgeKind::ExecutesWithPrivilege,
                        weight: if compromised { 1 } else { 2 },
                        evidence_rule_id: "VAEGIS-LIVE-IP-ACCESS".to_string(),
                        rationale: format!(
                            "Authentication pressure on account `{user}@{host_label}`"
                        ),
                        mitre_attack: Some("T1078".to_string()),
                        remediation_hint: fix.clone(),
                    });
                    if is_privileged_user {
                        self.ensure_host_crown_jewel(&crown_host_id, &host_label, sev, &ip_anchor);
                        self.add_edge(CausalEdge {
                            from: ident_id,
                            to: crown_host_id.clone(),
                            kind: CausalEdgeKind::AccessesSecretOrData,
                            weight: if compromised { 1 } else { 2 },
                            evidence_rule_id: "VAEGIS-LIVE-IP-ACCESS".to_string(),
                            rationale: format!(
                                "Privileged account `{user}` grants administrative control on `{host_label}`"
                            ),
                            mitre_attack: Some("T1078.003".to_string()),
                            remediation_hint: fix.clone(),
                        });
                    }
                }
            }
        }

        // 5. Critical exposed OS packages
        if let Some(ref os_pkgs) = report.os_packages {
            for upd in os_pkgs
                .updates
                .iter()
                .filter(|u| u.is_critical_exposed)
                .take(10)
            {
                let pkg_id = format!(
                    "pkg:{}@{}",
                    canonical_slug(&upd.package),
                    canonical_slug(&upd.installed_version)
                );
                let pkg_anchor = format!("{host_label}:pkg:{}", upd.package);
                let fix = format!(
                    "Upgrade OS package `{}` from `{}` to `{}` on `{host_label}`",
                    upd.package, upd.installed_version, upd.candidate_version
                );
                self.upsert_node(EntityNode {
                    id: pkg_id.clone(),
                    kind: EntityNodeKind::CodeOrPackage,
                    label: format!("OS Package {}@{}", upd.package, upd.installed_version),
                    severity: Severity::Critical,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![pkg_anchor.clone()],
                    metadata: BTreeMap::from([
                        ("candidate_version".to_string(), upd.candidate_version.clone()),
                        ("host".to_string(), host_label.clone()),
                    ]),
                });
                self.record_node_fix(&pkg_id, Severity::Critical, "VAEGIS-LIVE-OS-PKG", &fix, true);
                self.add_edge(CausalEdge {
                    from: host_id.clone(),
                    to: pkg_id.clone(),
                    kind: CausalEdgeKind::DependsOnVulnerable,
                    weight: 1,
                    evidence_rule_id: "VAEGIS-LIVE-OS-PKG".to_string(),
                    rationale: format!(
                        "Host `{host_label}` runs outdated exposed package `{}@{}`",
                        upd.package, upd.installed_version
                    ),
                    mitre_attack: Some("T1190".to_string()),
                    remediation_hint: fix.clone(),
                });
                self.ensure_host_crown_jewel(
                    &crown_host_id,
                    &host_label,
                    Severity::Critical,
                    &pkg_anchor,
                );
                self.add_edge(CausalEdge {
                    from: pkg_id,
                    to: crown_host_id.clone(),
                    kind: CausalEdgeKind::ExecutesWithPrivilege,
                    weight: 1,
                    evidence_rule_id: "VAEGIS-LIVE-OS-PKG".to_string(),
                    rationale: format!(
                        "Exploiting exposed package `{}` compromises `{host_label}`",
                        upd.package
                    ),
                    mitre_attack: Some("T1068".to_string()),
                    remediation_hint: fix,
                });
            }
        }

        // 6. Verified HarnessFindings
        for finding in verified_findings {
            let sev = map_harness_severity(finding.severity);
            let weight = severity_weight(sev);
            let fix = if finding.suggested_containment_cmd.trim().is_empty() {
                format!("Investigate {} on `{host_label}`", finding.id)
            } else {
                finding.suggested_containment_cmd.clone()
            };
            let anchor = finding
                .anchor
                .ip_or_socket
                .as_ref()
                .map(|s| format!("{host_label}:socket:{s}"))
                .or_else(|| {
                    finding
                        .anchor
                        .domain
                        .as_ref()
                        .map(|d| format!("{host_label}:dns:{d}"))
                })
                .or_else(|| finding.anchor.pid.map(|p| format!("{host_label}:pid:{p}")))
                .unwrap_or_else(|| format!("host:{}", report.target));

            if let Some(ref domain) = finding.anchor.domain {
                let attacker_id = format!("attacker:domain:{}", canonical_slug(domain));
                self.upsert_node(EntityNode {
                    id: attacker_id.clone(),
                    kind: EntityNodeKind::AttackerIndicator,
                    label: format!("Domain Indicator: {domain}"),
                    severity: sev,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![anchor.clone()],
                    metadata: BTreeMap::from([("rule_id".to_string(), finding.id.clone())]),
                });
                self.record_node_fix(&attacker_id, sev, &finding.id, &fix, true);
                self.track_attacker_host(&attacker_id, &host_id);
                self.add_edge(CausalEdge {
                    from: attacker_id,
                    to: host_id.clone(),
                    kind: CausalEdgeKind::Targets,
                    weight,
                    evidence_rule_id: finding.id.clone(),
                    rationale: format!("{} ({anchor})", finding.title),
                    mitre_attack: finding.mitre_attack.clone(),
                    remediation_hint: fix.clone(),
                });
            } else if let Some(ref ip_sock) = finding.anchor.ip_or_socket {
                let is_listener_finding =
                    finding.category == "net_inspect" && ip_sock.contains("0.0.0.0");
                let node_id = if is_listener_finding {
                    format!("entry:port:{}:{}", host_slug, canonical_slug(ip_sock))
                } else {
                    format!("attacker:ip:{}", canonical_slug(strip_port(ip_sock)))
                };
                let kind = if is_listener_finding {
                    EntityNodeKind::ExternalEntrypoint
                } else {
                    EntityNodeKind::AttackerIndicator
                };
                let edge_kind = if is_listener_finding {
                    CausalEdgeKind::Exposes
                } else {
                    CausalEdgeKind::Targets
                };
                self.upsert_node(EntityNode {
                    id: node_id.clone(),
                    kind,
                    label: if is_listener_finding {
                        format!("Exposed Socket: {ip_sock}")
                    } else {
                        format!("Attacker IP: {}", strip_port(ip_sock))
                    },
                    severity: sev,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![anchor.clone()],
                    metadata: BTreeMap::from([("rule_id".to_string(), finding.id.clone())]),
                });
                self.record_node_fix(&node_id, sev, &finding.id, &fix, true);
                if kind == EntityNodeKind::AttackerIndicator {
                    self.track_attacker_host(&node_id, &host_id);
                }
                self.add_edge(CausalEdge {
                    from: node_id,
                    to: host_id.clone(),
                    kind: edge_kind,
                    weight,
                    evidence_rule_id: finding.id.clone(),
                    rationale: format!("{} ({anchor})", finding.title),
                    mitre_attack: finding.mitre_attack.clone(),
                    remediation_hint: fix.clone(),
                });
            }

            if sev >= Severity::High {
                self.ensure_host_crown_jewel(&crown_host_id, &host_label, sev, &anchor);
                self.add_edge(CausalEdge {
                    from: host_id.clone(),
                    to: crown_host_id.clone(),
                    kind: CausalEdgeKind::ExecutesWithPrivilege,
                    weight,
                    evidence_rule_id: finding.id.clone(),
                    rationale: format!("{} ({anchor})", finding.title),
                    mitre_attack: finding.mitre_attack.clone(),
                    remediation_hint: fix,
                });
            }
        }

        self
    }

    /// Ingests every online/degraded node in a `FleetReport` and correlates cross-host pivots
    /// when fleet hosts share an active attacker indicator or lateral SSH connection.
    pub fn ingest_fleet_report(&mut self, report: &FleetReport) -> &mut Self {
        let mut fleet_host_ids: Vec<(String, String)> = Vec::new(); // (host_id, group)
        let mut host_ssh_targets: BTreeMap<String, String> = BTreeMap::new();

        for node in &report.nodes {
            if !matches!(
                node.status,
                FleetHostStatus::Online | FleetHostStatus::Degraded
            ) {
                continue;
            }
            if let Some(ref harness) = node.report {
                self.ingest_harness_report(harness);
                let host_label = resolve_harness_host_label(harness);
                let host_id = format!("host:{}", canonical_slug(&host_label));
                if let Some(entity) = self.nodes.get_mut(&host_id) {
                    entity
                        .metadata
                        .insert("fleet_group".to_string(), node.host.group.clone());
                    entity
                        .metadata
                        .insert("fleet_host_id".to_string(), node.host.id.clone());
                    entity
                        .metadata
                        .insert("ssh_target".to_string(), node.host.ssh_target.clone());
                }
                let ssh_host_part = strip_ssh_user(&node.host.ssh_target).to_string();
                host_ssh_targets.insert(host_id.clone(), ssh_host_part);
                fleet_host_ids.push((host_id, node.host.group.clone()));
            }
        }

        // Correlate direct lateral SSH / internal connections between fleet nodes
        for node in &report.nodes {
            if !matches!(
                node.status,
                FleetHostStatus::Online | FleetHostStatus::Degraded
            ) {
                continue;
            }
            let Some(ref harness) = node.report else {
                continue;
            };
            let src_label = resolve_harness_host_label(harness);
            let src_host_id = format!("host:{}", canonical_slug(&src_label));
            if let Some(ref sockets) = harness.sockets {
                for sock in &sockets.sockets {
                    let remote_ip = strip_port(&sock.remote_addr);
                    if remote_ip.is_empty() {
                        continue;
                    }
                    for (dst_host_id, dst_addr) in &host_ssh_targets {
                        if dst_host_id == &src_host_id {
                            continue;
                        }
                        if remote_ip == dst_addr
                            || sock.remote_port == Some(22) && dst_addr.contains(remote_ip)
                        {
                            self.add_edge(CausalEdge {
                                from: src_host_id.clone(),
                                to: dst_host_id.clone(),
                                kind: CausalEdgeKind::PivotsTo,
                                weight: 2,
                                evidence_rule_id: "VAEGIS-GRAPH-FLEET-SSH".to_string(),
                                rationale: format!(
                                    "Observed lateral connection from {} to {} ({})",
                                    src_label, dst_addr, sock.remote_addr
                                ),
                                mitre_attack: Some("T1021.004".to_string()),
                                remediation_hint: format!(
                                    "Audit lateral SSH/internal session {} -> {} and segment east-west traffic",
                                    src_label, dst_addr
                                ),
                            });
                        }
                    }
                }
            }
        }

        // Correlate fleet hosts targeted by the exact same external attacker indicator
        let shared_campaigns: Vec<(String, Vec<String>)> = self
            .attacker_hosts
            .iter()
            .filter_map(|(attacker, hosts)| {
                let matching: Vec<String> = hosts
                    .iter()
                    .filter(|h| fleet_host_ids.iter().any(|(fh, _)| fh == *h))
                    .cloned()
                    .collect();
                if matching.len() >= 2 {
                    Some((attacker.clone(), matching))
                } else {
                    None
                }
            })
            .collect();

        for (attacker_id, hosts) in shared_campaigns {
            for pair in hosts.windows(2) {
                let from_host = &pair[0];
                let to_host = &pair[1];
                let rationale = format!(
                    "Shared attacker indicator `{attacker_id}` active across fleet hosts `{from_host}` and `{to_host}`"
                );
                let fix = format!(
                    "Block `{attacker_id}` across fleet perimeter and audit lateral SSH keys between `{from_host}` and `{to_host}`"
                );
                self.add_edge(CausalEdge {
                    from: from_host.clone(),
                    to: to_host.clone(),
                    kind: CausalEdgeKind::PivotsTo,
                    weight: 2,
                    evidence_rule_id: "VAEGIS-GRAPH-FLEET-PIVOT".to_string(),
                    rationale,
                    mitre_attack: Some("T1021.004".to_string()),
                    remediation_hint: fix,
                });
            }
        }

        // Ingest explicit FleetCorrelationFinding records synthesized across nodes
        for corr in &report.correlations {
            let sev = corr.severity;
            let weight = severity_weight(sev);
            let indicator_id = match corr.kind {
                FleetCorrelationKind::SharedC2OrDgaDomain => {
                    format!("attacker:domain:{}", canonical_slug(&corr.indicator))
                }
                FleetCorrelationKind::CoordinatedMultiHostIp
                | FleetCorrelationKind::LateralSshPivot => {
                    format!("attacker:ip:{}", canonical_slug(&corr.indicator))
                }
                FleetCorrelationKind::SharedSuspiciousBinaryHash => {
                    format!("pkg:sha256:{}", canonical_slug(&corr.indicator))
                }
            };
            let indicator_kind = match corr.kind {
                FleetCorrelationKind::SharedSuspiciousBinaryHash => EntityNodeKind::CodeOrPackage,
                _ => EntityNodeKind::AttackerIndicator,
            };
            let fix = if corr.suggested_containment_cmd.trim().is_empty() {
                format!("Contain fleet correlation {} ({})", corr.id, corr.indicator)
            } else {
                corr.suggested_containment_cmd.clone()
            };

            self.upsert_node(EntityNode {
                id: indicator_id.clone(),
                kind: indicator_kind,
                label: format!("Fleet {}: {}", corr.kind.as_str(), corr.indicator),
                severity: sev,
                crown_jewel: false,
                is_cisa_kev: false,
                source_anchors: vec![format!("fleet:{}", corr.id)],
                metadata: BTreeMap::from([
                    ("rule_id".to_string(), corr.id.clone()),
                    ("correlation_kind".to_string(), corr.kind.as_str().to_string()),
                ]),
            });
            self.record_node_fix(&indicator_id, sev, &corr.id, &fix, true);

            let corr_host_ids: Vec<String> = corr
                .affected_hosts
                .iter()
                .map(|h| format!("host:{}", canonical_slug(strip_ssh_user(h))))
                .collect();

            for (raw_host, hid) in corr.affected_hosts.iter().zip(corr_host_ids.iter()) {
                let host_label = strip_ssh_user(raw_host);
                self.upsert_node(EntityNode {
                    id: hid.clone(),
                    kind: EntityNodeKind::WorkloadOrHost,
                    label: format!("Host: {host_label}"),
                    severity: sev,
                    crown_jewel: false,
                    is_cisa_kev: false,
                    source_anchors: vec![format!("host:{raw_host}")],
                    metadata: BTreeMap::from([("fleet_correlation".to_string(), corr.id.clone())]),
                });
                let (from, to, edge_kind) = match corr.kind {
                    FleetCorrelationKind::SharedSuspiciousBinaryHash => (
                        hid.clone(),
                        indicator_id.clone(),
                        CausalEdgeKind::DependsOnVulnerable,
                    ),
                    _ => (
                        indicator_id.clone(),
                        hid.clone(),
                        CausalEdgeKind::Targets,
                    ),
                };
                self.add_edge(CausalEdge {
                    from,
                    to,
                    kind: edge_kind,
                    weight,
                    evidence_rule_id: corr.id.clone(),
                    rationale: corr.summary.clone(),
                    mitre_attack: Some(corr.mitre_attack.clone()),
                    remediation_hint: fix.clone(),
                });
            }

            for pair in corr_host_ids.windows(2) {
                self.add_edge(CausalEdge {
                    from: pair[0].clone(),
                    to: pair[1].clone(),
                    kind: CausalEdgeKind::PivotsTo,
                    weight,
                    evidence_rule_id: corr.id.clone(),
                    rationale: corr.summary.clone(),
                    mitre_attack: Some(corr.mitre_attack.clone()),
                    remediation_hint: fix.clone(),
                });
            }
        }

        self
    }

    /// Ingests prioritized streaming alerts from a `LogForensicReport`, correlating active
    /// attackers, canary tripwires, kill-chain progressions, and host targets.
    pub fn ingest_log_report(&mut self, report: &LogForensicReport) -> &mut Self {
        if report.alerts.is_empty() {
            return self;
        }

        let (host_id, host_label) = self.resolve_log_target_host(report);
        let host_slug = canonical_slug(&host_label);

        self.upsert_node(EntityNode {
            id: host_id.clone(),
            kind: EntityNodeKind::WorkloadOrHost,
            label: format!("Host/Service: {host_label}"),
            severity: Severity::Info,
            crown_jewel: false,
            is_cisa_kev: false,
            source_anchors: vec![report.primary_source.clone()],
            metadata: BTreeMap::from([
                ("log_source".to_string(), report.primary_source.clone()),
                (
                    "log_format".to_string(),
                    report.detected_format.as_label().to_string(),
                ),
            ]),
        });

        for alert in &report.alerts {
            let anchor = alert
                .anchors
                .first()
                .map(|a| format!("{}:L{}", a.file_path, a.line_number))
                .unwrap_or_else(|| report.primary_source.clone());
            let fix = alert
                .suggested_containment_cmd
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| {
                    format!(
                        "Inspect `{anchor}` with `vaegis log slice` and contain `{}`",
                        alert.rule_id
                    )
                });
            let base_weight = severity_weight(alert.severity);

            let (attacker_id, attacker_label) = match alert.source_entity.as_deref() {
                Some(entity) if !entity.trim().is_empty() => {
                    let prefix = match alert.category {
                        LogAlertCategory::DgaDomain | LogAlertCategory::DnsBeaconing => "domain",
                        _ => "ip",
                    };
                    (
                        format!("attacker:{prefix}:{}", canonical_slug(entity)),
                        format!("Attacker ({}): {}", alert.category.label(), entity),
                    )
                }
                _ => (
                    format!("attacker:log:{}", canonical_slug(&alert.rule_id)),
                    format!("Log Threat Actor ({})", alert.category.label()),
                ),
            };

            self.upsert_node(EntityNode {
                id: attacker_id.clone(),
                kind: EntityNodeKind::AttackerIndicator,
                label: attacker_label,
                severity: alert.severity,
                crown_jewel: false,
                is_cisa_kev: false,
                source_anchors: vec![anchor.clone()],
                metadata: BTreeMap::from([
                    ("rule_id".to_string(), alert.rule_id.clone()),
                    ("category".to_string(), alert.category.label().to_string()),
                    ("hits".to_string(), alert.count.to_string()),
                ]),
            });
            self.record_node_fix(&attacker_id, alert.severity, &alert.rule_id, &fix, true);
            self.track_attacker_host(&attacker_id, &host_id);

            match alert.category {
                LogAlertCategory::CanaryTripwire => {
                    let crown_id =
                        format!("crown:canary:{}", canonical_slug(&alert.rule_id));
                    self.upsert_node(EntityNode {
                        id: crown_id.clone(),
                        kind: EntityNodeKind::CrownJewel,
                        label: format!("Canary Tripwire: {}", alert.title),
                        severity: Severity::Critical,
                        crown_jewel: true,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([
                            ("rule_id".to_string(), alert.rule_id.clone()),
                            ("hits".to_string(), alert.count.to_string()),
                        ]),
                    });
                    self.add_edge(CausalEdge {
                        from: attacker_id.clone(),
                        to: crown_id.clone(),
                        kind: CausalEdgeKind::TriggersCanary,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1083".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("Canary tripper interacted with {host_label} ({anchor})"),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::KillChainProgression | LogAlertCategory::PrivilegeEscalation => {
                    let ident_id = format!("ident:priv:{host_slug}");
                    let crown_id = format!("crown:host:{host_slug}");
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1190".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.upsert_node(EntityNode {
                        id: ident_id.clone(),
                        kind: EntityNodeKind::IdentityOrSecret,
                        label: format!("Privileged Identity ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: ident_id.clone(),
                        kind: CausalEdgeKind::ExecutesWithPrivilege,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!(
                            "Multi-stage / privilege escalation observed on {host_label} ({anchor})"
                        ),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1068".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.ensure_host_crown_jewel(&crown_id, &host_label, alert.severity, &anchor);
                    self.add_edge(CausalEdge {
                        from: ident_id,
                        to: crown_id,
                        kind: CausalEdgeKind::AccessesSecretOrData,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!(
                            "Escalated privilege reaches Crown-Jewel host `{host_label}` ({anchor})"
                        ),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1078".to_string())),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::SecretLeak => {
                    let ident_id = format!("ident:secret:{host_slug}");
                    let crown_id = format!("crown:secret:{host_slug}");
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix.clone(),
                    });
                    self.upsert_node(EntityNode {
                        id: ident_id.clone(),
                        kind: EntityNodeKind::IdentityOrSecret,
                        label: format!("Leaked Secret in Logs ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.upsert_node(EntityNode {
                        id: crown_id.clone(),
                        kind: EntityNodeKind::CrownJewel,
                        label: format!("Crown Jewel Secret Store ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: true,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: ident_id.clone(),
                        kind: CausalEdgeKind::AccessesSecretOrData,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("Secret exposed in log stream ({anchor})"),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1552.001".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.add_edge(CausalEdge {
                        from: ident_id,
                        to: crown_id,
                        kind: CausalEdgeKind::AccessesSecretOrData,
                        weight: 1,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!(
                            "Leaked secret enables unauthorized access to protected store ({anchor})"
                        ),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1078".to_string())),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::IterativePayloadMutation
                | LogAlertCategory::MachineCadenceBurst
                | LogAlertCategory::WebSqli
                | LogAlertCategory::WebCmdInjection
                | LogAlertCategory::WebPathTraversal
                | LogAlertCategory::WebSsrf
                | LogAlertCategory::WebXss => {
                    let crown_id = format!("crown:app:{host_slug}");
                    let weight = if matches!(
                        alert.category,
                        LogAlertCategory::IterativePayloadMutation
                            | LogAlertCategory::MachineCadenceBurst
                            | LogAlertCategory::WebSqli
                            | LogAlertCategory::WebCmdInjection
                    ) {
                        1
                    } else {
                        base_weight
                    };
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1190".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.upsert_node(EntityNode {
                        id: crown_id.clone(),
                        kind: EntityNodeKind::CrownJewel,
                        label: format!("Application Backend / Data ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: true,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: crown_id,
                        kind: CausalEdgeKind::AccessesSecretOrData,
                        weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!(
                            "Automated/injection attack ({}) threatens backend data ({anchor})",
                            alert.category.label()
                        ),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::SshBruteForce | LogAlertCategory::PasswordSpray => {
                    let ident_id = format!("ident:ssh:{host_slug}");
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1110".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.upsert_node(EntityNode {
                        id: ident_id.clone(),
                        kind: EntityNodeKind::IdentityOrSecret,
                        label: format!("SSH Auth Accounts ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: ident_id,
                        kind: CausalEdgeKind::ExecutesWithPrivilege,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!(
                            "Credential brute-force/spray targets SSH accounts ({anchor})"
                        ),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1110.003".to_string())),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::DgaDomain | LogAlertCategory::DnsBeaconing => {
                    let crown_id = format!("crown:exfil:{host_slug}");
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1071.004".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.upsert_node(EntityNode {
                        id: crown_id.clone(),
                        kind: EntityNodeKind::CrownJewel,
                        label: format!("Host Data / Exfiltration Surface ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: true,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: crown_id,
                        kind: CausalEdgeKind::AccessesSecretOrData,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("DNS C2/beaconing indicates exfiltration risk ({anchor})"),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("T1048".to_string())),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::LogPoisoning => {
                    let ident_id = format!("ident:triage:{host_slug}");
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("AML.T0051".to_string())),
                        remediation_hint: fix.clone(),
                    });
                    self.upsert_node(EntityNode {
                        id: ident_id.clone(),
                        kind: EntityNodeKind::IdentityOrSecret,
                        label: format!("AI Triage Pipeline ({host_label})"),
                        severity: alert.severity,
                        crown_jewel: false,
                        is_cisa_kev: false,
                        source_anchors: vec![anchor.clone()],
                        metadata: BTreeMap::from([("rule_id".to_string(), alert.rule_id.clone())]),
                    });
                    self.add_edge(CausalEdge {
                        from: host_id.clone(),
                        to: ident_id,
                        kind: CausalEdgeKind::ExecutesWithPrivilege,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("Log prompt-injection payload targets triage ({anchor})"),
                        mitre_attack: alert
                            .mitre_attack
                            .clone()
                            .or_else(|| Some("AML.T0051".to_string())),
                        remediation_hint: fix,
                    });
                }

                LogAlertCategory::WebScannerFlood | LogAlertCategory::ErrorSpike5xx => {
                    self.add_edge(CausalEdge {
                        from: attacker_id,
                        to: host_id.clone(),
                        kind: CausalEdgeKind::Targets,
                        weight: base_weight,
                        evidence_rule_id: alert.rule_id.clone(),
                        rationale: format!("{} ({anchor})", alert.title),
                        mitre_attack: alert.mitre_attack.clone(),
                        remediation_hint: fix,
                    });
                }
            }
        }

        self
    }

    fn ensure_host_crown_jewel(
        &mut self,
        crown_host_id: &str,
        host_label: &str,
        severity: Severity,
        anchor: &str,
    ) {
        self.upsert_node(EntityNode {
            id: crown_host_id.to_string(),
            kind: EntityNodeKind::CrownJewel,
            label: format!("Crown Jewel Host/Root ({host_label})"),
            severity,
            crown_jewel: true,
            is_cisa_kev: false,
            source_anchors: vec![anchor.to_string()],
            metadata: BTreeMap::from([("host".to_string(), host_label.to_string())]),
        });
    }

    fn resolve_log_target_host(&self, report: &LogForensicReport) -> (String, String) {
        if let Some(ref ssh) = report.remote_ssh_target {
            let host = strip_ssh_user(ssh);
            let slug = canonical_slug(host);
            return (format!("host:{slug}"), host.to_string());
        }
        let scope_slug = canonical_slug(&self.scope);
        let candidate_host = format!("host:{scope_slug}");
        if let Some(existing) = self.nodes.get(&candidate_host) {
            return (candidate_host, existing.label.replace("Host: ", ""));
        }
        let candidate_workload = format!("workload:{scope_slug}");
        if self.nodes.contains_key(&candidate_workload) {
            return (candidate_workload, self.scope.clone());
        }
        let source_label = compact_path_label(&report.primary_source);
        (
            format!("workload:log:{}", canonical_slug(&report.primary_source)),
            source_label,
        )
    }

    /// Executes bounded cycle-safe attack-path enumeration, greedy hitting-set Top-K choke-point
    /// selection, and incident-case clustering, returning the final `ExposureGraphReport`.
    pub fn build(&self, top_k_choke_points: usize) -> ExposureGraphReport {
        let nodes: Vec<EntityNode> = self.nodes.values().cloned().collect();
        let edges: Vec<CausalEdge> = self.edges.values().cloned().collect();

        // Build deterministic best-edge adjacency map `(from -> Vec<&CausalEdge>)` with unique `(from, to)`.
        let mut best_pair_edge: BTreeMap<(&str, &str), &CausalEdge> = BTreeMap::new();
        for edge in &edges {
            if !self.nodes.contains_key(&edge.from) || !self.nodes.contains_key(&edge.to) {
                continue;
            }
            let pair = (edge.from.as_str(), edge.to.as_str());
            match best_pair_edge.get(&pair) {
                Some(prev)
                    if (prev.weight, prev.evidence_rule_id.as_str(), prev.kind)
                        <= (edge.weight, edge.evidence_rule_id.as_str(), edge.kind) => {}
                _ => {
                    best_pair_edge.insert(pair, edge);
                }
            }
        }

        let mut adjacency: BTreeMap<&str, Vec<&CausalEdge>> = BTreeMap::new();
        for edge in best_pair_edge.values() {
            adjacency.entry(edge.from.as_str()).or_default().push(edge);
        }
        for neighbors in adjacency.values_mut() {
            neighbors.sort_by(|a, b| {
                (a.weight, a.to.as_str(), a.evidence_rule_id.as_str()).cmp(&(
                    b.weight,
                    b.to.as_str(),
                    b.evidence_rule_id.as_str(),
                ))
            });
        }

        // Enumerate bounded simple paths from source nodes to CrownJewel / IdentityOrSecret targets.
        let mut raw_paths: Vec<AttackPath> = Vec::new();
        let sources: Vec<&EntityNode> = nodes.iter().filter(|n| n.kind.is_source()).collect();

        for src in sources {
            if raw_paths.len() >= MAX_RAW_CANDIDATE_PATHS {
                break;
            }
            let mut visited: HashSet<&str> = HashSet::new();
            visited.insert(src.id.as_str());
            let mut path_nodes: Vec<&str> = vec![src.id.as_str()];
            let mut path_edges: Vec<&CausalEdge> = Vec::new();
            self.dfs_paths(
                src.id.as_str(),
                &adjacency,
                &mut visited,
                &mut path_nodes,
                &mut path_edges,
                &mut raw_paths,
            );
        }

        // Deduplicate identical node sequences (keeping highest risk_score), sort deterministically, cap at MAX_ATTACK_PATHS.
        let mut dedup_paths: BTreeMap<Vec<String>, AttackPath> = BTreeMap::new();
        for p in raw_paths {
            match dedup_paths.get(&p.node_ids) {
                Some(prev) if prev.risk_score >= p.risk_score => {}
                _ => {
                    dedup_paths.insert(p.node_ids.clone(), p);
                }
            }
        }

        let mut attack_paths: Vec<AttackPath> = dedup_paths.into_values().collect();
        attack_paths.sort_by(|a, b| {
            b.risk_score
                .cmp(&a.risk_score)
                .then_with(|| a.node_ids.len().cmp(&b.node_ids.len()))
                .then_with(|| a.entry_node_id.cmp(&b.entry_node_id))
                .then_with(|| a.target_node_id.cmp(&b.target_node_id))
                .then_with(|| a.node_ids.cmp(&b.node_ids))
        });
        attack_paths.truncate(MAX_ATTACK_PATHS);
        for (idx, path) in attack_paths.iter_mut().enumerate() {
            path.id = format!("PATH-{:03}", idx + 1);
        }

        // Select Top-K Choke Points via greedy hitting-set path-breaking cover.
        let choke_points = self.compute_choke_points(&attack_paths, &edges, top_k_choke_points);

        // Cluster related attack paths & active attacker signals into IncidentCases.
        let active_attacker_signals = nodes
            .iter()
            .filter(|n| n.kind == EntityNodeKind::AttackerIndicator)
            .count();
        let incident_cases = self.build_incident_cases(
            &attack_paths,
            &choke_points,
            &edges,
            active_attacker_signals,
        );

        let external_entrypoints = nodes
            .iter()
            .filter(|n| n.kind == EntityNodeKind::ExternalEntrypoint)
            .count();
        let crown_jewels = nodes
            .iter()
            .filter(|n| n.kind == EntityNodeKind::CrownJewel || n.crown_jewel)
            .count();

        ExposureGraphReport {
            generated_at: Timestamp::now().to_string(),
            workspace_or_scope: self.scope.clone(),
            nodes,
            edges,
            attack_paths,
            choke_points,
            incident_cases,
            external_entrypoints,
            crown_jewels,
            active_attacker_signals,
            net_tx_bytes: 0,
        }
    }

    /// Recursive cycle-safe simple-path DFS. Returns `true` if this branch reached a `CrownJewel`.
    fn dfs_paths<'a>(
        &'a self,
        current_id: &'a str,
        adjacency: &BTreeMap<&'a str, Vec<&'a CausalEdge>>,
        visited: &mut HashSet<&'a str>,
        path_nodes: &mut Vec<&'a str>,
        path_edges: &mut Vec<&'a CausalEdge>,
        out: &mut Vec<AttackPath>,
    ) -> bool {
        if out.len() >= MAX_RAW_CANDIDATE_PATHS {
            return false;
        }

        let current_node = match self.nodes.get(current_id) {
            Some(n) => n,
            None => return false,
        };

        let depth = path_edges.len();
        let is_crown_target =
            depth > 0 && (current_node.kind == EntityNodeKind::CrownJewel || current_node.crown_jewel);
        if is_crown_target {
            out.push(self.materialize_attack_path(path_nodes, path_edges));
            return true;
        }

        let mut reached_crown_downstream = false;
        if depth < self.max_depth {
            if let Some(outgoing) = adjacency.get(current_id) {
                for edge in outgoing {
                    if out.len() >= MAX_RAW_CANDIDATE_PATHS {
                        break;
                    }
                    let next_id = edge.to.as_str();
                    if visited.contains(next_id) {
                        continue;
                    }
                    visited.insert(next_id);
                    path_nodes.push(next_id);
                    path_edges.push(edge);

                    let reached = self.dfs_paths(
                        next_id,
                        adjacency,
                        visited,
                        path_nodes,
                        path_edges,
                        out,
                    );
                    reached_crown_downstream |= reached;

                    path_edges.pop();
                    path_nodes.pop();
                    visited.remove(next_id);
                }
            }
        }

        // Emit IdentityOrSecret terminal path only when it does not extend into a CrownJewel
        // (avoids emitting noisy prefix duplicates when `Identity -> CrownJewel` exists).
        if depth > 0
            && current_node.kind == EntityNodeKind::IdentityOrSecret
            && !reached_crown_downstream
            && out.len() < MAX_RAW_CANDIDATE_PATHS
        {
            out.push(self.materialize_attack_path(path_nodes, path_edges));
        }

        reached_crown_downstream
    }

    fn materialize_attack_path(
        &self,
        path_nodes: &[&str],
        path_edges: &[&CausalEdge],
    ) -> AttackPath {
        let mut max_sev = Severity::Info;
        let mut has_kev = false;
        let mut starts_with_attacker = false;
        let mut reaches_crown = false;
        let mut labels: Vec<String> = Vec::with_capacity(path_nodes.len());

        for (idx, nid) in path_nodes.iter().enumerate() {
            if let Some(node) = self.nodes.get(*nid) {
                if node.severity > max_sev {
                    max_sev = node.severity;
                }
                has_kev |= node.is_cisa_kev;
                if idx == 0 && node.kind == EntityNodeKind::AttackerIndicator {
                    starts_with_attacker = true;
                }
                if idx + 1 == path_nodes.len()
                    && (node.kind == EntityNodeKind::CrownJewel || node.crown_jewel)
                {
                    reaches_crown = true;
                }
                labels.push(node.label.clone());
            } else {
                labels.push((*nid).to_string());
            }
        }

        let mut has_canary = false;
        let mut total_weight: u32 = 0;
        let mut edge_rules: Vec<String> = Vec::with_capacity(path_edges.len());
        let mut mitre_chain: Vec<String> = Vec::new();

        for edge in path_edges {
            total_weight = total_weight.saturating_add(edge.weight);
            if edge.kind == CausalEdgeKind::TriggersCanary {
                has_canary = true;
            }
            if !edge_rules.contains(&edge.evidence_rule_id) {
                edge_rules.push(edge.evidence_rule_id.clone());
            }
            if let Some(ref m) = edge.mitre_attack {
                if !m.trim().is_empty() && !mitre_chain.contains(m) {
                    mitre_chain.push(m.clone());
                }
            }
        }

        let base_score: u32 = match max_sev {
            Severity::Critical => 70,
            Severity::High => 55,
            Severity::Medium => 38,
            Severity::Low => 22,
            Severity::Info => 10,
        };
        let hop_bonus: u32 = match path_edges.len() {
            0..=1 => 10,
            2 => 7,
            3 => 4,
            4 => 2,
            _ => 0,
        };
        let kev_bonus: u32 = if has_kev { 15 } else { 0 };
        let attacker_bonus: u32 = if starts_with_attacker { 12 } else { 0 };
        let canary_bonus: u32 = if has_canary { 15 } else { 0 };
        let crown_bonus: u32 = if reaches_crown { 8 } else { 0 };
        let weight_penalty: u32 = total_weight
            .saturating_sub(path_edges.len() as u32)
            .min(12);

        let risk_score = base_score
            .saturating_add(hop_bonus)
            .saturating_add(kev_bonus)
            .saturating_add(attacker_bonus)
            .saturating_add(canary_bonus)
            .saturating_add(crown_bonus)
            .saturating_sub(weight_penalty)
            .min(100);

        let score_severity = if risk_score >= 85 {
            Severity::Critical
        } else if risk_score >= 65 {
            Severity::High
        } else if risk_score >= 40 {
            Severity::Medium
        } else if risk_score >= 20 {
            Severity::Low
        } else {
            Severity::Info
        };
        let severity = max_sev.max(score_severity);

        let summary = labels.join(" -> ");
        let entry_node_id = path_nodes.first().copied().unwrap_or_default().to_string();
        let target_node_id = path_nodes.last().copied().unwrap_or_default().to_string();

        AttackPath {
            id: String::new(),
            entry_node_id,
            target_node_id,
            node_ids: path_nodes.iter().map(|s| (*s).to_string()).collect(),
            edge_rules,
            risk_score,
            severity,
            summary,
            mitre_chain,
        }
    }

    fn compute_choke_points(
        &self,
        attack_paths: &[AttackPath],
        edges: &[CausalEdge],
        top_k: usize,
    ) -> Vec<ChokePoint> {
        let total_paths = attack_paths.len();
        if total_paths == 0 || top_k == 0 {
            return Vec::new();
        }

        // Precompute candidate path membership per remediable node (exclude immutable CrownJewel targets).
        let mut node_to_paths: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (idx, path) in attack_paths.iter().enumerate() {
            let mut seen_in_path: HashSet<&str> = HashSet::new();
            for nid in &path.node_ids {
                if !seen_in_path.insert(nid.as_str()) {
                    continue;
                }
                if let Some(node) = self.nodes.get(nid) {
                    if node.kind == EntityNodeKind::CrownJewel {
                        continue;
                    }
                    node_to_paths.entry(nid.as_str()).or_default().push(idx);
                }
            }
        }

        let mut uncovered: BTreeSet<usize> = (0..total_paths).collect();
        let mut selected: HashSet<String> = HashSet::new();
        let mut results: Vec<ChokePoint> = Vec::new();

        struct ChokeCandidate<'a> {
            node_id: &'a str,
            newly_broken: Vec<usize>,
            risk_reduced: u32,
            has_direct_fix: bool,
            actionability_tier: u8,
            is_cisa_kev: bool,
            severity: Severity,
        }

        while results.len() < top_k && !uncovered.is_empty() {
            let mut best_choice: Option<ChokeCandidate<'_>> = None;

            for (&nid, path_indices) in &node_to_paths {
                if selected.contains(nid) {
                    continue;
                }
                let newly_broken: Vec<usize> = path_indices
                    .iter()
                    .copied()
                    .filter(|idx| uncovered.contains(idx))
                    .collect();
                if newly_broken.is_empty() {
                    continue;
                }
                let broken_count = newly_broken.len();
                let risk_reduced: u32 = newly_broken
                    .iter()
                    .map(|&idx| attack_paths[idx].risk_score)
                    .sum();
                let node = match self.nodes.get(nid) {
                    Some(n) => n,
                    None => continue,
                };
                let has_direct_fix = self
                    .node_fixes
                    .get(nid)
                    .map(|r| r.is_direct_finding)
                    .unwrap_or(false);
                let actionability_tier: u8 = match node.kind {
                    EntityNodeKind::ExternalEntrypoint
                    | EntityNodeKind::CodeOrPackage
                    | EntityNodeKind::McpToolOrAgent
                    | EntityNodeKind::IdentityOrSecret => {
                        if has_direct_fix {
                            3
                        } else {
                            2
                        }
                    }
                    EntityNodeKind::AttackerIndicator => 2,
                    EntityNodeKind::WorkloadOrHost => 1,
                    EntityNodeKind::CrownJewel => 0,
                };

                let is_better = match &best_choice {
                    None => true,
                    Some(best) => {
                        let cand_key = (
                            broken_count,
                            risk_reduced,
                            has_direct_fix,
                            actionability_tier,
                            node.is_cisa_kev,
                            node.severity,
                            Reverse(nid),
                        );
                        let best_key = (
                            best.newly_broken.len(),
                            best.risk_reduced,
                            best.has_direct_fix,
                            best.actionability_tier,
                            best.is_cisa_kev,
                            best.severity,
                            Reverse(best.node_id),
                        );
                        cand_key > best_key
                    }
                };

                if is_better {
                    best_choice = Some(ChokeCandidate {
                        node_id: nid,
                        newly_broken,
                        risk_reduced,
                        has_direct_fix,
                        actionability_tier,
                        is_cisa_kev: node.is_cisa_kev,
                        severity: node.severity,
                    });
                }
            }

            let Some(best) = best_choice else {
                break;
            };
            let best_nid = best.node_id;
            let newly_broken = best.newly_broken;
            let risk_reduced = best.risk_reduced;

            for idx in &newly_broken {
                uncovered.remove(idx);
            }
            selected.insert(best_nid.to_string());

            let node = &self.nodes[best_nid];
            let (primary_rule_id, recommended_fix) =
                self.resolve_choke_remediation(best_nid, &newly_broken, attack_paths, edges);
            let paths_broken = newly_broken.len();
            let coverage_pct =
                ((paths_broken as f32 / total_paths as f32) * 1000.0).round() / 10.0;

            results.push(ChokePoint {
                rank: results.len() + 1,
                node_id: node.id.clone(),
                label: node.label.clone(),
                kind: node.kind,
                paths_broken,
                total_risk_reduced: risk_reduced,
                coverage_pct,
                primary_rule_id,
                recommended_fix,
            });
        }

        results
    }

    fn resolve_choke_remediation(
        &self,
        node_id: &str,
        broken_indices: &[usize],
        attack_paths: &[AttackPath],
        edges: &[CausalEdge],
    ) -> (String, String) {
        if let Some(rem) = self.node_fixes.get(node_id) {
            return (rem.rule_id.clone(), rem.fix.clone());
        }

        // Fallback to the highest-priority incident edge directly attached to `node_id` on the broken paths.
        let mut broken_rules: HashSet<&str> = HashSet::new();
        for &idx in broken_indices {
            for r in &attack_paths[idx].edge_rules {
                broken_rules.insert(r.as_str());
            }
        }

        let best_edge = edges
            .iter()
            .filter(|e| e.from == node_id || e.to == node_id)
            .min_by_key(|e| {
                (
                    !broken_rules.contains(e.evidence_rule_id.as_str()),
                    e.weight,
                    e.evidence_rule_id.as_str(),
                )
            });

        if let Some(edge) = best_edge {
            let fix = if edge.remediation_hint.trim().is_empty() {
                format!(
                    "Harden `{node_id}` to break rule `{}` ({})",
                    edge.evidence_rule_id, edge.rationale
                )
            } else {
                edge.remediation_hint.clone()
            };
            return (edge.evidence_rule_id.clone(), fix);
        }

        let anchor = self
            .nodes
            .get(node_id)
            .and_then(|n| n.source_anchors.first())
            .cloned()
            .unwrap_or_else(|| node_id.to_string());
        (
            "VAEGIS-GRAPH-CHOKE".to_string(),
            format!("Review and isolate `{node_id}` anchored at `{anchor}`"),
        )
    }

    fn build_incident_cases(
        &self,
        attack_paths: &[AttackPath],
        choke_points: &[ChokePoint],
        edges: &[CausalEdge],
        active_attacker_signals: usize,
    ) -> Vec<IncidentCase> {
        let mut cases: Vec<IncidentCase> = Vec::new();

        if !attack_paths.is_empty() {
            // Connected components over attack paths sharing any entity node.
            let mut parent: Vec<usize> = (0..attack_paths.len()).collect();
            let mut node_first_path: HashMap<&str, usize> = HashMap::new();

            for (idx, path) in attack_paths.iter().enumerate() {
                for nid in &path.node_ids {
                    if let Some(&first_idx) = node_first_path.get(nid.as_str()) {
                        uf_union(&mut parent, first_idx, idx);
                    } else {
                        node_first_path.insert(nid.as_str(), idx);
                    }
                }
            }

            let mut groups: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for idx in 0..attack_paths.len() {
                let root = uf_find(&mut parent, idx);
                groups.entry(root).or_default().push(idx);
            }

            for path_indices in groups.into_values() {
                let mut affected_set: BTreeSet<String> = BTreeSet::new();
                let mut path_ids: Vec<String> = Vec::new();
                let mut max_sev = Severity::Info;
                let mut stages: Vec<String> = Vec::new();
                let mut has_kev = false;
                let mut has_attacker = false;

                for &idx in &path_indices {
                    let p = &attack_paths[idx];
                    path_ids.push(p.id.clone());
                    if p.severity > max_sev {
                        max_sev = p.severity;
                    }
                    for nid in &p.node_ids {
                        affected_set.insert(nid.clone());
                        if let Some(n) = self.nodes.get(nid) {
                            if n.is_cisa_kev {
                                has_kev = true;
                            }
                            if n.kind == EntityNodeKind::AttackerIndicator {
                                has_attacker = true;
                            }
                        }
                    }
                    for win in p.node_ids.windows(2) {
                        if let Some(edge) = edges
                            .iter()
                            .find(|e| e.from == win[0] && e.to == win[1])
                        {
                            let stage = edge.kind.stage_label().to_string();
                            if !stages.contains(&stage) {
                                stages.push(stage);
                            }
                        }
                    }
                }

                if has_kev && !stages.iter().any(|s| s.contains("CISA KEV")) {
                    stages.push("CISA KEV Exploitation Risk".to_string());
                }

                let top_choke_point = choke_points
                    .iter()
                    .find(|cp| affected_set.contains(&cp.node_id))
                    .map(|cp| cp.node_id.clone());

                let lead_path = &attack_paths[path_indices[0]];
                let entry_label = self
                    .nodes
                    .get(&lead_path.entry_node_id)
                    .map(|n| n.label.as_str())
                    .unwrap_or(&lead_path.entry_node_id);
                let target_label = self
                    .nodes
                    .get(&lead_path.target_node_id)
                    .map(|n| n.label.as_str())
                    .unwrap_or(&lead_path.target_node_id);

                let prefix = if has_attacker {
                    "Active Threat Campaign"
                } else {
                    "Exposure Chain"
                };
                let title = format!(
                    "{prefix}: {entry_label} -> {target_label} ({} path{})",
                    path_ids.len(),
                    if path_ids.len() == 1 { "" } else { "s" }
                );

                cases.push(IncidentCase {
                    case_id: String::new(),
                    title,
                    severity: max_sev,
                    stages_observed: stages,
                    affected_nodes: affected_set.into_iter().collect(),
                    attack_path_ids: path_ids,
                    top_choke_point,
                });
            }
        } else if active_attacker_signals > 0 {
            let mut affected_set: BTreeSet<String> = BTreeSet::new();
            let mut max_sev = Severity::Medium;
            for node in self.nodes.values() {
                if node.kind == EntityNodeKind::AttackerIndicator {
                    affected_set.insert(node.id.clone());
                    if node.severity > max_sev {
                        max_sev = node.severity;
                    }
                    for edge in edges {
                        if edge.from == node.id {
                            affected_set.insert(edge.to.clone());
                        }
                    }
                }
            }
            cases.push(IncidentCase {
                case_id: String::new(),
                title: format!(
                    "Active Attacker Probing ({} indicator{}) on {}",
                    active_attacker_signals,
                    if active_attacker_signals == 1 { "" } else { "s" },
                    self.scope
                ),
                severity: max_sev,
                stages_observed: vec!["Active Attacker Signal".to_string()],
                affected_nodes: affected_set.into_iter().collect(),
                attack_path_ids: Vec::new(),
                top_choke_point: None,
            });
        }

        cases.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then_with(|| b.attack_path_ids.len().cmp(&a.attack_path_ids.len()))
                .then_with(|| a.title.cmp(&b.title))
        });
        for (idx, case) in cases.iter_mut().enumerate() {
            case.case_id = format!("INC-{:03}", idx + 1);
        }

        cases
    }
}

// ============================================================================
// Report Adapters: Markdown, ASCII (120-col), and VerifiedAlert / ScanSummary
// ============================================================================

/// Renders a concise Markdown report with Top-K Choke Points, Attack Paths, Incident Cases,
/// and a syntax-safe Mermaid `flowchart LR` diagram.
pub fn render_exposure_graph_markdown(report: &ExposureGraphReport) -> String {
    let mut md = String::new();
    let _ = writeln!(
        md,
        "# VAegis Exposure & Attack-Graph Report (Read-Only · Air-Gapped)\n"
    );
    let _ = writeln!(md, "| Metric | Value |");
    let _ = writeln!(md, "| --- | --- |");
    let _ = writeln!(md, "| Scope | `{}` |", escape_md_cell(&report.workspace_or_scope));
    let _ = writeln!(md, "| Generated At | `{}` |", report.generated_at);
    let _ = writeln!(
        md,
        "| Graph Topology | {} nodes · {} directed causal edges |",
        report.nodes.len(),
        report.edges.len()
    );
    let _ = writeln!(
        md,
        "| Exposure Surface | {} external entrypoints · {} Crown Jewels · {} active attacker signals |",
        report.external_entrypoints, report.crown_jewels, report.active_attacker_signals
    );
    let _ = writeln!(
        md,
        "| Prioritized Findings | {} attack paths · {} Top-K choke points · {} incident cases |",
        report.attack_paths.len(),
        report.choke_points.len(),
        report.incident_cases.len()
    );
    let _ = writeln!(md, "| Telemetry Egress | `NET TX: {} B` (Read-Only) |", report.net_tx_bytes);

    let _ = writeln!(
        md,
        "\n## Top-K Choke Points ({})\n",
        report.choke_points.len()
    );
    if report.choke_points.is_empty() {
        let _ = writeln!(md, "_No remediable attack paths detected._");
    } else {
        let _ = writeln!(
            md,
            "| Rank | Node | Kind | Paths Broken | Coverage | Risk Reduced | Rule | Read-Only HITL Fix |"
        );
        let _ = writeln!(md, "| ---: | --- | --- | ---: | ---: | ---: | --- | --- |");
        for cp in &report.choke_points {
            let _ = writeln!(
                md,
                "| #{} | `{}` ({}) | `{}` | {} | {:.1}% | {} | `{}` | {} |",
                cp.rank,
                escape_md_cell(&cp.node_id),
                escape_md_cell(&cp.label),
                cp.kind.as_str(),
                cp.paths_broken,
                cp.coverage_pct,
                cp.total_risk_reduced,
                escape_md_cell(&cp.primary_rule_id),
                escape_md_cell(&cp.recommended_fix),
            );
        }
    }

    let _ = writeln!(
        md,
        "\n## Critical Attack Paths ({})\n",
        report.attack_paths.len()
    );
    if report.attack_paths.is_empty() {
        let _ = writeln!(md, "_No end-to-end attack paths to sensitive assets were found._");
    } else {
        let _ = writeln!(md, "| ID | Risk | Severity | Chain | Evidence Rules | MITRE |");
        let _ = writeln!(md, "| --- | ---: | --- | --- | --- | --- |");
        for path in &report.attack_paths {
            let mitre = if path.mitre_chain.is_empty() {
                "-".to_string()
            } else {
                path.mitre_chain.join(", ")
            };
            let _ = writeln!(
                md,
                "| `{}` | {}/100 | **{}** | {} | `{}` | `{}` |",
                path.id,
                path.risk_score,
                path.severity.as_str(),
                escape_md_cell(&path.summary),
                escape_md_cell(&path.edge_rules.join(", ")),
                escape_md_cell(&mitre),
            );
        }
    }

    if !report.incident_cases.is_empty() {
        let _ = writeln!(
            md,
            "\n## Correlated Incident Cases ({})\n",
            report.incident_cases.len()
        );
        for case in &report.incident_cases {
            let choke = case.top_choke_point.as_deref().unwrap_or("none");
            let _ = writeln!(
                md,
                "- **{}** [{}] {} — stages: {} · paths: {} · top choke point: `{}`",
                case.case_id,
                case.severity.as_str(),
                case.title,
                case.stages_observed.join(" -> "),
                if case.attack_path_ids.is_empty() {
                    "none".to_string()
                } else {
                    case.attack_path_ids.join(", ")
                },
                choke
            );
        }
    }

    let _ = writeln!(md, "\n## Exposure Graph (Mermaid)\n");
    if report.nodes.is_empty() || report.edges.is_empty() {
        let _ = writeln!(md, "_Graph is empty._");
    } else {
        let _ = writeln!(md, "```mermaid");
        let _ = writeln!(md, "flowchart LR");

        // Assign compact, syntax-safe Mermaid node IDs (`n0`, `n1`, ...).
        let mut mermaid_ids: BTreeMap<&str, String> = BTreeMap::new();
        let node_map: BTreeMap<&str, &EntityNode> =
            report.nodes.iter().map(|n| (n.id.as_str(), n)).collect();

        // Prioritize edges appearing on attack paths, capped at 48 edges for readability.
        let mut path_edge_pairs: HashSet<(&str, &str)> = HashSet::new();
        for p in &report.attack_paths {
            for win in p.node_ids.windows(2) {
                path_edge_pairs.insert((win[0].as_str(), win[1].as_str()));
            }
        }

        let mut selected_edges: Vec<&CausalEdge> = report.edges.iter().collect();
        selected_edges.sort_by_key(|e| {
            (
                !path_edge_pairs.contains(&(e.from.as_str(), e.to.as_str())),
                e.weight,
                e.from.as_str(),
                e.to.as_str(),
            )
        });
        selected_edges.truncate(48);

        let mut referenced_nodes: BTreeSet<&str> = BTreeSet::new();
        for edge in &selected_edges {
            referenced_nodes.insert(edge.from.as_str());
            referenced_nodes.insert(edge.to.as_str());
        }

        for (idx, nid) in referenced_nodes.iter().enumerate() {
            let mid = format!("n{idx}");
            let label = node_map
                .get(nid)
                .map(|n| format!("[{}] {}", n.kind.display_badge(), n.label))
                .unwrap_or_else(|| (*nid).to_string());
            let _ = writeln!(md, "    {mid}[\"{}\"]", sanitize_mermaid_label(&label));
            mermaid_ids.insert(*nid, mid);
        }

        for edge in &selected_edges {
            if let (Some(from_mid), Some(to_mid)) = (
                mermaid_ids.get(edge.from.as_str()),
                mermaid_ids.get(edge.to.as_str()),
            ) {
                let edge_label = sanitize_mermaid_label(&format!(
                    "{} ({})",
                    edge.kind.as_str(),
                    edge.evidence_rule_id
                ));
                let _ = writeln!(md, "    {from_mid} -->|\"{edge_label}\"| {to_mid}");
            }
        }
        let _ = writeln!(md, "```");
    }

    md
}

/// Renders a crisp 120-column ASCII exposure & choke-point overview suitable for CLI/TUI terminals.
pub fn render_exposure_graph_ascii(report: &ExposureGraphReport) -> String {
    const WIDTH: usize = 120;
    let sep_eq = "=".repeat(WIDTH);
    let sep_dash = "-".repeat(WIDTH);

    let mut out = String::new();
    let _ = writeln!(out, "{sep_eq}");
    let header = format!(
        " VAEGIS EXPOSURE & ATTACK-GRAPH ENGINE | SCOPE: {} | NET TX: {} B | READ-ONLY",
        truncate_chars(&report.workspace_or_scope, 44),
        report.net_tx_bytes
    );
    let _ = writeln!(out, "{}", truncate_chars(&header, WIDTH));
    let stats = format!(
        " Nodes: {} | Edges: {} | Entrypoints: {} | Crown Jewels: {} | Attackers: {} | Paths: {} | Chokes: {} | Cases: {}",
        report.nodes.len(),
        report.edges.len(),
        report.external_entrypoints,
        report.crown_jewels,
        report.active_attacker_signals,
        report.attack_paths.len(),
        report.choke_points.len(),
        report.incident_cases.len()
    );
    let _ = writeln!(out, "{}", truncate_chars(&stats, WIDTH));
    let _ = writeln!(out, "{sep_eq}");

    let _ = writeln!(out, " TOP-K CHOKE POINTS (Greedy Hitting-Set Path-Breaking Cover)");
    let _ = writeln!(out, "{sep_dash}");
    if report.choke_points.is_empty() {
        let _ = writeln!(out, " (none — no attack paths to Crown Jewels or sensitive identities)");
    } else {
        let _ = writeln!(
            out,
            " {:<4} {:<10} {:<28} {:>6} {:>7} {:>6}  HITL FIX",
            "RANK", "KIND", "NODE", "BROKEN", "COVER", "RISK"
        );
        for cp in &report.choke_points {
            let line = format!(
                " #{:<3} {:<10} {:<28} {:>6} {:>6.1}% {:>6}  {}",
                cp.rank,
                cp.kind.display_badge(),
                truncate_chars(&cp.label, 28),
                cp.paths_broken,
                cp.coverage_pct,
                cp.total_risk_reduced,
                truncate_chars(&cp.recommended_fix, 48)
            );
            let _ = writeln!(out, "{}", truncate_chars(&line, WIDTH));
        }
    }

    let _ = writeln!(out, "{sep_dash}");
    let _ = writeln!(out, " PRIORITIZED ATTACK PATHS ({})", report.attack_paths.len());
    let _ = writeln!(out, "{sep_dash}");
    if report.attack_paths.is_empty() {
        let _ = writeln!(out, " (none)");
    } else {
        for path in report.attack_paths.iter().take(12) {
            let header_line = format!(
                " [{} | RISK {:>3}/100 | {:<8}] {}",
                path.id,
                path.risk_score,
                path.severity.as_str(),
                truncate_chars(&path.summary, 82)
            );
            let _ = writeln!(out, "{}", truncate_chars(&header_line, WIDTH));
            let detail_line = format!(
                "   rules: {} | mitre: {}",
                truncate_chars(&path.edge_rules.join(", "), 64),
                if path.mitre_chain.is_empty() {
                    "-".to_string()
                } else {
                    truncate_chars(&path.mitre_chain.join(" -> "), 32)
                }
            );
            let _ = writeln!(out, "{}", truncate_chars(&detail_line, WIDTH));
        }
    }

    if !report.incident_cases.is_empty() {
        let _ = writeln!(out, "{sep_dash}");
        let _ = writeln!(out, " INCIDENT CASES ({})", report.incident_cases.len());
        let _ = writeln!(out, "{sep_dash}");
        for case in &report.incident_cases {
            let line = format!(
                " [{} | {:<8}] {} (choke: {})",
                case.case_id,
                case.severity.as_str(),
                truncate_chars(&case.title, 70),
                case.top_choke_point.as_deref().unwrap_or("none")
            );
            let _ = writeln!(out, "{}", truncate_chars(&line, WIDTH));
        }
    }

    let _ = writeln!(out, "{sep_eq}");
    out
}

/// Converts prioritized Attack Paths and Top-K Choke Points into `VerifiedAlert` entries with
/// `source_kind: AlertSourceKind::ExposureGraph` for direct SARIF and HTML5 report integration.
pub fn exposure_graph_to_verified_alerts(report: &ExposureGraphReport) -> Vec<VerifiedAlert> {
    if report.attack_paths.is_empty() {
        return Vec::new();
    }

    let node_map: HashMap<&str, &EntityNode> =
        report.nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut alerts: Vec<VerifiedAlert> = Vec::new();

    // 1. Emit Top-K Choke Point remediation alerts
    for cp in &report.choke_points {
        let node = node_map.get(cp.node_id.as_str()).copied();
        let (file_path, line_start) = node
            .and_then(|n| n.source_anchors.first())
            .map(|a| parse_anchor_file_line(a, &report.workspace_or_scope))
            .unwrap_or_else(|| (report.workspace_or_scope.clone(), 1));
        let anchors_lines: Vec<String> = node
            .map(|n| {
                n.source_anchors
                    .iter()
                    .take(4)
                    .map(|a| format!("anchor: {a}"))
                    .collect()
            })
            .unwrap_or_default();
        let severity = node.map(|n| n.severity).unwrap_or(Severity::High);

        alerts.push(VerifiedAlert {
            id: format!("VAEGIS-GRAPH-CHOKE-{:02}", cp.rank),
            title: format!(
                "Choke Point #{}: {} (breaks {}/{} paths, {:.1}% coverage)",
                cp.rank,
                cp.label,
                cp.paths_broken,
                report.attack_paths.len(),
                cp.coverage_pct
            ),
            severity,
            cwe_id: "CWE-284".to_string(),
            cve_id: node.and_then(|n| n.metadata.get("cve_id").cloned()),
            mitre_attack: None,
            compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::Nd13D23],
            evidence: EvidenceSnippet {
                file_path,
                line_start,
                line_end: line_start,
                code_lines: if anchors_lines.is_empty() {
                    vec![format!("node_id: {} | rule: {}", cp.node_id, cp.primary_rule_id)]
                } else {
                    anchors_lines
                },
                verified: true,
                verification_note: Some(format!(
                    "Exposure Graph Choke Point #{} grounded in rule {} ({} paths broken, risk reduced={})",
                    cp.rank, cp.primary_rule_id, cp.paths_broken, cp.total_risk_reduced
                )),
            },
            why_it_matters: format!(
                "Remediating `{}` breaks {} of {} attack paths ({:.1}% coverage, cumulative risk reduced: {}).",
                cp.label,
                cp.paths_broken,
                report.attack_paths.len(),
                cp.coverage_pct,
                cp.total_risk_reduced
            ),
            remediation: RemediationDiff {
                title: format!("Read-Only HITL Choke-Point Fix ({})", cp.primary_rule_id),
                removed_lines: Vec::new(),
                added_lines: vec![cp.recommended_fix.clone()],
                unified_diff: format!("+ {}", cp.recommended_fix),
            },
            verification_status: VerificationStatus::Verified,
            false_positive: false,
            source_kind: AlertSourceKind::ExposureGraph,
            exact_quote: Some(format!(
                "{} [{}] -> rule {}",
                cp.node_id,
                cp.kind.as_str(),
                cp.primary_rule_id
            )),
            redaction_hits: Vec::new(),
            suggested_containment_cmd: Some(cp.recommended_fix.clone()),
            package_name: node.and_then(|n| n.metadata.get("package").cloned()),
            package_version: None,
            fixed_in: node.and_then(|n| n.metadata.get("fixed_in").cloned()),
            evidence_source: Some(format!("exposure_graph:choke:{}", cp.primary_rule_id)),
            is_cisa_kev: node.map(|n| n.is_cisa_kev).unwrap_or(false),
            kev_ransomware: false,
            crown_jewel: true,
        });
    }

    // 2. Emit Top Attack Path alerts
    for path in report.attack_paths.iter().take(MAX_EXPORTED_PATH_ALERTS) {
        let mut all_anchors: Vec<String> = Vec::new();
        let mut is_kev = false;
        let mut is_crown = false;
        for nid in &path.node_ids {
            if let Some(node) = node_map.get(nid.as_str()) {
                is_kev |= node.is_cisa_kev;
                is_crown |= node.crown_jewel || node.kind == EntityNodeKind::CrownJewel;
                for anc in &node.source_anchors {
                    if !all_anchors.contains(anc) {
                        all_anchors.push(anc.clone());
                    }
                }
            }
        }
        let (file_path, line_start) = all_anchors
            .first()
            .map(|a| parse_anchor_file_line(a, &report.workspace_or_scope))
            .unwrap_or_else(|| (report.workspace_or_scope.clone(), 1));

        let matching_choke = report
            .choke_points
            .iter()
            .find(|cp| path.node_ids.contains(&cp.node_id));
        let fix_text = matching_choke
            .map(|cp| format!("[Choke #{} {}] {}", cp.rank, cp.node_id, cp.recommended_fix))
            .unwrap_or_else(|| {
                format!(
                    "Break attack path {} by remediating rules: {}",
                    path.id,
                    path.edge_rules.join(", ")
                )
            });

        alerts.push(VerifiedAlert {
            id: format!("VAEGIS-GRAPH-{}", path.id),
            title: format!(
                "Attack Path {} (Risk {}/100): {}",
                path.id, path.risk_score, path.summary
            ),
            severity: path.severity,
            cwe_id: "CWE-284".to_string(),
            cve_id: None,
            mitre_attack: path.mitre_chain.first().cloned(),
            compliance_tags: vec![ComplianceTag::Tt09Nhnn, ComplianceTag::Nd13D23],
            evidence: EvidenceSnippet {
                file_path,
                line_start,
                line_end: line_start,
                code_lines: if all_anchors.is_empty() {
                    vec![format!("chain: {}", path.node_ids.join(" -> "))]
                } else {
                    all_anchors.into_iter().take(6).collect()
                },
                verified: true,
                verification_note: Some(format!(
                    "Verified {} hop(s) anchored to rules [{}]",
                    path.node_ids.len().saturating_sub(1),
                    path.edge_rules.join(", ")
                )),
            },
            why_it_matters: format!(
                "End-to-end exposure chain from `{}` to `{}` with risk score {}/100 via rules [{}].",
                path.entry_node_id,
                path.target_node_id,
                path.risk_score,
                path.edge_rules.join(", ")
            ),
            remediation: RemediationDiff {
                title: "Read-Only HITL Attack-Path Remediation".to_string(),
                removed_lines: Vec::new(),
                added_lines: vec![fix_text.clone()],
                unified_diff: format!("+ {fix_text}"),
            },
            verification_status: VerificationStatus::Verified,
            false_positive: false,
            source_kind: AlertSourceKind::ExposureGraph,
            exact_quote: Some(path.summary.clone()),
            redaction_hits: Vec::new(),
            suggested_containment_cmd: Some(fix_text),
            package_name: None,
            package_version: None,
            fixed_in: None,
            evidence_source: Some(format!("exposure_graph:path:{}", path.id)),
            is_cisa_kev: is_kev,
            kev_ransomware: false,
            crown_jewel: is_crown,
        });
    }

    alerts
}

/// Adapts an `ExposureGraphReport` into a `ScanSummary` for HTML5 / SARIF export pipelines.
pub fn exposure_graph_to_scan_summary(report: &ExposureGraphReport) -> ScanSummary {
    ScanSummary {
        target_path: report.workspace_or_scope.clone(),
        scanned_files: report.nodes.len(),
        skipped_files: 0,
        alerts: exposure_graph_to_verified_alerts(report),
        filtered_benign_count: 0,
        hallucination_rejected_count: 0,
        redacted_secrets_count: 0,
        scanned_at: report.generated_at.clone(),
        tier: Tier::Community,
        air_gapped: true,
        read_only: true,
        blind_spots: Vec::new(),
    }
}

// ============================================================================
// Internal Deterministic Helpers
// ============================================================================

fn canonical_slug(input: &str) -> String {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return "unknown".to_string();
    }
    let mut slug = String::with_capacity(trimmed.len().min(64));
    let mut last_dash = false;
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '.' || ch == '_' {
            slug.push(ch.to_ascii_lowercase());
            last_dash = false;
        } else if !last_dash && !slug.is_empty() {
            slug.push('-');
            last_dash = true;
        }
        if slug.len() >= 56 {
            break;
        }
    }
    let trimmed_slug = slug.trim_matches('-').to_string();
    if trimmed_slug.is_empty() {
        let mut hasher = Sha256::new();
        hasher.update(trimmed.as_bytes());
        let digest = hex::encode(hasher.finalize());
        return digest[..12].to_string();
    }
    if trimmed.len() > 56 {
        let mut hasher = Sha256::new();
        hasher.update(trimmed.as_bytes());
        let digest = hex::encode(hasher.finalize());
        format!("{trimmed_slug}-{}", &digest[..8])
    } else {
        trimmed_slug
    }
}

fn basename_of(path: &str) -> &str {
    path.rsplit(['/', '\\'])
        .find(|seg| !seg.is_empty())
        .unwrap_or(path)
}

fn compact_path_label(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.len() <= 48 {
        return trimmed.to_string();
    }
    basename_of(trimmed).to_string()
}

fn dedup_preserve_order(items: &mut Vec<String>) {
    let mut seen: HashSet<String> = HashSet::new();
    items.retain(|item| !item.is_empty() && seen.insert(item.clone()));
}

fn severity_weight(sev: Severity) -> u32 {
    match sev {
        Severity::Critical => 1,
        Severity::High => 2,
        Severity::Medium => 4,
        Severity::Low | Severity::Info => 6,
    }
}

fn map_harness_severity(sev: HarnessSeverity) -> Severity {
    match sev {
        HarnessSeverity::Critical => Severity::Critical,
        HarnessSeverity::High => Severity::High,
        HarnessSeverity::Medium => Severity::Medium,
        HarnessSeverity::Info => Severity::Info,
    }
}

fn alert_edge_weight(alert: &VerifiedAlert) -> u32 {
    if alert.is_cisa_kev
        || alert.severity == Severity::Critical
        || alert.source_kind == AlertSourceKind::CanaryTripwire
    {
        1
    } else {
        severity_weight(alert.severity)
    }
}

fn extract_alert_remediation(alert: &VerifiedAlert, anchor: &str) -> String {
    if let Some(ref cmd) = alert.suggested_containment_cmd {
        let trimmed = cmd.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if !alert.remediation.title.trim().is_empty() {
        if let Some(first_added) = alert
            .remediation
            .added_lines
            .iter()
            .find(|l| !l.trim().is_empty())
        {
            return format!(
                "{}: {} ({anchor})",
                alert.remediation.title.trim(),
                truncate_chars(first_added.trim(), 90)
            );
        }
        return format!("{} ({anchor})", alert.remediation.title.trim());
    }
    format!("Remediate {} at {anchor}", alert.id)
}

fn alert_metadata(alert: &VerifiedAlert) -> BTreeMap<String, String> {
    let mut meta = BTreeMap::new();
    meta.insert("rule_id".to_string(), alert.id.clone());
    meta.insert("cwe_id".to_string(), alert.cwe_id.clone());
    meta.insert(
        "source_kind".to_string(),
        alert.source_kind.badge().to_string(),
    );
    if let Some(ref cve) = alert.cve_id {
        meta.insert("cve_id".to_string(), cve.clone());
    }
    meta
}

fn is_crown_jewel_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("pg_hba.conf")
        || lower.contains("vault")
        || lower.contains("keychain")
        || lower.contains("secrets")
        || lower.contains("auth")
        || lower.contains("payment")
        || lower.contains("billing")
        || lower.contains("database")
        || lower.contains("shadow")
}

fn resolve_harness_host_label(report: &HarnessReport) -> String {
    if let Some(ref tel) = report.host_telemetry {
        if !tel.hostname.trim().is_empty() {
            return tel.hostname.trim().to_string();
        }
    }
    let stripped = strip_ssh_user(&report.target);
    if stripped.is_empty() {
        "local".to_string()
    } else {
        stripped.to_string()
    }
}

fn strip_ssh_user(target: &str) -> &str {
    target
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(target)
        .trim()
}

fn strip_port(addr: &str) -> &str {
    let trimmed = addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip;
        }
    }
    if let Some((ip, port_part)) = trimmed.rsplit_once(':') {
        if port_part.chars().all(|c| c.is_ascii_digit()) {
            return ip;
        }
    }
    trimmed
}

fn extract_port(addr: &str) -> Option<u16> {
    addr.rsplit_once(':')?.1.parse::<u16>().ok()
}

fn is_exposed_risky_listener(sock: &crate::network_harness::SocketEntry) -> bool {
    let is_listen = sock.state.to_ascii_uppercase().contains("LISTEN");
    if !is_listen {
        return false;
    }
    let ip = strip_port(&sock.local_addr);
    let is_wildcard = ip == "0.0.0.0" || ip == "::" || ip == "*";
    if !is_wildcard {
        return false;
    }
    match extract_port(&sock.local_addr) {
        Some(port) => {
            HIGH_RISK_PORTS.contains(&port)
                || matches!(
                    port,
                    22 | 23 | 2375 | 3306 | 5432 | 6379 | 8080 | 9200 | 11434 | 27017
                )
        }
        None => false,
    }
}

fn uf_find(parent: &mut [usize], mut x: usize) -> usize {
    while parent[x] != x {
        parent[x] = parent[parent[x]];
        x = parent[x];
    }
    x
}

fn uf_union(parent: &mut [usize], a: usize, b: usize) {
    let ra = uf_find(parent, a);
    let rb = uf_find(parent, b);
    if ra != rb {
        parent[rb] = ra;
    }
}

fn escape_md_cell(text: &str) -> String {
    text.replace('|', "\\|").replace(['\n', '\r'], " ")
}

fn sanitize_mermaid_label(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| match c {
            '"' | '\'' | '<' | '>' | '`' | '\n' | '\r' => ' ',
            _ => c,
        })
        .collect();
    truncate_chars(cleaned.trim(), 72)
}

fn truncate_chars(text: &str, max_chars: usize) -> String {
    let count = text.chars().count();
    if count <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn parse_anchor_file_line(anchor: &str, fallback_scope: &str) -> (String, usize) {
    if let Some((left, right)) = anchor.rsplit_once(':') {
        let numeric = right.strip_prefix('L').unwrap_or(right);
        if let Ok(line) = numeric.parse::<usize>() {
            return (left.to_string(), line.max(1));
        }
    }
    if anchor.trim().is_empty() {
        (fallback_scope.to_string(), 1)
    } else {
        (anchor.to_string(), 1)
    }
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fleet::{FleetHostEntry, FleetNodeReport};
    use crate::log_forensics::{EvidenceAnchor, ForensicBrief, LogAlert, LogFormat};
    use crate::network_harness::{
        DnsBeaconResult, DnsDomainAnalysis, FindingAnchor, HarnessFinding, HostTelemetryResult,
        IpAccessEntry, IpAccessResult, NetInspectResult, ProcLineageResult, ProcessEntry,
        SocketEntry,
    };

    fn make_alert(
        id: &str,
        title: &str,
        severity: Severity,
        source_kind: AlertSourceKind,
        file_path: &str,
        line_start: usize,
    ) -> VerifiedAlert {
        VerifiedAlert {
            id: id.to_string(),
            title: title.to_string(),
            severity,
            cwe_id: "CWE-89".to_string(),
            cve_id: None,
            mitre_attack: Some("T1190".to_string()),
            compliance_tags: vec![ComplianceTag::Tt09Nhnn],
            evidence: EvidenceSnippet {
                file_path: file_path.to_string(),
                line_start,
                line_end: line_start,
                code_lines: vec!["// verified evidence".to_string()],
                verified: true,
                verification_note: Some("verified".to_string()),
            },
            why_it_matters: "Real verified risk".to_string(),
            remediation: RemediationDiff {
                title: format!("Fix {id}"),
                removed_lines: Vec::new(),
                added_lines: vec![format!("Apply hardened config for {file_path}")],
                unified_diff: format!("+ Apply hardened config for {file_path}"),
            },
            verification_status: VerificationStatus::Verified,
            false_positive: false,
            source_kind,
            exact_quote: Some(title.to_string()),
            redaction_hits: Vec::new(),
            suggested_containment_cmd: None,
            package_name: None,
            package_version: None,
            fixed_in: None,
            evidence_source: Some(source_kind.badge().to_string()),
            is_cisa_kev: false,
            kev_ransomware: false,
            crown_jewel: false,
        }
    }

    fn make_scan_summary(target: &str, alerts: Vec<VerifiedAlert>) -> ScanSummary {
        ScanSummary {
            target_path: target.to_string(),
            scanned_files: 12,
            skipped_files: 0,
            alerts,
            filtered_benign_count: 40,
            hallucination_rejected_count: 0,
            redacted_secrets_count: 0,
            scanned_at: "2026-12-15T20:00:00Z".to_string(),
            tier: Tier::Community,
            air_gapped: true,
            read_only: true,
            blind_spots: Vec::new(),
        }
    }

    fn make_empty_harness(target: &str, hostname: &str) -> HarnessReport {
        HarnessReport {
            mode: "ssh-ro".to_string(),
            target: target.to_string(),
            read_only: true,
            net_tx_bytes: 0,
            ssh_tx_bytes: 0,
            telemetry_egress_bytes: 0,
            tool_steps_executed: 3,
            max_tool_steps: 9,
            timeout_secs: 15,
            elapsed_ms: 42.0,
            inspected_at: "2026-12-15T20:00:00Z".to_string(),
            processes: None,
            sockets: None,
            dns_analysis: None,
            log_slice: None,
            os_packages: None,
            ip_access: None,
            host_telemetry: Some(HostTelemetryResult {
                target: target.to_string(),
                hostname: hostname.to_string(),
                os_label: "Ubuntu 24.04".to_string(),
                kernel_release: "6.8.0".to_string(),
                arch: "x86_64".to_string(),
                cpu_cores: 4,
                cpu_pct: 12.0,
                load_1m: 0.3,
                load_5m: 0.2,
                load_15m: 0.1,
                mem_total_gb: 16.0,
                mem_used_gb: 4.0,
                mem_used_pct: 25.0,
                swap_total_gb: 0.0,
                swap_used_gb: 0.0,
                uptime_secs: 86_400,
                net_rx_bytes_total: 1024,
                net_tx_bytes_total: 512,
                net_interfaces: Vec::new(),
                disks: Vec::new(),
                collected_at: "2026-12-15T20:00:00Z".to_string(),
                notes: Vec::new(),
            }),
            network_flows: None,
            baseline_hits: Vec::new(),
            findings: Vec::new(),
            batch_summary: None,
            prompt_injection_quarantined_count: 0,
            secrets_redacted_count: 0,
            verified_findings_count: 0,
            unverified_findings_count: 0,
            notes: Vec::new(),
            tool_trace: Vec::new(),
        }
    }

    fn make_log_report(
        source: &str,
        ssh_target: Option<&str>,
        alerts: Vec<LogAlert>,
    ) -> LogForensicReport {
        LogForensicReport {
            sources: vec![source.to_string()],
            primary_source: source.to_string(),
            stream_sha256: "deadbeef".to_string(),
            disk_bytes_read: 4096,
            uncompressed_bytes_read: 4096,
            compressed_gzip_sources: 0,
            remote_ssh_target: ssh_target.map(ToString::to_string),
            ssh_tx_bytes: 0,
            ssh_rx_bytes: 0,
            net_tx_bytes: 0,
            detected_format: LogFormat::SyslogAuth,
            total_lines: 500,
            matched_lines: 20,
            parsed_lines: 500,
            oversized_lines_truncated: 0,
            invalid_utf8_lines: 0,
            nul_evasion_lines: 0,
            cardinality_overflow_detected: false,
            truncated_by_budget: false,
            secrets_redacted_count: 0,
            prompt_injections_detected: 0,
            first_timestamp: Some("2026-12-15T19:50:00Z".to_string()),
            last_timestamp: Some("2026-12-15T20:00:00Z".to_string()),
            elapsed_ms: 8.5,
            throughput_mb_per_sec: 120.0,
            lines_per_sec: 50_000.0,
            alerts,
            top_source_ips: Vec::new(),
            top_paths: Vec::new(),
            top_users: Vec::new(),
            top_domains: Vec::new(),
            status_code_counts: BTreeMap::new(),
            templates: Vec::new(),
            time_series: Vec::new(),
            blind_spots: Vec::new(),
            notes: Vec::new(),
            forensic_brief: ForensicBrief {
                markdown: String::new(),
                byte_len: 0,
                estimated_tokens: 0,
                max_bytes_budget: 4096,
                included_alerts: 0,
                total_alerts: 0,
                quarantined_excerpts: 0,
                onnx_checks_run: 0,
                truncated: false,
            },
        }
    }

    #[test]
    fn cross_layer_chaining_iac_kev_sqli_to_crown_jewel() {
        let mut iac_alert = make_alert(
            "VAEGIS-IAC-SYS-001",
            "Nginx listens publicly on 0.0.0.0:80 without TLS",
            Severity::High,
            AlertSourceKind::IacConfig,
            "deploy/nginx.conf",
            14,
        );
        iac_alert.suggested_containment_cmd =
            Some("Bind nginx to TLS-terminated ingress and restrict 0.0.0.0".to_string());

        let mut kev_alert = make_alert(
            "VAEGIS-DEPS-OPENSSL-0001",
            "OpenSSL Critical RCE (CISA KEV)",
            Severity::Critical,
            AlertSourceKind::DependencyCve,
            "Cargo.lock",
            88,
        );
        kev_alert.package_name = Some("openssl".to_string());
        kev_alert.package_version = Some("1.1.1".to_string());
        kev_alert.cve_id = Some("CVE-2023-0286".to_string());
        kev_alert.fixed_in = Some("3.0.8".to_string());
        kev_alert.is_cisa_kev = true;

        let mut sqli_alert = make_alert(
            "VAEGIS-SQLI-001",
            "SQL Injection in payment query builder",
            Severity::Critical,
            AlertSourceKind::StaticSast,
            "src/db.rs",
            42,
        );
        sqli_alert.crown_jewel = true;

        let summary = make_scan_summary("payments-api", vec![iac_alert, kev_alert, sqli_alert]);
        let report = ExposureGraphBuilder::new("payments-api")
            .ingest_scan_summary(&summary)
            .build(5);

        assert_eq!(report.net_tx_bytes, 0);
        assert_eq!(report.external_entrypoints, 1);
        assert!(report.crown_jewels >= 2);
        assert_eq!(report.attack_paths.len(), 2);

        // Both cross-layer paths start from the exposed Nginx entrypoint and reach Crown Jewels
        assert!(report
            .attack_paths
            .iter()
            .all(|p| p.entry_node_id == "entry:iac:deploy-nginx.conf"));
        assert!(report
            .attack_paths
            .iter()
            .any(|p| p.node_ids.iter().any(|n| n == "pkg:openssl@1.1.1")));
        assert!(report
            .attack_paths
            .iter()
            .any(|p| p.node_ids.iter().any(|n| n == "code:src-db.rs")));
        // CISA KEV path must score highest (Critical)
        assert!(report.attack_paths[0].risk_score >= 85);
        assert_eq!(report.attack_paths[0].severity, Severity::Critical);
        // Top choke point must be the shared Nginx entrypoint breaking 100% (2/2) of paths
        assert_eq!(report.choke_points.len(), 1);
        assert_eq!(report.choke_points[0].node_id, "entry:iac:deploy-nginx.conf");
        assert_eq!(report.choke_points[0].paths_broken, 2);
        assert!((report.choke_points[0].coverage_pct - 100.0).abs() < 0.01);
        assert_eq!(report.incident_cases.len(), 1);
    }

    #[test]
    fn mcp_poisoning_to_identity_to_crown_jewel_chain() {
        let mut mcp_alert = make_alert(
            "VAEGIS-MCP-001-0001",
            "MCP Tool Poisoning hidden instruction targeting secrets",
            Severity::Critical,
            AlertSourceKind::McpAgent,
            ".cursor/mcp.json",
            19,
        );
        mcp_alert.package_name = Some("payments-mcp".to_string());
        mcp_alert.crown_jewel = true;
        mcp_alert.suggested_containment_cmd =
            Some("Remove untrusted payments-mcp entry and pin SHA-256 manifest".to_string());

        let summary = make_scan_summary("agent-workspace", vec![mcp_alert]);
        let report = ExposureGraphBuilder::new("agent-workspace")
            .ingest_scan_summary(&summary)
            .build(5);

        assert!(!report.attack_paths.is_empty());
        let path = &report.attack_paths[0];
        assert_eq!(path.entry_node_id, "entry:mcp:payments-mcp");
        assert_eq!(path.target_node_id, "crown:mcp:payments-mcp");
        assert_eq!(
            path.node_ids,
            vec![
                "entry:mcp:payments-mcp",
                "mcp:payments-mcp",
                "ident:mcp:payments-mcp",
                "crown:mcp:payments-mcp",
            ]
        );
        assert!(report
            .nodes
            .iter()
            .any(|n| n.kind == EntityNodeKind::McpToolOrAgent && n.id == "mcp:payments-mcp"));
        assert!(report
            .nodes
            .iter()
            .any(|n| n.kind == EntityNodeKind::IdentityOrSecret && n.id == "ident:mcp:payments-mcp"));
        assert_eq!(report.choke_points[0].paths_broken, 1);
    }

    #[test]
    fn log_forensics_harness_and_fleet_correlation_graph() {
        // Host 1 (prod-01): targeted by attacker IP 198.51.100.44 + suspicious root process + C2 domain
        let mut h1 = make_empty_harness("ops@prod-01", "prod-01");
        h1.ip_access = Some(IpAccessResult {
            target: "ops@prod-01".to_string(),
            total_unique_ips: 1,
            public_ips_count: 1,
            active_peer_ips_count: 1,
            failed_auth_total: 25,
            accepted_auth_total: 1,
            prompt_injections_quarantined: 0,
            secrets_redacted: 0,
            entries: vec![IpAccessEntry {
                ip: "198.51.100.44".to_string(),
                scope: "PUBLIC".to_string(),
                active_sockets: 1,
                local_ports: vec![22],
                processes: vec!["sshd".to_string()],
                accepted_logins: 1,
                failed_auth_count: 25,
                users_targeted: vec!["root".to_string()],
                last_seen: Some("2026-12-15T19:59:00Z".to_string()),
                risk_signals: vec!["brute_force_then_accepted".to_string()],
            }],
            notes: Vec::new(),
        });
        h1.processes = Some(ProcLineageResult {
            target: "ops@prod-01".to_string(),
            total_observed: 1,
            suspicious_count: 1,
            secrets_redacted: 0,
            processes: vec![ProcessEntry {
                pid: 4444,
                ppid: Some(1),
                user: "root".to_string(),
                name: "sh".to_string(),
                exe_path: Some("/tmp/stage.sh".to_string()),
                cmdline: "/tmp/stage.sh".to_string(),
                exe_sha256: None,
                lineage: vec!["sshd -> sh".to_string()],
                suspicious_reasons: vec!["staged under /tmp/".to_string()],
                cpu_pct: 5.0,
                mem_pct: 1.0,
                rss_kb: 2048,
                codesign_status: None,
            }],
            notes: Vec::new(),
        });
        h1.dns_analysis = Some(DnsBeaconResult {
            window_secs: 3600,
            total_queries: 120,
            unique_domains: 1,
            dga_suspects: 1,
            beaconing_suspects: 1,
            elapsed_ms: 2.0,
            analyses: vec![DnsDomainAnalysis {
                domain: "x9k2p7q4m8.bad-c2.example".to_string(),
                query_count: 120,
                max_label: "x9k2p7q4m8".to_string(),
                max_label_len: 10,
                shannon_entropy: 4.1,
                dga_suspect: true,
                mean_interval_secs: Some(30.0),
                interval_stddev_secs: Some(0.4),
                interval_cv: Some(0.013),
                beaconing_suspect: true,
            }],
        });

        // Host 2 (prod-02): targeted by the exact same attacker IP 198.51.100.44 + exposed DB port
        let mut h2 = make_empty_harness("ops@prod-02", "prod-02");
        h2.ip_access = Some(IpAccessResult {
            target: "ops@prod-02".to_string(),
            total_unique_ips: 1,
            public_ips_count: 1,
            active_peer_ips_count: 1,
            failed_auth_total: 18,
            accepted_auth_total: 0,
            prompt_injections_quarantined: 0,
            secrets_redacted: 0,
            entries: vec![IpAccessEntry {
                ip: "198.51.100.44".to_string(),
                scope: "PUBLIC".to_string(),
                active_sockets: 0,
                local_ports: vec![22],
                processes: vec!["sshd".to_string()],
                accepted_logins: 0,
                failed_auth_count: 18,
                users_targeted: vec!["root".to_string()],
                last_seen: Some("2026-12-15T19:59:30Z".to_string()),
                risk_signals: vec!["ssh_brute_force".to_string()],
            }],
            notes: Vec::new(),
        });
        h2.sockets = Some(NetInspectResult {
            target: "ops@prod-02".to_string(),
            total_observed: 1,
            suspicious_count: 1,
            sockets: vec![SocketEntry {
                proto: "tcp".to_string(),
                local_addr: "0.0.0.0:5432".to_string(),
                remote_addr: "0.0.0.0:0".to_string(),
                remote_port: None,
                state: "LISTEN".to_string(),
                pid: Some(901),
                proc_name: "postgres".to_string(),
                suspicious_reasons: vec!["public wildcard bind on database port".to_string()],
            }],
            notes: Vec::new(),
        });

        let fleet = FleetReport {
            inspected_at: "2026-12-15T20:00:00Z".to_string(),
            total_hosts: 2,
            online_count: 2,
            degraded_count: 0,
            offline_count: 0,
            total_findings: 3,
            urgent_findings: 2,
            total_security_updates: 0,
            total_ssh_tx_bytes: 0,
            telemetry_egress_bytes: 0,
            elapsed_ms: 95.0,
            nodes: vec![
                FleetNodeReport {
                    host: FleetHostEntry {
                        id: "n1".to_string(),
                        label: "prod-01".to_string(),
                        ssh_target: "ops@prod-01".to_string(),
                        group: "prod".to_string(),
                        strict_host_key: true,
                        enabled: true,
                        log_file: None,
                    },
                    status: FleetHostStatus::Online,
                    error: None,
                    elapsed_ms: 40.0,
                    report: Some(h1),
                },
                FleetNodeReport {
                    host: FleetHostEntry {
                        id: "n2".to_string(),
                        label: "prod-02".to_string(),
                        ssh_target: "ops@prod-02".to_string(),
                        group: "prod".to_string(),
                        strict_host_key: true,
                        enabled: true,
                        log_file: None,
                    },
                    status: FleetHostStatus::Online,
                    error: None,
                    elapsed_ms: 45.0,
                    report: Some(h2),
                },
            ],
            correlations: Vec::new(),
        };

        // Correlate a LogForensicReport from prod-01 with KillChainProgression from the same IP
        let log_report = make_log_report(
            "/var/log/auth.log",
            Some("ops@prod-01"),
            vec![LogAlert {
                id: "LOG-001".to_string(),
                rule_id: "VAEGIS-LOG-KILLCHAIN-001".to_string(),
                category: LogAlertCategory::KillChainProgression,
                severity: Severity::Critical,
                title: "Multi-stage Kill-Chain Progression".to_string(),
                summary: "Recon -> SSH Brute Force -> Root Privilege Escalation".to_string(),
                count: 14,
                source_entity: Some("198.51.100.44".to_string()),
                entity_scope: Some("PUBLIC".to_string()),
                cwe_id: "CWE-287".to_string(),
                mitre_attack: Some("T1078".to_string()),
                compliance_tags: vec![ComplianceTag::Tt09Nhnn],
                first_seen: Some("2026-12-15T19:55:00Z".to_string()),
                last_seen: Some("2026-12-15T19:59:59Z".to_string()),
                anchors: vec![EvidenceAnchor {
                    file_path: "/var/log/auth.log".to_string(),
                    line_number: 1042,
                    byte_offset: 88120,
                    timestamp: Some("2026-12-15T19:59:59Z".to_string()),
                    excerpt: "Accepted publickey for root from 198.51.100.44".to_string(),
                    quarantined: false,
                }],
                suggested_containment_cmd: Some(
                    "sudo nft add element inet filter blocklist { 198.51.100.44 }".to_string(),
                ),
            }],
        );

        let report = ExposureGraphBuilder::new("prod-fleet")
            .ingest_fleet_report(&fleet)
            .ingest_log_report(&log_report)
            .build(5);

        assert_eq!(report.net_tx_bytes, 0);
        assert!(report.active_attacker_signals >= 2);
        // Cross-host pivot edge must exist between prod-01 and prod-02 via shared attacker IP
        assert!(report
            .edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::PivotsTo
                && e.evidence_rule_id == "VAEGIS-GRAPH-FLEET-PIVOT"));
        // Attack paths must span both prod-01 and prod-02
        assert!(report
            .attack_paths
            .iter()
            .any(|p| p.target_node_id == "crown:host:prod-01"));
        assert!(report
            .attack_paths
            .iter()
            .any(|p| p.target_node_id == "crown:host:prod-02"));
        assert!(!report.incident_cases.is_empty());
        assert_eq!(report.incident_cases[0].severity, Severity::Critical);
    }

    #[test]
    fn top_k_choke_point_ranking_breaks_most_paths_with_exact_coverage() {
        // Construct a deterministic funnel graph:
        //   entry:gw -> code:hub -> crown:db1
        //   entry:gw -> code:hub -> crown:db2
        //   entry:gw -> code:hub -> crown:db3
        //   entry:side -> code:side -> crown:db4
        // Total = 4 paths. `code:hub` (and `entry:gw`) break 3/4 (75.0%), `entry:side`/`code:side` breaks 1/4 (25.0%).
        let mut builder = ExposureGraphBuilder::new("funnel-test");

        let mk_node = |id: &str, kind: EntityNodeKind, label: &str, sev: Severity| EntityNode {
            id: id.to_string(),
            kind,
            label: label.to_string(),
            severity: sev,
            crown_jewel: kind == EntityNodeKind::CrownJewel,
            is_cisa_kev: false,
            source_anchors: vec![format!("{id}:1")],
            metadata: BTreeMap::new(),
        };

        builder
            .add_node(mk_node(
                "entry:gw-a",
                EntityNodeKind::ExternalEntrypoint,
                "Gateway A",
                Severity::High,
            ))
            .add_node(mk_node(
                "entry:gw-b",
                EntityNodeKind::ExternalEntrypoint,
                "Gateway B",
                Severity::High,
            ))
            .add_node(mk_node(
                "code:shared-auth",
                EntityNodeKind::CodeOrPackage,
                "Shared Auth Middleware",
                Severity::Critical,
            ))
            .add_node(mk_node(
                "entry:side",
                EntityNodeKind::ExternalEntrypoint,
                "Side Admin Port",
                Severity::Medium,
            ))
            .add_node(mk_node(
                "crown:db1",
                EntityNodeKind::CrownJewel,
                "Ledger DB",
                Severity::Critical,
            ))
            .add_node(mk_node(
                "crown:db2",
                EntityNodeKind::CrownJewel,
                "Vault Keys",
                Severity::Critical,
            ))
            .add_node(mk_node(
                "crown:db3",
                EntityNodeKind::CrownJewel,
                "PII Store",
                Severity::High,
            ));

        let mk_edge = |from: &str, to: &str, kind: CausalEdgeKind, rule: &str, fix: &str| {
            CausalEdge {
                from: from.to_string(),
                to: to.to_string(),
                kind,
                weight: 1,
                evidence_rule_id: rule.to_string(),
                rationale: format!("{from} -> {to}"),
                mitre_attack: Some("T1190".to_string()),
                remediation_hint: fix.to_string(),
            }
        };

        // 2 gateways feed into `code:shared-auth`, which reaches 2 crown jewels => 4 paths through `code:shared-auth`!
        // Plus 1 separate side path (`entry:side -> crown:db3`) => 5 total paths!
        builder
            .add_edge(mk_edge(
                "entry:gw-a",
                "code:shared-auth",
                CausalEdgeKind::Exposes,
                "R-GW-A",
                "Restrict GW-A",
            ))
            .add_edge(mk_edge(
                "entry:gw-b",
                "code:shared-auth",
                CausalEdgeKind::Exposes,
                "R-GW-B",
                "Restrict GW-B",
            ))
            .add_edge(mk_edge(
                "code:shared-auth",
                "crown:db1",
                CausalEdgeKind::AccessesSecretOrData,
                "R-AUTH-1",
                "Patch shared-auth token validation",
            ))
            .add_edge(mk_edge(
                "code:shared-auth",
                "crown:db2",
                CausalEdgeKind::AccessesSecretOrData,
                "R-AUTH-2",
                "Patch shared-auth token validation",
            ))
            .add_edge(mk_edge(
                "entry:side",
                "crown:db3",
                CausalEdgeKind::Exposes,
                "R-SIDE",
                "Close side admin port",
            ));

        let report = builder.build(5);
        assert_eq!(report.attack_paths.len(), 5);
        // Greedy hitting-set MUST pick `code:shared-auth` as Rank #1 (breaks 4/5 = 80.0%)
        // and `entry:side` as Rank #2 (breaks remaining 1/5 = 20.0%), then stop at 100% cover!
        assert_eq!(report.choke_points.len(), 2);
        assert_eq!(report.choke_points[0].rank, 1);
        assert_eq!(report.choke_points[0].node_id, "code:shared-auth");
        assert_eq!(report.choke_points[0].paths_broken, 4);
        assert!((report.choke_points[0].coverage_pct - 80.0).abs() < 0.01);

        assert_eq!(report.choke_points[1].rank, 2);
        assert_eq!(report.choke_points[1].node_id, "entry:side");
        assert_eq!(report.choke_points[1].paths_broken, 1);
        assert!((report.choke_points[1].coverage_pct - 20.0).abs() < 0.01);
    }

    #[test]
    fn empty_and_clean_workspace_returns_zero_paths_and_choke_points() {
        let empty_scan = make_scan_summary("clean-repo", Vec::new());
        let empty_harness = make_empty_harness("local", "clean-host");
        let empty_log = make_log_report("/var/log/clean.log", None, Vec::new());

        let report = ExposureGraphBuilder::new("clean-repo")
            .ingest_scan_summary(&empty_scan)
            .ingest_harness_report(&empty_harness)
            .ingest_log_report(&empty_log)
            .build(5);

        assert!(report.nodes.is_empty());
        assert!(report.edges.is_empty());
        assert!(report.attack_paths.is_empty());
        assert!(report.choke_points.is_empty());
        assert!(report.incident_cases.is_empty());
        assert_eq!(report.external_entrypoints, 0);
        assert_eq!(report.crown_jewels, 0);
        assert_eq!(report.active_attacker_signals, 0);
        assert_eq!(report.net_tx_bytes, 0);
        assert!(exposure_graph_to_verified_alerts(&report).is_empty());
    }

    #[test]
    fn cycle_safety_prevents_infinite_loop_on_bidirectional_graph() {
        let mut builder = ExposureGraphBuilder::new("cyclic-topology");
        for (id, kind) in [
            ("entry:web", EntityNodeKind::ExternalEntrypoint),
            ("host:a", EntityNodeKind::WorkloadOrHost),
            ("host:b", EntityNodeKind::WorkloadOrHost),
            ("crown:vault", EntityNodeKind::CrownJewel),
        ] {
            builder.add_node(EntityNode {
                id: id.to_string(),
                kind,
                label: id.to_string(),
                severity: Severity::High,
                crown_jewel: kind == EntityNodeKind::CrownJewel,
                is_cisa_kev: false,
                source_anchors: vec![format!("{id}:1")],
                metadata: BTreeMap::new(),
            });
        }

        // Introduce bidirectional cycle host:a <-> host:b AND self-loop host:a -> host:a
        let edges = [
            ("entry:web", "host:a", CausalEdgeKind::Exposes, "R1"),
            ("host:a", "host:b", CausalEdgeKind::PivotsTo, "R2"),
            ("host:b", "host:a", CausalEdgeKind::PivotsTo, "R3"),
            ("host:a", "host:a", CausalEdgeKind::PivotsTo, "R-SELF"),
            ("host:b", "crown:vault", CausalEdgeKind::AccessesSecretOrData, "R4"),
        ];
        for (from, to, kind, rule) in edges {
            builder.add_edge(CausalEdge {
                from: from.to_string(),
                to: to.to_string(),
                kind,
                weight: 1,
                evidence_rule_id: rule.to_string(),
                rationale: "cycle test".to_string(),
                mitre_attack: None,
                remediation_hint: "segment hosts".to_string(),
            });
        }

        let report = builder.build(5);
        // Self-loop rejected; bidirectional A <-> B terminates immediately with exactly 1 simple path
        assert_eq!(report.attack_paths.len(), 1);
        assert_eq!(
            report.attack_paths[0].node_ids,
            vec!["entry:web", "host:a", "host:b", "crown:vault"]
        );
    }

    #[test]
    fn unverified_and_false_positive_alerts_are_strictly_excluded() {
        let mut hallucinated = make_alert(
            "VAEGIS-SQLI-FAKE",
            "Hallucinated SQLi",
            Severity::Critical,
            AlertSourceKind::StaticSast,
            "src/nonexistent.rs",
            999,
        );
        hallucinated.verification_status =
            VerificationStatus::UnverifiedHallucination("file missing".to_string());

        let mut fp = make_alert(
            "VAEGIS-IAC-FP",
            "False positive 0.0.0.0 in test fixture",
            Severity::High,
            AlertSourceKind::IacConfig,
            "tests/nginx.conf",
            5,
        );
        fp.false_positive = true;

        let mut unverified_harness = make_empty_harness("local", "box-01");
        unverified_harness.findings.push(HarnessFinding {
            id: "LIVE-FAKE".to_string(),
            title: "Unverified finding".to_string(),
            category: "net_inspect".to_string(),
            severity: HarnessSeverity::Critical,
            tier: crate::network_harness::AlertTier::L3Urgent,
            verification_status: HarnessVerificationStatus::Unverified,
            evidence_quote: "none".to_string(),
            suggested_containment_cmd: "none".to_string(),
            mitre_attack: None,
            prompt_injection_detected: false,
            anchor: FindingAnchor {
                pid: None,
                ip_or_socket: Some("203.0.113.10".to_string()),
                sha256: None,
                domain: None,
                log_quote: None,
            },
        });

        let summary = make_scan_summary("strict-zero-fp", vec![hallucinated, fp]);
        let report = ExposureGraphBuilder::new("strict-zero-fp")
            .ingest_scan_summary(&summary)
            .ingest_harness_report(&unverified_harness)
            .build(5);

        assert!(report.nodes.is_empty());
        assert!(report.attack_paths.is_empty());
        assert!(report.choke_points.is_empty());
    }

    #[test]
    fn markdown_ascii_and_verified_alert_adapters_produce_valid_outputs() {
        let secret_hint = concat!("Rotate exposed ", "TOK_", "DEMO_KEY in vault");
        let mut iac = make_alert(
            "VAEGIS-IAC-TF-001",
            "Terraform Security Group opens 0.0.0.0/0 on port 5432",
            Severity::Critical,
            AlertSourceKind::IacConfig,
            "infra/main.tf",
            22,
        );
        iac.suggested_containment_cmd = Some("Restrict ingress CIDR from 0.0.0.0/0 to VPC".to_string());

        let mut sast = make_alert(
            "VAEGIS-SECRET-0001",
            "Hardcoded credential in config loader",
            Severity::Critical,
            AlertSourceKind::StaticSast,
            "src/vault.rs",
            17,
        );
        sast.crown_jewel = true;
        sast.suggested_containment_cmd = Some(secret_hint.to_string());

        let summary = make_scan_summary("core-banking", vec![iac, sast]);
        let report = ExposureGraphBuilder::new("core-banking")
            .ingest_scan_summary(&summary)
            .build(5);

        let md = render_exposure_graph_markdown(&report);
        assert!(md.contains("# VAegis Exposure & Attack-Graph Report"));
        assert!(md.contains("NET TX: 0 B"));
        assert!(md.contains("## Top-K Choke Points"));
        assert!(md.contains("```mermaid\nflowchart LR"));
        assert!(md.contains("PATH-001"));

        let ascii = render_exposure_graph_ascii(&report);
        assert!(ascii.contains("VAEGIS EXPOSURE & ATTACK-GRAPH ENGINE"));
        assert!(ascii.contains("NET TX: 0 B"));
        assert!(ascii.contains("TOP-K CHOKE POINTS"));
        assert!(ascii.contains("PATH-001"));
        assert!(ascii.lines().all(|line| line.chars().count() <= 120));

        let alerts = exposure_graph_to_verified_alerts(&report);
        assert!(alerts.len() >= 2);
        assert!(alerts
            .iter()
            .all(|a| a.source_kind == AlertSourceKind::ExposureGraph
                && a.verification_status.is_verified()
                && !a.false_positive));
        assert!(alerts.iter().any(|a| a.id == "VAEGIS-GRAPH-CHOKE-01"));
        assert!(alerts.iter().any(|a| a.id == "VAEGIS-GRAPH-PATH-001"));

        let adapted_summary = exposure_graph_to_scan_summary(&report);
        assert!(adapted_summary.air_gapped);
        assert!(adapted_summary.read_only);
        assert_eq!(adapted_summary.alerts.len(), alerts.len());
    }

    #[test]
    fn canary_tripwire_and_secret_leak_create_critical_incident_case() {
        let canary_token = concat!("vaegis_", "canary_", "decoy_token_01");
        let log_report = make_log_report(
            "/var/log/nginx/access.log",
            None,
            vec![LogAlert {
                id: "CAN-001".to_string(),
                rule_id: "VAEGIS-LOG-CANARY-001".to_string(),
                category: LogAlertCategory::CanaryTripwire,
                severity: Severity::Critical,
                title: "Registered Canary Decoy Accessed".to_string(),
                summary: format!("Zero-FP canary marker `{canary_token}` accessed"),
                count: 1,
                source_entity: Some("203.0.113.77".to_string()),
                entity_scope: Some("PUBLIC".to_string()),
                cwe_id: "CWE-200".to_string(),
                mitre_attack: Some("T1083".to_string()),
                compliance_tags: vec![ComplianceTag::Nd13D23],
                first_seen: Some("2026-12-15T19:59:00Z".to_string()),
                last_seen: Some("2026-12-15T19:59:00Z".to_string()),
                anchors: vec![EvidenceAnchor {
                    file_path: "/var/log/nginx/access.log".to_string(),
                    line_number: 77,
                    byte_offset: 3120,
                    timestamp: Some("2026-12-15T19:59:00Z".to_string()),
                    excerpt: format!("GET /admin/.env?token={canary_token} 200"),
                    quarantined: false,
                }],
                suggested_containment_cmd: Some(
                    "Block 203.0.113.77 immediately and trigger incident response".to_string(),
                ),
            }],
        );

        let report = ExposureGraphBuilder::new("edge-web")
            .ingest_log_report(&log_report)
            .build(3);

        assert_eq!(report.attack_paths.len(), 1);
        assert_eq!(report.attack_paths[0].severity, Severity::Critical);
        assert_eq!(report.attack_paths[0].risk_score, 100);
        assert!(report
            .edges
            .iter()
            .any(|e| e.kind == CausalEdgeKind::TriggersCanary));
        assert_eq!(report.incident_cases.len(), 1);
        assert_eq!(report.incident_cases[0].case_id, "INC-001");
        assert!(report.incident_cases[0]
            .stages_observed
            .iter()
            .any(|s| s.contains("Canary")));
    }

    #[test]
    fn deterministic_json_serialization_and_zero_net_tx_invariant() {
        let mut iac = make_alert(
            "VAEGIS-IAC-DOCKER-001",
            "Dockerfile runs as root user",
            Severity::High,
            AlertSourceKind::IacConfig,
            "Dockerfile",
            1,
        );
        iac.suggested_containment_cmd = Some("Add non-root USER appuser".to_string());
        let summary = make_scan_summary("service-a", vec![iac]);

        let report = ExposureGraphBuilder::new("service-a")
            .ingest_scan_summary(&summary)
            .build(5);

        assert_eq!(report.net_tx_bytes, 0);
        let json = serde_json::to_string(&report).expect("serialize ExposureGraphReport");
        let parsed: ExposureGraphReport =
            serde_json::from_str(&json).expect("deserialize ExposureGraphReport");
        assert_eq!(parsed.workspace_or_scope, report.workspace_or_scope);
        assert_eq!(parsed.nodes, report.nodes);
        assert_eq!(parsed.edges, report.edges);
        assert_eq!(parsed.attack_paths, report.attack_paths);
        assert_eq!(parsed.incident_cases, report.incident_cases);
        assert_eq!(parsed.net_tx_bytes, 0);
    }
}
