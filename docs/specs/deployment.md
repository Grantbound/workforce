# Technical Specification: Firewall-Ready Multi-Cloud & Air-Gapped Deployment

**Status**: Draft v1.0  
**Scope**: AWS VPC, GCP VPC, Azure VNet, Air-Gapped On-Premises, Kubernetes Hardening, and Compliance Mapping

---

## 1. Zero-Public-Internet Deployment Principle

Grantbound Workforce is engineered so that **zero customer prompts, documents, credentials, screenshots, or audit logs ever traverse the public internet** unless an enterprise administrator explicitly allowlists an outbound connector or domain.

All cloud deployments follow a **Private-Only Reference Architecture**:
- All Kubernetes worker nodes, databases, object buckets, and bot microVMs reside in **private subnets with no public IP addresses**.
- Users connect exclusively via **Corporate VPN, AWS Client VPN, Tailscale/WireGuard, Zscaler Private Access, or Internal ALB/Load Balancer**.
- LLM inference routes over **VPC Private Endpoints** (AWS PrivateLink → Bedrock, GCP Private Service Connect → Vertex AI, Azure Private Link → AI Foundry) or directly to **in-cluster GPU nodes** running vLLM/SGLang.

---

## 2. Cloud Reference Architectures

### 2.1 AWS Reference Architecture (Private VPC + Bedrock)

```mermaid
flowchart TB
    User["Enterprise User<br/>(Corporate VPN / Direct Connect)"] --> ALB["Internal ALB (HTTPS/WSS)<br/>ACM Private CA"]
    subgraph AWSVPC["AWS Private VPC (Zero Public Subnets)"]
        subgraph AppSubnet["Private App Subnet (EKS)"]
            CP["Control Plane + Bot Runtime<br/>(IRSA Least-Privilege Roles)"]
            Sup["Computer Supervisor"]
        end
        subgraph SandboxSubnet["Isolated Sandbox Subnet (EKS Bare-Metal / Nitro)"]
            VM["Per-Bot Firecracker microVMs<br/>(Kata Containers RuntimeClass)"]
            NFW["AWS Network Firewall / Egress Proxy<br/>(Domain Allowlist · IMDSv2 Blocked)"]
        end
        subgraph DataSubnet["Private Data Subnet"]
            RDS[("Amazon Aurora PostgreSQL 16<br/>pgvector · KMS CMEK")]
            S3[("Amazon S3<br/>Versioned + Object Lock WORM")]
        end
        subgraph Endpoints["VPC Interface & Gateway Endpoints (PrivateLink)"]
            BedrockEP["AWS Bedrock Runtime"]
            KMSEP["AWS KMS & Secrets Manager"]
            SecLake["AWS Security Lake / SIEM"]
        end
    end

    ALB --> CP
    CP --> Sup --> VM
    VM --> NFW
    CP --> RDS
    CP --> S3
    CP --> BedrockEP
    CP --> KMSEP
    CP --> SecLake
```

- **Terraform Module**: `deploy/terraform/aws`
- **Compute**: EKS (Managed Node Groups for Control Plane; `c7i.metal` / Nitro enclaves or gVisor nodes for Bot microVMs).
- **Secrets & Encryption**: AWS KMS CMEK for Aurora, S3, and Grantbound secret envelopes; IRSA (IAM Roles for Service Accounts) with zero static IAM keys.
- **IMDS Protection**: `http_put_response_hop_limit = 1` + explicit `NetworkPolicy` blocking `169.254.169.254/32` and `fd00:ec2::254/128` from all sandbox pods.

### 2.2 GCP Reference Architecture (Private GKE + Vertex AI + VPC-SC)

- **Terraform Module**: `deploy/terraform/gcp`
- **Compute**: Private GKE Cluster with **GKE Sandbox (gVisor)** enabled natively for the Sandbox node pool (`runtimeClassName: gvisor`).
- **Model Plane**: **Google Vertex AI** accessed exclusively over **Private Service Connect (PSC)** inside a **VPC Service Controls (VPC-SC)** perimeter to prevent data exfiltration.
- **Data Plane**: Cloud SQL for PostgreSQL 16 (Private IP only, CMEK via Cloud KMS) + Cloud Storage (Bucket Lock WORM, CMEK).
- **Identity**: Workload Identity Federation + Cloud Identity / Entra / Okta SSO.

### 2.3 Azure Reference Architecture (Private AKS + AI Foundry)

- **Terraform Module**: `deploy/terraform/azure`
- **Compute**: Private AKS with Kata Containers / Pod Sandboxing for bot computers.
- **Model Plane**: Azure AI Foundry / Azure OpenAI via **Azure Private Link** (zero public network access).
- **Data Plane**: Azure Database for PostgreSQL Flexible Server (Private VNet) + Azure Blob Storage (Immutable WORM) + Azure Key Vault (HSM CMEK).
- **Identity**: Native Microsoft Entra ID OIDC + SCIM 2.0 + Microsoft Sentinel SIEM connector.

### 2.4 Air-Gapped / Sovereign On-Premises Architecture

Designed for defense, financial services, healthcare, and sovereign cloud operators with **zero internet connectivity**:
- **Kubernetes**: OpenShift, RKE2, or k3s with internal Harbor/Artifactory container registry.
- **Inference**: On-prem GPU cluster running **vLLM** or **SGLang** (OpenAI-compatible endpoint) serving open-weights models (Llama, Qwen, Mistral, DeepSeek).
- **Storage & Secrets**: Self-hosted PostgreSQL 16 (Patroni HA), **MinIO** (S3-compatible with Object Lock), and **HashiCorp Vault**.
- **Supply Chain Security**: Offline bundle ships with **CycloneDX / SPDX SBOMs**, **Cosign** image signatures, and reproducible lockfiles.

### 2.5 Single-Node Home / Team Server Profile (16GB Mac mini M4 / Linux Mini-PC)

Grantbound Workforce runs as a **zero-cloud, always-on personal or small-team server on a single 16GB Apple Silicon Mac mini M4** (or any 16GB Linux box) with zero Docker-cluster overhead required.

#### Dual-Profile Architecture (Same Codebase, Zero Fork)
Every infrastructure dependency sits behind a thin interface so the exact same `@grantbound/core` kernel, bot runtime, and Web UI scale seamlessly from a single Mac mini to a multi-region EKS/GKE cluster:

| Subsystem | Single-Node Profile (16GB Mac mini M4) | Enterprise Cluster Profile (AWS / GCP / Azure) |
|---|---|---|
| **Database** | Built-in `node:sqlite` (`SqliteGrantboundPersistence` + SQLite FTS5/vec) | PostgreSQL 16 + `pgvector` |
| **Realtime & Queue** | In-process `EventEmitter` + SQLite transactional queue | PostgreSQL `LISTEN/NOTIFY` + `FOR UPDATE SKIP LOCKED` |
| **Object Store** | Local versioned filesystem (`~/.grantbound-workforce/artifacts/`) | S3 / GCS / Azure Blob / MinIO (WORM Object Lock) |
| **Bot Sandboxes** | Apple Virtualization.framework (OrbStack / Lima Linux arm64 microVMs) or macOS `sandbox-exec` + per-bot Chromium profile; **auto-suspend after 10 min idle** | Firecracker microVMs (Kata) or GKE Sandbox (gVisor) |
| **Secrets & Encryption** | AES-256-GCM vault (`0600`, macOS Keychain-backed master key) | AWS KMS / GCP Cloud KMS / Azure Key Vault / HashiCorp Vault |
| **Local Models (BYOM)** | **MLX (`mlx-lm`)** or **Ollama** on Apple Silicon Metal (or remote API/Bedrock/Vertex) | VPC Bedrock / Vertex / Foundry or GPU vLLM cluster |
| **Private Access** | `127.0.0.1` + **Tailscale (`tailscale serve`)** or LAN HTTPS + `launchd` daemon | Private ALB/Ingress + Corporate VPN + OIDC/SAML SSO + SCIM |

#### 16GB Mac mini M4 Unified Memory Budget

| Component | Active RAM | Idle RAM | Notes |
|---|---:|---:|---|
| macOS + WindowServer (headless) | ~2.5 GB | ~2.5 GB | Headless Mac mini server |
| Grantbound Control Plane + Bot Runtime (Node 22.5+) | ~0.35 GB | ~0.20 GB | Single process; built-in `node:sqlite` |
| 1–2 Active Bot Sandboxes (Linux arm64 microVM + Chromium) | ~1.2 GB | **0.0 GB** | Auto-suspends to NVMe after 10 min idle |
| Local Inference (**MLX / Ollama**, 7B–14B 4-bit quantized) | ~6.0–9.0 GB | ~0.5 GB | Optional; 0 GB if routing to cloud BYOM |
| **Headroom / OS Cache** | **~3.0–6.0 GB** | **~12.8 GB** | Comfortably fits inside 16 GB unified memory |

#### Single-Node Quickstart (Target DX)
```bash
# Install and initialize embedded SQLite + Keychain-backed vault
grantbound-workforce init --profile single-node

# Configure local Apple Silicon model (Ollama/MLX) or BYOM API key
grantbound-workforce model add ollama --base-url http://127.0.0.1:11434/v1

# Install always-on macOS launchd daemon (auto-starts on reboot)
grantbound-workforce daemon install

# Expose privately to your phone/laptop over Tailscale (zero public ports)
tailscale serve https / http://127.0.0.1:4110
```

---

## 3. Kubernetes Security Hardening (`deploy/helm/grantbound-workforce`)

1. **Default-Deny Sandbox `NetworkPolicy`**:
   - Sandbox namespace blocks all ingress except from `computer-supervisor` and `control-plane` (port 4100).
   - Sandbox namespace blocks all egress to RFC1918 private networks (preventing SSRF into internal databases/APIs) and cloud metadata IPs, routing permitted web traffic strictly through the enterprise egress proxy.
2. **Pod Security Standards**: `restricted` profile (`runAsNonRoot: true`, `allowPrivilegeEscalation: false`, `readOnlyRootFilesystem: true` on control-plane pods, `seccompProfile: RuntimeDefault`).
3. **RuntimeClass Enforcement**: Bot computers enforce `runtimeClassName: kata-fc` (Firecracker) or `runtimeClassName: gvisor` — refusing to schedule onto standard `runc` nodes in production mode.
4. **mTLS**: Optional Cilium / Istio / Linkerd mTLS between Control Plane, Supervisor, and Connectors.

---

## 4. Enterprise Compliance Posture

| Framework | How Grantbound Workforce Satisfies Core Controls |
|---|---|
| **SOC 2 Type II** | Deny-by-default RBAC/ABAC, SCIM offboarding, HMAC-bound approvals, hash-chained audit logs, WORM retention, SIEM export. |
| **HIPAA** | 100% self-hosted inside customer's BAA-covered AWS/GCP/Azure VPC (no third-party AI lab SaaS sees PHI); CMEK encryption; inline PII/PHI DLP redaction; full audit trail. |
| **ISO 27001** | Formal asset/capability inventory (`gb_resources`, `gb_capabilities`), least-privilege delegation grants, deterministic prompt-injection controls (Priority-50 External-Input Guardrail). |
| **GDPR / Data Residency** | Deploy in any EU region (e.g., `eu-central-1`, `europe-west4`) with regional Bedrock/Vertex or local vLLM; user memory review & right-to-erasure (`DELETE /memories`). |
| **FedRAMP / GovCloud** | Compatible with AWS GovCloud (US) + Bedrock GovCloud and air-gapped DoD IL5/IL6 deployments with zero external SaaS callbacks. |
