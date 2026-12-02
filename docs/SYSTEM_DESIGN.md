# CloudSentinel system design

This document has two parts. Sections 1 to 3 describe **what is built** in this
repository. Sections 4 to 9 describe the **target production design**, which is
not implemented here.

## 1. Problem and goals

Cloud breaches usually chain several small mistakes together: an exposed server,
a role with too much access, a trust relationship nobody remembers. A flat list
of hundreds of findings does not show which of them matter.

The platform answers four questions:

| Question | Capability |
|---|---|
| What do we have? | Asset inventory (normalised snapshot) |
| What is misconfigured? | Posture management (CSPM) with policy-as-code |
| What could an attacker actually do? | Attack path graph, identity analysis (CIEM) |
| Is someone doing it now? | Event detection and correlation (CDR) |

Non-goals: agent-based runtime protection, vulnerability (CVE) scanning, and
automatic changes to cloud accounts.

## 2. Implemented architecture

```mermaid
flowchart LR
  AWS[(AWS account)] -->|read-only APIs| C[Collector]
  S[(snapshot.json)] --> I
  C --> S
  I[Inventory + derived facts] --> P[Policy engine]
  I --> G[Attack graph]
  P --> R[Risk scoring]
  G --> R
  G --> W[What-if remediation ranking]
  E[(events.jsonl)] --> D[Detection + correlation]
  G -->|identities on attack paths| D
  R --> Rep[Report]
  W --> Rep
  D --> Rep
  Rep --> CLI[CLI / CI gate]
  Rep --> API[HTTP API + dashboard]
  Rep --> DB[(SQLite scan history)]
```

| Module | Responsibility |
|---|---|
| `collectors/aws.py` | AWS to snapshot, Get/List/Describe only |
| `inventory.py` | Validation and derived facts such as "is public" |
| `policy.py`, `rules/rules.json` | Declarative rules, three-valued logic |
| `iam.py` | Allow/deny and trust-policy evaluation |
| `graph.py` | Attack graph and path search |
| `risk.py` | Context-aware scoring |
| `remediation.py` | Fix simulation and CLI command rendering |
| `detection.py` | Event rules, sliding window, correlation |
| `store.py` | Scan history and drift |
| `api.py`, `web/` | Authenticated API and dashboard |

## 3. Key design decisions

### 3.1 A normalised snapshot is the contract
Collectors produce JSON and everything downstream reads only that. Analysis is
therefore deterministic, testable without cloud credentials, and open to other
providers by adding collectors and rules.

### 3.2 Unknown is not safe
If the collector cannot read a setting, the key is absent. Rules then return
*unknown*, reported as a coverage gap. Drift tracking never counts a finding as
resolved merely because visibility was lost.

### 3.3 The graph is the core model
Nodes are resources plus two virtual nodes, `internet` and `account-admin`. An
edge means "controlling A lets an attacker reach or act as B".

| Edge | Condition |
|---|---|
| internet to workload | public IP and open security group, or unauthenticated URL |
| workload to role | instance profile or execution role |
| principal to role | trust policy admits it (plus `sts:AssumeRole` if delegated) |
| principal to role | `iam:PassRole` plus permission to create compute |
| principal to admin | administrator policy, or can edit its own permissions |
| principal to data | `s3:GetObject` or `secretsmanager:GetSecretValue` |
| workload to database | security group rule allows the database port |
| secret to database | secret is tagged as holding its credentials |

Paths are found breadth-first, simple (no repeated node), at most 8 hops and
500 paths, with a `truncated` flag when the cap is hit.

A network edge means *reachable*, not *compromised*. A path is a hypothesis to
investigate, not proof of an exploit.

### 3.4 Risk is contextual
`score = severity x exposure x data sensitivity + attack path bonus`, capped at
100. A medium issue on an exposed path to restricted data can outrank a high
issue on an isolated resource. The weights are judgement calls and should be
tuned against real triage decisions.

### 3.5 Rank fixes by effect
For each fixable finding, apply the change to a copy of the snapshot, rebuild the
graph and count the paths that disappear. This finds choke points. Its limit:
it tests one fix at a time, so two fixes that only work together both score zero.
The cost is one graph rebuild per finding, fine for hundreds of findings but not
for millions (see 5.3).

### 3.6 Remediation stays with humans
The platform renders commands and never executes them. Resource names are
untrusted input, so anything outside a strict character set produces no command.

## 4. Target production architecture

```mermaid
flowchart TB
  subgraph Customer[Customer accounts]
    CT[CloudTrail / EventBridge]
    RO[Read-only role, ExternalId]
  end
  subgraph Ingest
    SCH[Scan scheduler] --> Q1[[Scan queue]]
    Q1 --> COL[Collector workers]
    EV[[Event stream, partitioned by account]]
  end
  subgraph Process
    NORM[Normaliser] --> ASSET[(Asset store, versioned)]
    ASSET --> CH[[Change stream]]
    CH --> RULE[Rule workers]
    CH --> GB[Graph builder]
    GB --> GRAPH[(Graph store)]
    GRAPH --> PATH[Path and risk workers]
    DET[Stream detection] --> ALERT[(Alert store)]
  end
  subgraph Serve
    API[API gateway, SSO, RBAC] --> UI[Web UI]
    NOTIFY[Notifier: chat, ticket, SIEM]
  end
  RO -.-> COL
  COL --> RAW[(Raw snapshots, object storage)]
  COL --> NORM
  CT --> EV
  EV --> DET
  EV -->|config change| Q1
  RULE --> FIND[(Findings store)]
  PATH --> FIND
  GRAPH --> DET
  FIND --> API
  ALERT --> API
  FIND --> NOTIFY
  ALERT --> NOTIFY
```

| Concern | Suggested technology | Why |
|---|---|---|
| Queues and streams | SQS for scans, Kinesis or Kafka for events | Scans need retries; events need ordering per account |
| Workers | Containers autoscaled on queue depth | Bursty, stateless |
| Raw snapshots | S3 with lifecycle rules | Cheap replay when rules change |
| Assets and findings | PostgreSQL with row-level security | Relational queries, tenant isolation |
| Graph | PostgreSQL edge table first, Neptune or Neo4j if needed | Add a graph database only when query depth or size demands it |
| Search over events | OpenSearch or a data lake | Investigation queries |

### 4.1 Two freshness loops
* **Full scan** every few hours. Authoritative and self-healing.
* **Event-driven update** within minutes. A change event re-collects only the
  affected resource, re-runs its rules and recomputes paths in its neighbourhood.

Events can be late, duplicated or dropped, so the full scan stays the source of
truth.

## 5. Scale

### 5.1 Planning assumptions
Illustrative figures for sizing, not measurements: 1,000 accounts, 2,000
resources each, a full scan every 6 hours, 500 events per account per minute at
peak.

| Quantity | Estimate |
|---|---|
| Resources | 2 million |
| Resource evaluations | about 93 per second on average |
| Events | about 8,300 per second at peak |
| Snapshot storage at 5 KB per resource | 10 GB per full pass, 40 GB per day before compression |

### 5.2 Partitioning
Partition by `(tenant_id, account_id)`. One account is one unit of work, so a
slow or throttled account does not block the rest. Cloud API throttling is the
real bottleneck: use per-account token buckets, jittered backoff and a dead
letter queue.

### 5.3 Graph analysis at scale
Enumerating all paths grows exponentially. In production:
* collapse identical resources (an autoscaling group is one node);
* compute reachability and shortest paths, not every path;
* recompute only the subgraph touched by a change;
* choose fixes with a minimum-cut approximation instead of one simulation per finding;
* stitch cross-account edges in a second pass over trust relationships.

## 6. Reliability

| Failure | Behaviour |
|---|---|
| Collector denied or throttled | Partial snapshot, coverage gaps, nothing marked resolved |
| Duplicate events | Deduplicate on event ID |
| Out-of-order events | Event-time windows with bounded lateness |
| Bad rule release | Rules are versioned, tested against fixtures, rolled out gradually |
| Worker crash | Message returns to the queue; writes are idempotent on fingerprint |

Example service objectives: critical alert within 5 minutes at the 95th
percentile, full inventory freshness under 6 hours, API availability 99.9%.

## 7. Securing the platform itself

This system holds a map of every customer weakness, so it is a prime target.

| Threat | Control |
|---|---|
| Stolen platform credentials used on customers | Short-lived `AssumeRole`, per-tenant ExternalId, read-only policy, no secret values read |
| One tenant sees another's data | Tenant ID on every row, row-level security, per-tenant KMS keys |
| Injection through resource names or tags | Treat as untrusted: text-only rendering, strict command allow-list, parameterised SQL |
| Stolen user session | SSO with MFA, RBAC, short session lifetime, audit log |
| Attacker silences monitoring | Alert on logging changes and on a feed going quiet; logs in a separate locked account |
| Supply chain | Few dependencies, pinned versions, signed images |
| Automated fix causes an outage | Approval step, separate write role, dry run, rollback plan |

Already implemented from this list: read-only collection, no secret values read,
text-only rendering, command allow-list, parameterised SQL, token auth, Host
header allow-list, Content-Security-Policy and a loopback default.

## 8. Current limitations

* AWS only, one account and one region per collection (IAM and S3 are global).
* IAM evaluation ignores SCPs, permission boundaries, session policies,
  conditions and resource policies other than S3 public access and role trust.
  Expect some paths that real guardrails would block, and some missed ones.
* Account-level S3 Block Public Access is not collected.
* Not modelled: load balancers, route tables, NACLs, VPC endpoints, KMS key
  policies, containers.
* Data sensitivity comes from the `data_classification` tag only. Untagged data
  is not treated as a target.
* Detections are fixed thresholds with no per-identity baseline.
* The API serves plain HTTP and has one shared token, for local use.
* The AWS collector is tested against a fake session, not a live account.

## 9. Roadmap

1. SCP and permission boundary evaluation (largest accuracy gain).
2. Multi-region and organisation-wide collection with cross-account paths.
3. Terraform plan scanning so problems are caught before deployment.
4. Event-driven incremental updates.
5. Behaviour baselines for detections.
6. Azure and GCP collectors.
7. Approval-based remediation with a separate write role.
