# Architecture Deep Dive

## 1. Cloud Detection Pipeline

AWS-native detection layer processes raw events before they reach the local system.

### Flow

CloudTrail
→ EventBridge Rule
→ Lambda Detection Engine (`cloud/lambda_function.py`)
→ OSINT Enrichment
→ CloudWatch Logs

### Purpose

* Detect suspicious AWS API activity
* Enrich attacker IPs
* Generate structured security logs

---

## 2. Local AI Processing Pipeline

Processes logs retrieved from CloudWatch.

### Flow

CloudWatch Logs
→ `fetcher.py` (Log Ingestion + Checkpointing)
→ Semantic Deduplication (`state/semantic_cache`)
→ `agent_router.py` (AI Triage)
→ `db_manager.py` (Storage / Output)

---

## 3. Key Design Decisions

### Stateful Processing

Checkpointing ensures logs are not reprocessed.

### Noise Reduction

Semantic similarity prevents duplicate alerts.

### AI-Augmented Triage

LLMs simulate SOC analyst reasoning.

---

## 4. System Boundaries

This project is NOT:

* A full SIEM
* A real-time streaming system

This project IS:

* A SOC simulation pipeline
* A log intelligence prototype
