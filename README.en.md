<div align="center">

# RPKI Network Security Platform

**Enterprise RPKI (Resource Public Key Infrastructure) BGP routing security monitoring & ROA management platform**

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11+-3776AB.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110+-009688.svg)](https://fastapi.tiangolo.com/)
[![React](https://img.shields.io/badge/React-18-61DAFB.svg)](https://react.dev/)
[![Backend CI](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/backend.yml/badge.svg)](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/backend.yml)
[![Frontend CI](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/frontend.yml/badge.svg)](https://github.com/FranciscoLaurent/rpki-platform/actions/workflows/frontend.yml)

</div>

English | [简体中文](README.md)

## Overview

The RPKI Network Security Platform provides **BGP routing security monitoring, ROA lifecycle management, route hijack/leak detection, alert handling, and multi-tenant asset control**. It integrates with real RPKI repositories (5 RIRs) and BGP data sources (RIPE RIS Live, RouteViews MRT, BMP protocol), delivering an end-to-end security loop: **BGP collection → RPKI VRP sync → route validation → anomaly detection → alerting → forensics → ROA management**.

> Verified against real data: RIS Live real-time BGP parsing, APNIC RRDP downloading 47k+ RPKI objects, CMS (RFC 6488) signature verification + VRP extraction all working.

### How It Differs

Most RPKI tools focus on a single concern (RTR validation cache or BGP alerting). This platform is a **full-stack integrated** solution:

| Capability | This Platform | routinator | BGPAlerter | octoRPKI |
|---|:---:|:---:|:---:|:---:|
| BGP real-time collection (RIS/BMP/MRT) | ✅ | ❌ | ✅ | ❌ |
| RRDP sync + CMS verification | ✅ | ✅ | ❌ | ✅ |
| 6-class routing security detection | ✅ | ❌ | partial | ❌ |
| ROA full lifecycle management | ✅ | ❌ | ❌ | ❌ |
| RPKI-RTR service distribution | ✅ | ✅ | ❌ | ✅ |
| Benign conflict identification (fewer false positives) | ✅ | ❌ | ❌ | ❌ |
| Multi-tenant + RBAC | ✅ | ❌ | ❌ | ❌ |
| Web management UI | ✅ | ❌ | ❌ | ❌ |
| Forensics & incident handling | ✅ | ❌ | partial | ❌ |

## Features

- **RPKI Repository Sync**: RRDP (RFC 8182) notification/snapshot/delta incremental sync with rsync fallback; CMS/X.509 (RFC 6488/6487/6486/6485) real signature verification; auto-bootstrapping of 5 RIR TALs
- **BGP Data Collection**: RIPE RIS Live WebSocket real-time stream (exponential backoff reconnect + backpressure), RouteViews MRT historical replay (mrtparse), BMP protocol (RFC 7854) server for neighbor updates
- **Routing Security Detection**: 6 detectors — origin-AS hijack, subprefix hijack, MOAS, route leak, path anomaly, RPKI Invalid propagation, with risk scoring
- **Benign Conflict Identification**: DDoS scrubbing, Anycast, maintenance windows, customer misconfig, data-source delay, resource transfer — reduces false positives
- **ROA Full Lifecycle**: create/approve/execute/rollback, change impact assessment, VRP generation & RPKI-RTR (RFC 8210) distribution
- **Alerting & Forensics**: Kafka event stream + Webhook/Syslog push, alert dedup/aggregation, forensic evidence chain
- **Multi-tenant & RBAC**: JWT + API Key dual auth, fine-grained permission codes, tenant data isolation
- **Production-grade Ops**: APScheduler distributed-lock scheduling, Redis cross-replica runtime state, structured logging, Docker Compose / Kubernetes deployment

## Architecture

```mermaid
flowchart LR
    subgraph Data Sources
        RIS[RIPE RIS Live WS]
        RV[RouteViews MRT]
        BMP[BMP Neighbors]
    end
    subgraph RPKI
        RRDP[RRDP/rsync Sync]
        CMS[CMS Verify RFC 6488]
        VRP[VRP Generation]
    end
    subgraph Platform Core
        PIPE[BGP Pipeline]
        CH[(ClickHouse)]
        KF[(Kafka)]
        DET{6 Detectors}
        ALERT[Alert Service]
        RTR[RPKI-RTR Service]
    end
    RIS --> PIPE
    RV --> PIPE
    BMP --> PIPE
    PIPE --> CH
    PIPE --> KF
    RRDP --> CMS --> VRP
    VRP --> RTR
    KF --> DET --> KF
    KF --> ALERT --> WH[Webhook/Syslog]
```

## Tech Stack

| Layer | Technologies |
|---|---|
| Backend | Python 3.11 · FastAPI · SQLAlchemy 2.0 (async) · Alembic · Pydantic v2 · structlog |
| Frontend | React 18 · TypeScript · Vite · Ant Design 5 · React Query · Zustand · ECharts |
| Storage | PostgreSQL 16 · Redis 7 · Kafka · ClickHouse |
| Infra | Docker Compose · Kubernetes · GitHub Actions CI |

## Quick Start

### One-Click Demo (recommended for first try)

```bash
# Full stack with sample data, access http://localhost:8080 (admin/admin123)
make demo-up
```

### Manual Setup

Requirements: Python 3.11+, Node.js 18+, Docker

```bash
# 1. Infrastructure
cp deploy/env.production.example deploy/.env  # set POSTGRES_PASSWORD
make up

# 2. Backend (auto-bootstraps 5 RIR TALs + RRDP sync + RIS Live collection)
cd backend && pip install -e ".[dev]"
make migrate
make dev-backend          # http://localhost:8000/docs

# 3. Frontend
cd frontend && npm install
npm run dev               # http://localhost:5173
```

### Real-Data Verification (no infrastructure needed)

```bash
cd backend
python -m app.scripts.ris_live_livecheck --prefix 1.1.1.0/24 --max 10   # RIS Live
python -m app.scripts.rrdp_cms_livecheck --max 20                         # RRDP + CMS
python -m app.scripts.e2e_smoke_test                                       # E2E smoke
```

## Project Structure

```
RPKI_software/
├── backend/          FastAPI backend
│   ├── app/{api,core,services,workers,scripts}/
│   └── tests/
├── frontend/         React + Vite frontend
├── deploy/           docker-compose / k8s / demo
├── docs/             deployment & ops guides
└── scripts/          deploy & backup scripts
```

See [CLAUDE.md](CLAUDE.md) for detailed architecture & dev conventions.

## Documentation

- [Deployment Guide](docs/deployment-guide.md)
- [Operations Guide](docs/operations-guide.md)
- [Features](docs/features.md) · [API Overview](docs/api-overview.md) · [FAQ](docs/faq.md)
- [Dev Conventions](CLAUDE.md)

## Contributing

Contributions welcome! Read [CONTRIBUTING.md](CONTRIBUTING.md). Report bugs via [Issues](../../issues); security vulnerabilities per [SECURITY.md](SECURITY.md).

## License

Apache License 2.0. Copyright 2026 RPKI Platform Contributors.
