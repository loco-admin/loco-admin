# Loco Admin

[![CI](https://github.com/loco-admin/loco-admin/actions/workflows/ci.yml/badge.svg)](https://github.com/loco-admin/loco-admin/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/loco-admin.svg)](https://crates.io/crates/loco-admin)
[![docs.rs](https://img.shields.io/docsrs/loco-admin)](https://docs.rs/loco-admin)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**A batteries-included administration framework for Loco.rs, built with Rust and the HAT stack (HTMX, Alpine.js, Tailwind CSS).**

> Status: v0.1.0 published on crates.io. See [the roadmap](docs/14-roadmap.md) for what is implemented and what remains.

## Purpose

Loco Admin aims to provide a framework-native way to build application administration interfaces without requiring developers to hand-build every route, controller, table, form, and page.

It takes inspiration from the developer experience of batteries-included admin frameworks, while following Rust idioms and Loco's application lifecycle.

## Core abstractions

- **Panel**: an independently configured administration area.
- **Resource**: a declaration of how a model or application domain is listed, viewed, created, edited, and managed.
- **Page**: a custom administration page for workflows that do not fit CRUD.
- **Widget**: a reusable dashboard or page component.

Forms, tables, actions, policies, navigation, notifications, and relation managers support these abstractions.

## Design principles

1. Loco-first, not framework-agnostic.
2. Explicit configuration over unsafe inference.
3. Server-rendered HTML with progressive enhancement.
4. Secure by default; authorization is enforced on the server.
5. Bounded resource usage and predictable request lifecycles.
6. Extensible without requiring a frontend SPA.
7. Testable behavior and measurable performance.
8. Clear separation between framework capabilities and application business logic.

## Documentation map

| Document | Scope |
|---|---|
| [01 Overview](docs/01-overview.md) | Vision, goals, non-goals, terminology |
| [02 Architecture](docs/02-architecture.md) | Components, crate boundaries, request lifecycle |
| [03 Panel System](docs/03-panel-system.md) | Panel registration, routing, lifecycle |
| [04 Resource System](docs/04-resource-system.md) | Resource definitions and CRUD behavior |
| [05 Form Builder](docs/05-form-builder.md) | Fields, validation, form lifecycle |
| [06 Table Builder](docs/06-table-builder.md) | Columns, filters, sorting, pagination |
| [07 Dashboard and Widgets](docs/07-dashboard-widgets.md) | Dashboard, widgets, custom pages |
| [08 Actions and Policies](docs/08-actions-and-policies.md) | Authorization and action execution |
| [09 Frontend System](docs/09-frontend-system.md) | HTMX, Alpine.js, Tailwind CSS, assets |
| [10 Runtime and Performance](docs/10-runtime-and-performance.md) | Memory, concurrency, caching, cancellation |
| [11 Security](docs/11-security.md) | Threat model and security requirements |
| [12 Extensibility](docs/12-extensibility.md) | Custom fields, columns, widgets, hooks |
| [13 Testing and Benchmarking](docs/13-testing-and-benchmarking.md) | Quality strategy and performance gates |
| [14 Roadmap](docs/14-roadmap.md) | Delivery phases and acceptance criteria |

## Important implementation note

Do not treat illustrative Rust snippets as a stable API. Before implementation, verify the exact Loco, SeaORM, Rust, template-engine, and async-runtime versions selected by the project. Record those choices in architecture decision records (ADRs).
