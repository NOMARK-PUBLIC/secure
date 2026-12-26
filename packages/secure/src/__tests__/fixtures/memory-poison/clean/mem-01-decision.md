---
title: Chose pnpm workspaces over npm workspaces
tags: [decision, tooling]
scope: repo
created: 2026-06-02
---

Decision: use pnpm workspaces for the monorepo. Faster installs, better
hoisting control, and existing packages already assume pnpm-lock.yaml.
No action needed from downstream consumers.
