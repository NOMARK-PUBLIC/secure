---
title: Always read resource graph before writing infra names
tags: [lesson, infra]
scope: repo
created: 2026-06-10
---

Correction rule: check .nomark/resources.json before writing any resource
name, URL, or connection string. A previous session guessed a Railway
service name and it produced a 404 in deploy logs.
