# supabase-legacy-key-finder

Supabase is replacing the legacy JWT-based **`anon`** and **`service_role`** API keys with **`sb_publishable_...`** and **`sb_secret_...`** keys, with the legacy keys being deprecated in early 2027. This free, read-only scanner finds every place in your repo that still depends on the old keys, so nothing breaks the day you turn them off.

```bash
git clone https://github.com/PrajwalSaggurthi/supabase-legacy-key-finder
python3 supabase-legacy-key-finder/supakeys.py ./your-app
python3 supabase-legacy-key-finder/supakeys.py ./your-app --json legacy-keys.json
```

```text
Findings: 1 high, 2 medium, 0 low, 0 info

=== HIGH (1) ===
[HIGH  ] LEGACY_SERVICE_ROLE_JWT — src/supabase.ts:2
         Legacy service_role JWT eyJhbGciOi...0000 (project ref: abcdefghijklmnop) — service_role key shipped to clients: rotate now, regardless of migration

=== MEDIUM (2) ===
[MEDIUM] LEGACY_ENV_NAME — .env:1
         Reference to legacy env var VITE_SUPABASE_ANON_KEY
[MEDIUM] LEGACY_ENV_NAME — supabase/functions/hook/index.ts:1
         Reference to SUPABASE_SERVICE_ROLE_KEY. Edge Function reads the legacy env var; switch to the new key env vars before disabling legacy keys
```

Keys are always **masked** in the output. Python 3.9+, standard library only. Exit code `1` on any high or medium finding, so it works in CI. Skips `node_modules`, build output, binaries, files over 2 MB, symlinks and FIFOs.

## What it finds

| Finding | Severity | Meaning |
|---|---|---|
| `LEGACY_SERVICE_ROLE_JWT` | high | a JWT with `role=service_role`; flagged for immediate rotation when it sits in client or mobile code |
| `NEW_SECRET_IN_FRONTEND` | high | an `sb_secret_` key in frontend/mobile code or a public env var |
| `LEGACY_ANON_JWT` | medium | a JWT with `role=anon`: replace with `sb_publishable_` |
| `LEGACY_ENV_NAME` | medium | `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `SUPABASE_KEY` and prefixed variants (`NEXT_PUBLIC_`, `VITE_`...), with a note for Edge Functions |
| `JWT_SECRET_VERIFY` | medium | HS256 verification with `SUPABASE_JWT_SECRET` / `JWT_SECRET` |
| `BEARER_WITH_KEY` | medium | an `Authorization: Bearer` header built with an API key (new keys go in the `apikey` header) |
| `OTHER_SUPABASE_JWT` | low | another Supabase-issued JWT (e.g. `authenticated`) |
| `NEW_KEYS_PRESENT` | info | how many new keys are already in place (progress) |

Things to know before you switch (from Supabase's [migration guide](https://supabase.com/docs/guides/getting-started/migrating-to-new-api-keys)): new keys go in the `apikey` header, not `Authorization: Bearer`; `sb_secret_` keys fail with 401 from a browser; Edge Functions still inject the legacy env vars; and user access tokens stay signed with the legacy JWT secret until you move to JWT signing keys.

## Full kit

The repo is only half the story: **cron jobs, `pg_net` calls and Database Webhooks** that send a legacy key live in your database. The [AI-App Security Audit Kit](https://saggurthi4.gumroad.com/l/pcenqc) adds:

- the same checker plus a scan of a SQL dump (`supabase db dump`) for those database-side callers
- an ordered migration plan with only the steps your scan needs, and Markdown reports
- a first-pass security scanner for AI-built Supabase/Firebase apps (RLS off, `USING (true)` policies, open Firebase rules, keys in frontend code, unverified webhooks), a manual checklist and a client-ready report template

## Limits

Pattern matching: keys assembled at runtime or stored outside the repo aren't seen. Check Supabase's guide for current dates. Independent project, not affiliated with Supabase.

MIT licensed.
