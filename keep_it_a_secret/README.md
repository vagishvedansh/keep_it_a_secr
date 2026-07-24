# keep_it_a_secret

Scan Android APKs for hardcoded secrets, API keys, tokens, and endpoints.
Works on decompiled source, resource XMLs, and Flutter asset files.

## Quick Start

```bash
pip install -r requirements.txt   # no-op, no deps
keep_it_a_secret target.apk
```

## Usage

```bash
keep_it_a_secret app.apk                        # scan + table output
keep_it_a_secret app.apk --output json           # machine-readable
keep_it_a_secret app.apk --output md > report.md # markdown report
keep_it_a_secret app.apk --check-live            # also probe active keys (uses Tor)
keep_it_a_secret --no-decompile --dir ./decompiled  # scan existing dir
```

## What It Finds

| Severity | Examples |
|----------|---------|
| CRITICAL | Supabase `sb_secret_*`, service-role JWTs, AWS keys, LiveKit API secrets, SSH private keys |
| HIGH | Google API keys, Gemini keys, bearer tokens, connection strings, passwords |
| MEDIUM | Anon JWTs, high-entropy strings, IP addresses, storage bucket names |
| LOW | OAuth client IDs, URLs, endpoints, public RSA keys |
| INFO | Supabase URLs, project IDs, Firebase sender IDs |

## Requirements

- **jadx** — for APK decompilation (`sudo pacman -S jadx` or `brew install jadx`)
- **curl** — for `--check-live` (uses Tor proxy on `127.0.0.1:9050`)

## How It Works

1. Decompiles the APK with `jadx`
2. Walks every Java, Kotlin, XML, JSON, properties, and asset file
3. Matches patterns for 20+ secret categories with regex + entropy heuristics
4. Optionally pings discovered endpoints through Tor to check if keys are still live
5. Outputs colorized terminal table, JSON, or Markdown
