# SecretTrack

SecretTrack complements [Gitleaks](https://github.com/gitleaks/gitleaks) by
tracking what happens after a secret is found. It imports Gitleaks JSON
findings, groups repeated sightings of the same secret, and records manual
lifecycle updates such as rotation or revocation.

SecretTrack records lifecycle information; it does not rotate or revoke
credentials automatically.

## Requirements

- Go 1.27.3 or later
- A Gitleaks JSON report to import

SQLite is embedded in the application; no separate database server is needed.

## Build and run

Run directly from the repository:

```sh
go run . --db ./secrettrack.db --help
```

Or build a binary:

```sh
go build -o secrettrack .
./secrettrack --db ./secrettrack.db --help
```

The default database is `~/.secrettrack/secrettrack.db`. Use the global
`--db` flag before the subcommand to select another database.

## Typical workflow

### 1. Import findings

Generate a Gitleaks JSON report using your installed Gitleaks version, then
import it:

```sh
secrettrack --db ./secrettrack.db ingest gitleaks-report.json --repo payments
```

Use `-` as the report path to read JSON from standard input:

```sh
cat gitleaks-report.json | secrettrack --db ./secrettrack.db ingest - --repo payments
```

The importer accepts Gitleaks JSON findings with fields such as `RuleID`,
`Secret`, `File`, `StartLine`, `Commit`, `Author`, and `Date`. Findings without
a secret value are skipped, as can happen with redacted reports.

### 2. Find a secret ID and inspect its status

```sh
secrettrack --db ./secrettrack.db list
```

The list contains one row per finding. A secret may appear in multiple rows;
those rows share the same **Secret ID**. Use that ID for lifecycle commands.
The **Secret** column is a redacted hint, not the original credential.

### 3. Record a rotation or status change

Mark a secret as rotated:

```sh
secrettrack --db ./secrettrack.db rotate 1 \
  --by "Example User" \
  --note "Replacement issued in the provider console"
```

Set another lifecycle status:

```sh
secrettrack --db ./secrettrack.db status 1 revoked \
  --by "Example User" \
  --note "Old credential disabled in the provider console"
```

Both commands require `--by` and `--note`. The change time defaults to the
current time; pass `--at` with an RFC3339 timestamp to record when the change
actually occurred:

```sh
secrettrack --db ./secrettrack.db rotate 1 \
  --by "Example User" \
  --note "Replacement issued" \
  --at "2025-03-08T14:30:00Z"
```

Supported statuses are:

| Status | Meaning |
| --- | --- |
| `unknown` | No lifecycle action has been recorded; this is the initial status. |
| `live` | The credential is believed to remain usable. |
| `rotated` | A replacement credential has been issued. |
| `revoked` | The credential has been disabled. |
| `false_positive` | The finding is not a real secret. |

Each successful change updates the current status and appends an event with the
previous and new status, actor, note, and timestamp. Repeating the current
status is rejected rather than creating a misleading change event.

## Data and security

- Secret values from reports are not stored. SecretTrack stores a
  per-database salted SHA-256 fingerprint and a redacted hint, allowing repeat
  sightings to be grouped within that database.
- The original Gitleaks report still contains the secret values. Protect it
  appropriately and remove it when it is no longer needed.
- Do not put credentials or secret values in `--note`; use a short description
  or a reference to your incident/evidence system.
- New database directories are created with owner-only permissions, and
  SecretTrack restricts the database file to its owner.
- The database and its salt are local to that database. Separate databases do
  not share fingerprints or deduplication state.

## Development

Run all tests with:

```sh
go test ./...
```
