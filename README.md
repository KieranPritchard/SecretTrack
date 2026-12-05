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

Record an inconclusive or failed availability check without claiming rotation:

```sh
secrettrack --db ./secrettrack.db status 1 suspected_inactive \
  --by "Example User" \
  --note "Provider check failed; cause not confirmed"
```

Status changes and rotations require `--by` and `--note`. The change time
defaults to the current time; pass `--at` with an RFC3339 timestamp to record
when the change actually occurred:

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
| `suspected_inactive` | A check suggests the credential is unavailable; the cause is unconfirmed. |
| `rotated` | A replacement credential has been issued. |
| `revoked` | The credential has been disabled. |
| `false_positive` | The finding is not a real secret. |

Each successful change updates the current status and appends an event with the
previous and new status, actor, note, and timestamp. Repeating the current
status is rejected rather than creating a misleading change event.

An unavailable credential is not proof of rotation: it may have expired, been
revoked, lost permissions, or been affected by a provider or network problem.
SecretTrack does not currently probe GitHub tokens or treat a failed check as
rotation. Only an explicit `rotated` status records a confirmed rotation.

## Exposure report

Summarize open exposures, time to confirmed rotation, and secrets currently
marked live beyond a threshold:

```sh
secrettrack --db ./secrettrack.db report --live-after-days 30
```

Open exposures include `unknown`, `live`, and `suspected_inactive` secrets.
Age is measured from the earliest known finding date and grouped into `<7`,
`7–<30`, `30–<90`, and `90+` day buckets; exposures without a date are reported
separately. The time-to-rotate average and median use the first recorded
rotation event for secrets with an exposure date no later than that event.
`--live-after-days` counts only secrets currently marked `live` with a known
exposure date, not unknown or suspected inactive secrets.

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
