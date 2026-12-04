This isnt anything major at the moment just an expieriment for another time.

To test run: go run . --db st.db ingest testdata/report.json

List secrets to find their IDs and current statuses:

```sh
go run . --db st.db list
```

Record a rotation, including who performed it and an evidence note:

```sh
go run . --db st.db rotate <secret-id> --by "Name" --note "Rotated in the provider console"
```

The change time defaults to now; use `--at` with an RFC3339 timestamp to record
when the change actually took place. Other lifecycle statuses can be set with:

```sh
go run . --db st.db status <secret-id> <unknown|live|rotated|revoked|false_positive> --by "Name" --note "Reason"
```

Status changes are stored in the event history as well as updating the current
status.