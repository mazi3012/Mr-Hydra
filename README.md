# Mr-Hydra

Hydra is at the local action-gate prototype stage. Product scope and intended behavior are documented in `HYDRA_PRD.md`; the AGT integration spike and its limitations are recorded in `docs/decisions/0002-agt-policy-engine-spike.md`.

## Development

The prototype requires Python 3.11 or newer and OPA 1.23.0 on `PATH`. Install the pinned Python dependencies and development tools, then run:

```sh
python -m pip install -e '.[dev]'
make check
```

The daily aggregate counter in this prototype is in-memory and is not crash-safe or suitable for production side effects. Durable reservations and the signed event log remain future work.

The action digest uses Python's sorted compact JSON encoding for this single-language prototype; it is not yet a cross-language canonicalization contract.