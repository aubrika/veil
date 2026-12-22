# Local PDS host for the integration test

Runs a PLC directory and the reference atproto PDS host (`@atproto/dev-env`). It
needs Node 24 or later.

```sh
cd tests/pds
npm install
npm start               # prints {"pds":"http://localhost:PORT", ...}
```

Then, from the repository root:

```sh
VEIL_PDS_URL=http://localhost:PORT NO_PROXY=localhost \
  cargo test -p veil-tests --test pds -- --ignored --test-threads 1
```

The tests check, against the real host:

- Writes are atomic.
- `swapCommit` detects a second writer.
- Blobs that no record references are deleted.
- Changes of more than 200 writes are split across commits.
- Records survive the host's JSON → DAG-CBOR → JSON round trip byte for byte.
- Restore from the passphrase works.
