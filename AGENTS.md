# Agent notes for pi-redact

- Gate: `npm run check` (typecheck, `node --test`, vendored suites). On a slow
  machine set `REDACT_PERF_LIMIT_MS=60000`; CI uses 10000.
- A change to `src/detect.ts` is marked `// pi-redact:` and gets a NOTICE
  line. Do not edit `NOTICE`: add `notice.d/<branch>.md` with the line(s)
  (format in `notice.d/README`), and run `npm run notice check`. The release
  folds the entries into NOTICE (`docs/releasing.md`).
- Test values that look like secrets are built at run time, so no
  key-shaped string sits in the repo.
