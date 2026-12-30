# Changelog

Every entry that changes a published hash says so at the top of the entry, in the plainest words
available: a hash an earlier release gave you will not verify against this one, and that has to be
known before anyone concludes their evidence changed.

## 1.8.0 - 2026-12-30

**Report hashes change in this release.** A `report_sha256` or `evidence.sha256` produced by 1.7.x
will not match the same evidence under 1.8.0. The evidence did not change; the hash stopped covering
one fact about how it was stored.

- The evidence digest no longer covers `file`, the position of the file an event came from. It was
  there alongside `source`, the file's label, which had already been left out for the same reason:
  both describe how the evidence was filed, not what it said. With `file` in the digest, a directory
  of three sessions and its ingested single file - the same events, in the same order, saying the
  same things - produced two different `evidence.sha256` values. They produce one now.
  `DIGEST_FIELDS` lists every field that stays, with a line saying what it is.
- `ingest` normalises each event before writing it. The OpenTelemetry and chat-completions
  converters hand back raw records, and those records were written raw: read back, an ingested file
  produced different arguments from the directory it came from (`args` was an object in the file and
  a flattened string when the directory was read), so the same evidence had two digests depending on
  the route. The artifact a command writes is the evidence the next command reads.
- The report hash still differs between a directory and its ingested file, and deliberately: the
  report records how many files were read, which is a fact about the run. Two routes to one set of
  events give one `evidence.sha256` and two reports.
- The six example hashes on the page and in FACTS section 6 are regenerated, not typed.

## 1.7.7 and earlier

Not recorded here. The history before 1.8.0 lives in the commit log, and the entries below were
written as the work happened rather than reconstructed afterwards.
